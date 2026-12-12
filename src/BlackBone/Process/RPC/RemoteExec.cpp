#include "RemoteExec.h"
#include "../Process.h"
#include "../../Misc/DynImport.h"

#include <sddl.h>
#include <AccCtrl.h>
#include <Aclapi.h>

namespace blackbone
{

namespace
{
// Layout of the RemoteExec worker codecave (_workerCode). The worker loop reads its delay interval
// and a cooperative stop flag from fixed slots that precede the loop body. TerminateWorker sets the
// flag so the loop leaves through its own NtTerminateThread, avoiding an abrupt TerminateThread that
// races the loader on native x64 and stalls the next worker's first APC for ~30 s.
constexpr uintptr_t WorkerDelayOffset = 0;                                       // LARGE_INTEGER delay interval
constexpr uintptr_t WorkerStopOffset  = sizeof( LARGE_INTEGER );                 // non-zero asks the loop to exit
constexpr uintptr_t WorkerCodeOffset  = WorkerStopOffset + sizeof( uint64_t );   // worker loop entry point

// Grace period for the worker to observe the stop flag and terminate itself before TerminateWorker
// falls back to a forced TerminateThread. The loop polls every 5 ms, so this is generous.
constexpr int WorkerExitTimeoutMs = 1000;
}

RemoteExec::RemoteExec( Process& proc )
    : _process( proc )
    , _mods( _process.modules() )
    , _memory( _process.memory() )
    , _threads( _process.threads() )
    , _hWaitEvent{ nullptr, nullptr }
    , _currentBufferIdx( 0 )
    , _hijackStranded( false )
{
}

RemoteExec::~RemoteExec()
{
    TerminateWorker();
}

NTSTATUS RemoteExec::ExecInNewThread( asmjit::x86::Assembler& assembler, uint64_t& callResult, eThreadModeSwitch modeSwitch )
{
    if (!assembler.code())
        return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ReserveCode( assembler.code()->code_size() );
    if (!NT_SUCCESS( status ))
        return status;

    auto code = IAsmHelper::Finalize( assembler, _userCode[_currentBufferIdx].ptr() );
    if (!code)
        return code.status;

    // CopyCode cannot grow this reservation: final size is bounded by the pre-final code_size().
    return ExecInNewThread( code->data(), code->size(), callResult, modeSwitch );
}

NTSTATUS RemoteExec::ExecInWorkerThread( asmjit::x86::Assembler& assembler, uint64_t& callResult )
{
    if (!assembler.code())
        return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ReserveCode( assembler.code()->code_size() );
    if (!NT_SUCCESS( status ))
        return status;

    auto code = IAsmHelper::Finalize( assembler, _userCode[_currentBufferIdx].ptr() );
    if (!code)
        return code.status;

    return ExecInWorkerThread( code->data(), code->size(), callResult );
}

NTSTATUS RemoteExec::ExecInAnyThread( asmjit::x86::Assembler& assembler, uint64_t& callResult, ThreadPtr& thread )
{
    if (!assembler.code())
        return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ReserveCode( assembler.code()->code_size() );
    if (!NT_SUCCESS( status ))
        return status;

    auto code = IAsmHelper::Finalize( assembler, _userCode[_currentBufferIdx].ptr() );
    if (!code)
        return code.status;

    return ExecInAnyThread( code->data(), code->size(), callResult, thread );
}

/// <summary>
/// Create new thread and execute code in it. Wait until execution ends
/// </summary>
/// <param name="pCode">Code to execute</param>
/// <param name="size">Code size</param>
/// <param name="callResult">Code return value</param>
/// <param name="modeSwitch">Switch wow64 thread to long mode upon creation</param>
/// <returns>Status</returns>
NTSTATUS RemoteExec::ExecInNewThread(
    PVOID pCode, size_t size,
    uint64_t& callResult,
    eThreadModeSwitch modeSwitch /*= AutoSwitch*/
    )
{
    NTSTATUS status = STATUS_SUCCESS;

    // The result is written to _userData, which CreateRPCEnvironment allocates
    if (!_userData[_currentBufferIdx].valid())
        return STATUS_INVALID_PARAMETER;

    // Write code
    if (!NT_SUCCESS( status = CopyCode( pCode, size ) ))
        return status;

    bool switchMode = false;
    switch (modeSwitch)
    {
    case blackbone::ForceSwitch:
        switchMode = true;
        break;

    case blackbone::AutoSwitch:
        switchMode = _process.barrier().type == wow_32_64;
        break;
    }

    auto a = switchMode ? AsmFactory::GetAssembler( AsmFactory::asm64 ) 
                        : AsmFactory::GetAssembler( _process.core().isWow64() );

    a->GenPrologue( switchMode );

    // Prepare thread to run in x64 mode
    if(switchMode)
    {
        // Allocate new x64 activation stack
        auto createActStack = _mods.GetNtdllExport( "RtlAllocateActivationContextStack", mt_mod64 );
        if (createActStack)
        {
            a->GenCall( createActStack->procAddress, { _userData[_currentBufferIdx].ptr() + 0x3100 } );

            (*a)->mov( (*a)->zax(), _userData[_currentBufferIdx].ptr() + 0x3100 );
            (*a)->mov( (*a)->zax(), (*a)->intptr_ptr( (*a)->zax() ) );

            auto tebPtr = asmjit::x86::dword_ptr_abs( 0x30 );
            tebPtr.set_segment( asmjit::x86::gs );
            (*a)->mov( (*a)->zdx(), tebPtr );
            (*a)->mov( (*a)->intptr_ptr( (*a)->zdx(), 0x2C8 ), (*a)->zax() );
        }
    }

    a->GenCall( _userCode[_currentBufferIdx].ptr(), { } );
    (*a)->mov( (*a)->zdx(), _userData[_currentBufferIdx].ptr() + INTRET_OFFSET );
    (*a)->mov( asmjit::x86::dword_ptr( (*a)->zdx() ), (*a)->zax() );
    a->GenEpilogue( switchMode, 4 );

    auto code = IAsmHelper::Finalize( *a->assembler(), _userCode[_currentBufferIdx].ptr() + size );
    if (!code)
        return code.status;
    if (size > _userCode[_currentBufferIdx].size() || code->size() > _userCode[_currentBufferIdx].size() - size)
        return STATUS_BUFFER_TOO_SMALL;

    // Execute code in newly created thread
    if (!NT_SUCCESS( status = _userCode[_currentBufferIdx].Write( size, code->size(), code->data() ) ))
        return status;

    auto thread = _threads.CreateNew( _userCode[_currentBufferIdx].ptr() + size, _userData[_currentBufferIdx].ptr()/*, HideFromDebug*/ );
    if (!thread)
        return thread.status;
    if (!(*thread)->Join())
        return LastNtStatus();

    callResult = _userData[_currentBufferIdx].Read<uint64_t>( INTRET_OFFSET, 0 );
    SwitchActiveBuffer();
    return STATUS_SUCCESS;
}

/// <summary>
/// Execute code in context of our worker thread
/// </summary>
/// <param name="pCode">Cde to execute</param>
/// <param name="size">Code size.</param>
/// <param name="callResult">Execution result</param>
/// <returns>Status</returns>
NTSTATUS RemoteExec::ExecInWorkerThread( PVOID pCode, size_t size, uint64_t& callResult )
{
    NTSTATUS status = STATUS_SUCCESS;

    // Delegate to another thread
    if (_hijackThread)
        return ExecInAnyThread( pCode, size, callResult, _hijackThread );

    // Created by CreateRPCEnvironment( Worker_CreateNew, true )
    if (!_workerThread || !_hWaitEvent[_currentBufferIdx])
        return STATUS_INVALID_PARAMETER;

    // Write code
    if (!NT_SUCCESS( status = CopyCode( pCode, size ) ))
        return status;

    // The result slot is reused across calls through the ping-pong buffers. Zero it before the
    // worker runs: a timed-out or otherwise non-signaling worker never writes it, so a stale value
    // from an earlier call would otherwise survive and pass the caller's result checks (for example
    // RemoveVEH's result == 0 guard that gates freeing a still-registered handler).
    if (!NT_SUCCESS( status = _userData[_currentBufferIdx].Write<uint64_t>( RET_OFFSET, 0 ) ))
        return status;

    // Each ping-pong buffer has its own completion event. A dispatch that timed out leaves its worker
    // running the queued APC, which signals that buffer's event late; waiting here on the current
    // buffer's event keeps that stale signal from satisfying this dispatch (the two differ whenever
    // SwitchActiveBuffer alternated them).
    ResetEvent( _hWaitEvent[_currentBufferIdx] );

    auto pRemoteCode = _userCode[_currentBufferIdx].ptr();

    // Queue the payload as a user APC on the worker. It is entered with its _userData block as
    // ApcArgument1, matching how ExecInNewThread hands _userData to the thread it starts. Every
    // worker payload (PrepareCallAssembly, AddReturnWithEvent, the manual-map initializer blobs)
    // reaches _userData through absolute addresses fixed at finalization and does not read the
    // argument; passing the block keeps the entry contract identical on both exec paths and hands any
    // reader a usable pointer rather than the code address.
    if (NT_SUCCESS( _process.core().native()->QueueApcT( _workerThread->handle(), pRemoteCode, _userData[_currentBufferIdx].ptr() ) ))
    {
        // WaitForSingleObject reports a stuck worker as WAIT_TIMEOUT (0x102), which equals the
        // NT_SUCCESS value STATUS_TIMEOUT; returning it verbatim would mask the timeout as success.
        // Map it to a failure status the way ExecInAnyThread does.
        const DWORD waitResult = WaitForSingleObject( _hWaitEvent[_currentBufferIdx], 30 * 1000 /*wait 30s*/ );
        status = (waitResult == WAIT_OBJECT_0) ? STATUS_SUCCESS
               : (waitResult == WAIT_TIMEOUT) ? STATUS_IO_TIMEOUT : STATUS_UNSUCCESSFUL;

        if (NT_SUCCESS( status ))
        {
            callResult = _userData[_currentBufferIdx].Read<uint64_t>( RET_OFFSET, 0 );
        }
        else
        {
            // The worker never signaled: it is still running the queued APC and keeps dereferencing
            // this call's buffers and the target memory the injected code touches. The worker is ours
            // and terminable (a hijacked thread would not be), so stop it and confirm it is gone before
            // returning - a caller that rolls a failed map back (MMap::failMap) then frees that memory
            // only after the thread reading it is dead, closing the use-after-free a late return would
            // open. The replacement keeps later cleanup RPC working. A worker stopped mid-call can
            // orphan a lock the injected code held; this trades a guaranteed use-after-free for that
            // narrower, call-dependent risk.
            ReplaceStrandedWorker();
        }
    }
    else
        return LastNtStatus();

    SwitchActiveBuffer();

    return status;
}

/// <summary>
/// Execute code in context of any existing thread
/// </summary>
/// <param name="pCode">Cde to execute</param>
/// <param name="size">Code size.</param>
/// <param name="callResult">Execution result</param>
/// <param name="thd">Target thread</param>
/// <returns>Status</returns>
NTSTATUS RemoteExec::ExecInAnyThread( PVOID pCode, size_t size, uint64_t& callResult, ThreadPtr& thd )
{
    NTSTATUS status = STATUS_SUCCESS;
    _CONTEXT32 ctx32 = { 0 };
    _CONTEXT64 ctx64 = { 0 };

    // Created by CreateRPCEnvironment with bEvent
    if (_hWaitEvent[_currentBufferIdx] == NULL)
        return STATUS_INVALID_PARAMETER;
    
    // Write code
    if (!NT_SUCCESS( status = CopyCode( pCode, size ) ))
        return status;

    ResetEvent( _hWaitEvent[_currentBufferIdx] );

    // Reflects only this dispatch: set again below if the thread cannot be proven out of the codecave.
    _hijackStranded = false;

    if (!thd->Suspend())
        return LastNtStatus();

    auto a = AsmFactory::GetAssembler( _process.core().isWow64() );
    if (!_process.core().isWow64())
    {
        const int count = 15;
        static const asmjit::x86::Gp regs[] =
        {
            asmjit::x86::rax, asmjit::x86::rbx, asmjit::x86::rcx, asmjit::x86::rdx, asmjit::x86::rsi,
            asmjit::x86::rdi, asmjit::x86::r8,  asmjit::x86::r9,  asmjit::x86::r10, asmjit::x86::r11,
            asmjit::x86::r12, asmjit::x86::r13, asmjit::x86::r14, asmjit::x86::r15, asmjit::x86::rbp
        };

        if (!NT_SUCCESS( status = thd->GetContext( ctx64, CONTEXT64_CONTROL, true ) ))
        {
            thd->Resume();
            return status;
        }

        //
        // Preserve the hijacked thread's context (FPU/XMM are intentionally not saved).
        //
        // Push the flags before reserving the register slots so the first saved register (rax) does
        // not overwrite them. Otherwise popfq below would reload rax as the flags, and a wrong flags
        // value - a set trap flag in particular - faults the thread the moment it resumes.
        (*a)->pushfq();
        (*a)->sub( asmjit::x86::rsp, count * sizeof( uint64_t ) );

        // Save registers
        for (int i = 0; i < count; i++)
            (*a)->mov( asmjit::x86::Mem( asmjit::x86::rsp, i * sizeof( uint64_t ) ), regs[i] );

        // The thread was suspended at an arbitrary instruction, so rsp has an unknown 16-byte
        // alignment. GenCall reserves 0x38 before its own call, so it needs rsp == 8 (mod 16) on
        // entry for that call to land 16-byte aligned, as the x64 ABI requires of the callee. Force
        // that: drop to a 16-byte boundary, then back off 8. The exact original rsp is kept in rbp
        // (nonvolatile, preserved across the calls) to undo this before restoring the registers.
        (*a)->mov( asmjit::x86::rbp, asmjit::x86::rsp );
        (*a)->and_( asmjit::x86::rsp, -16 );
        (*a)->sub( asmjit::x86::rsp, 8 );

        a->GenCall( _userCode[_currentBufferIdx].ptr(), { _userData[_currentBufferIdx].ptr() } );
        AddReturnWithEvent( *a, mt_mod64, rt_int32, INTRET_OFFSET );

        (*a)->mov( asmjit::x86::rsp, asmjit::x86::rbp );

        // Restore registers
        for (int i = 0; i < count; i++)
            (*a)->mov( regs[i], asmjit::x86::Mem( asmjit::x86::rsp, i * sizeof( uint64_t ) ) );

        (*a)->add( asmjit::x86::rsp, count * sizeof( uint64_t ) );
        (*a)->popfq();

        // jmp [rip]
        (*a)->embed_uint16( '\xFF\x25' );
        (*a)->embed_uint32( 0 );
        (*a)->embed_uint64( ctx64.Rip );
    }
    else
    {
        if (!NT_SUCCESS( status = thd->GetContext( ctx32, WOW64_CONTEXT_CONTROL, true ) ))
        {
            thd->Resume();
            return status;
        }

        (*a)->pushad();
        (*a)->pushfd();

        a->GenCall( _userCode[_currentBufferIdx].ptr(), { _userData[_currentBufferIdx].ptr() } );
        (*a)->add( asmjit::x86::esp, sizeof( uint32_t ) );
        AddReturnWithEvent( *a, mt_mod32, rt_int32, INTRET_OFFSET );

        (*a)->popfd();
        (*a)->popad();

        (*a)->push( static_cast<int>(ctx32.Eip) );
        (*a)->ret();
    }

    auto code = IAsmHelper::Finalize( *a->assembler(), _userCode[_currentBufferIdx].ptr() + size );
    status = code.status;
    if (code)
    {
        if (size > _userCode[_currentBufferIdx].size() || code->size() > _userCode[_currentBufferIdx].size() - size)
            status = STATUS_BUFFER_TOO_SMALL;
        else
            status = _userCode[_currentBufferIdx].Write( size, code->size(), code->data() );
    }

    // Finalization and write failures must reach Resume without changing the saved context.
    if (NT_SUCCESS( status ))
    {
        if (_process.core().isWow64())
        {
            ctx32.Eip = static_cast<uint32_t>(_userCode[_currentBufferIdx].ptr() + size);
            status = thd->SetContext( ctx32, true );
        }     
        else
        {
            ctx64.Rip = _userCode[_currentBufferIdx].ptr() + size;
            status = thd->SetContext( ctx64, true );
        }
    }

    thd->Resume();

    // Only a dispatched call reached the codecave: SetContext pointed the thread at the trampoline.
    // A pre-dispatch failure (finalization, buffer write, or SetContext) left the thread at its
    // original instruction pointer, so there is nothing to wait for or reclaim.
    if (NT_SUCCESS( status ))
    {
        const DWORD waitResult = WaitForSingleObject( _hWaitEvent[_currentBufferIdx], 20 * 1000 );

        // The stub signals the event from inside the codecave and only afterwards restores the
        // registers and jumps back, so a signal does not yet mean the thread has left injected code.
        // Prove it has left every RPC codecave. A timeout means the stub never signaled: the thread
        // is stranded in the injected call chain, which is a failure, and the codecave must stay
        // mapped under it.
        if (waitResult == WAIT_OBJECT_0)
            status = WaitForCodecaveQuiescence( thd );
        else
            status = (waitResult == WAIT_TIMEOUT) ? STATUS_IO_TIMEOUT : STATUS_UNSUCCESSFUL;

        if (NT_SUCCESS( status ))
        {
            // The outer trampoline writes INTRET_OFFSET immediately before its own event signal, but
            // the inner initializer blob signals first and can wake the wait above before that write
            // lands. Quiescence proves the trampoline ran to completion, so the slot is read only now.
            status = _userData[_currentBufferIdx].Read( INTRET_OFFSET, callResult );
        }
        else
        {
            // The thread was not proven out of the codecave. Disown the buffers it is running in so
            // the environment reset on the failing-map path leaks them instead of freeing memory the
            // stranded thread may still execute (it reads _userData and resumes in _userCode when it
            // finally returns). The other ping-pong buffer stays owned: the previous successful call
            // proved the thread had left it. Flag the stranding so a caller tearing the environment
            // down also disowns its own blocks the injected blob references (see hijackThreadStranded).
            _hijackStranded = true;
            _userCode[_currentBufferIdx].Release();
            _userCode[_currentBufferIdx].Reset();
            _userData[_currentBufferIdx].Release();
            _userData[_currentBufferIdx].Reset();
        }
    }

    SwitchActiveBuffer();

    return status;
}


/// <summary>
/// Create new thread with specified entry point and argument
/// </summary>
/// <param name="pCode">Entry point</param>
/// <param name="arg">Thread function argument</param>
/// <returns>Thread creation or wait status; thread exit code as the result</returns>
call_result_t<DWORD> RemoteExec::ExecDirect( ptr_t pCode, ptr_t arg )
{
    auto thread = _threads.CreateNew( pCode, arg/*, HideFromDebug*/ );
    if (!thread)
        return call_result_t<DWORD>( thread.status );

    // A handle without SYNCHRONIZE fails the wait at once; the exit code would then read STILL_ACTIVE
    if (!(*thread)->Join())
        return call_result_t<DWORD>( LastNtStatus() );

    return (*thread)->ExitCode();
}

/// <summary>
/// Create environment for future remote procedure calls
///
/// _userData layout (x86/x64):
/// --------------------------------------------------------------------------------------------------------------------------
/// | Internal return value | Return value |  Last Status code  |  Event handle   |  Space for copied arguments and strings  |
/// -------------------------------------------------------------------------------------------------------------------------
/// |       8/8 bytes       |   8/8 bytes  |      8/8 bytes     |    8/8 bytes    |                                          |
/// --------------------------------------------------------------------------------------------------------------------------
/// </summary>
/// <param name="mode">Worket thread mode</param>
/// <param name="bEvent">Create sync event for worker thread</param>
/// <returns>Status</returns>
NTSTATUS RemoteExec::CreateRPCEnvironment( WorkerThreadMode mode /*= Worker_None*/, bool bEvent /*= false*/ )
{
    NTSTATUS status = STATUS_SUCCESS;

    auto allocMem = [this]( auto& result, uint32_t size = 0x1000, DWORD prot = PAGE_EXECUTE_READWRITE ) -> NTSTATUS
    {
        if (!result.valid())
        {
            auto mem = _memory.Allocate( size, prot );
            if (!mem)
                return mem.status;
                
            result = std::move( *mem );
        }

        return STATUS_SUCCESS;
    };

    //
    // Allocate environment codecave
    //
    if (!NT_SUCCESS( status = allocMem( _workerCode ) ))
        return status;
    if (!NT_SUCCESS( status = allocMem( _userCode[0] ) ))
        return status;
    if (!NT_SUCCESS( status = allocMem( _userCode[1] ) ))
        return status;
    if (!NT_SUCCESS( status = allocMem( _userData[0], 0x4000, PAGE_READWRITE ) ))
        return status;
    if (!NT_SUCCESS( status = allocMem( _userData[1], 0x4000, PAGE_READWRITE ) ))
        return status;

    // Create RPC thread
    if (mode == Worker_CreateNew)
    {
        auto thd = CreateWorkerThread();
        if (!thd)
            return thd.status;

        // A worker environment supersedes any thread hijacked for an earlier NoThreads map.
        // Otherwise ExecInWorkerThread and getExecThread keep dispatching through that stale hijack
        // thread and never use the worker just created. Cleared only after the worker exists, so a
        // creation failure leaves the still-usable hijack environment untouched; a failing map undoes
        // the switch through RestoreExecThread, which restores the prior hijack thread.
        _hijackThread.reset();
    }
    // Get thread to hijack
    else if (mode == Worker_UseExisting)
    {
        _hijackThread = _process.threads().getMostExecuted();
        if (!_hijackThread)
            return STATUS_INVALID_THREAD;
    }

    // Create RPC sync event
    if (bEvent)
        status = CreateAPCEvent();

    return status;
}

/// <summary>
/// Create worker RPC thread
/// </summary>
/// <returns>Thread ID</returns>
call_result_t<DWORD> RemoteExec::CreateWorkerThread()
{
    auto a = AsmFactory::GetAssembler( _process.core().isWow64() );
    asmjit::Label l_loop = (*a)->new_label();

    //
    // Create execution thread
    //
    if(!_workerThread || !_workerThread->valid())
    {
        /*if (_proc.barrier().type == wow_64_32)
        {
            a->SwitchTo64();

            // Align stack on 16 byte boundary
            (*a)->and_( (*a)->zsp, -16 );

            // Allocate new x64 activation stack
            auto createActStack = _mods.GetNtdllExport( "RtlAllocateActivationContextStack", mt_mod64 );
            if(createActStack)
            {
                a->GenCall( createActStack->procAddress, { _userData.ptr() + 0x3000 } );
                (*a)->mov( (*a)->zax, _userData.ptr() + 0x3000 );
                (*a)->mov( (*a)->zax, (*a)->intptr_ptr( (*a)->zax ) );

                (*a)->mov( (*a)->zdx, asmjit::host::dword_ptr_abs( 0x18 ).setSegment( asmjit::host::fs ) );
                (*a)->mov( (*a)->intptr_ptr( (*a)->zdx, 0x2c8 ), (*a)->zax );
            }
        }*/

        auto ntdll = _mods.GetModule( L"ntdll.dll", Sections );
        auto proc = _mods.GetExport( ntdll, "NtDelayExecution" );
        auto pExitThread = _mods.GetExport( ntdll, "NtTerminateThread" );
        if (!proc || !pExitThread)
            return proc.status ? proc.status : pExitThread.status;

        // for (;;) { NtDelayExecution( TRUE, 5ms ); if (stopFlag) break; }
        // NtTerminateThread( NtCurrentThread, 0 );
        //
        // The alertable delay is where queued APCs run. The loop leaves only once the controller sets
        // the stop flag, so the thread terminates itself cleanly instead of being TerminateThread-d.
        (*a)->bind( l_loop );
        a->GenCall( proc->procAddress, { TRUE, _workerCode.ptr() + WorkerDelayOffset } );

        (*a)->mov( (*a)->zax(), _workerCode.ptr() + WorkerStopOffset );
        (*a)->cmp( asmjit::x86::dword_ptr( (*a)->zax() ), 0 );
        (*a)->je( l_loop );

        // Exit status is unobserved; zero it rather than leak the scratch address left in the accumulator.
        (*a)->mov( (*a)->zax(), 0 );
        a->ExitThreadWithStatus( pExitThread->procAddress, _userData[0].ptr() );

        // Write code into process
        LARGE_INTEGER liDelay = { { 0 } };
        liDelay.QuadPart = -10 * 1000 * 5;

        auto code = IAsmHelper::Finalize( *a->assembler(), _workerCode.ptr() + WorkerCodeOffset );
        if (!code)
            return code.status;
        if (_workerCode.size() < WorkerCodeOffset || code->size() > _workerCode.size() - WorkerCodeOffset)
            return STATUS_BUFFER_TOO_SMALL;

        NTSTATUS status = _workerCode.Write( WorkerDelayOffset, liDelay );
        if (!NT_SUCCESS( status ))
            return status;
        // Clear the stop flag so the fresh worker loops; TerminateWorker sets it to request exit.
        status = _workerCode.Write( WorkerStopOffset, 0ull );
        if (!NT_SUCCESS( status ))
            return status;
        status = _workerCode.Write( WorkerCodeOffset, code->size(), code->data() );
        if (!NT_SUCCESS( status ))
            return status;

        auto thd = _threads.CreateNew( _workerCode.ptr() + WorkerCodeOffset, _userData[0].ptr()/*, HideFromDebug*/ );
        if (!thd)
            return thd.status;

        _workerThread = std::move( thd.result() );
    }

    return _workerThread->id();
}


/// <summary>
/// Force-terminate a worker stranded in a timed-out dispatch and spawn a replacement.
/// </summary>
void RemoteExec::ReplaceStrandedWorker()
{
    // The worker is stuck inside the injected APC, not its delay loop, so the cooperative stop flag
    // cannot reach it. Force-terminate and join: once the thread is gone it no longer reads the RPC
    // buffers or executes the injected target memory, so a caller may reclaim them. _workerCode (the
    // loop blob) is left intact, so CreateWorkerThread reuses it for the replacement. A creation
    // failure leaves _workerThread null, and the next dispatch then returns STATUS_INVALID_PARAMETER
    // instead of running on a dead worker.
    if (_workerThread && _workerThread->valid())
    {
        _workerThread->Terminate();
        _workerThread->Join();
        _workerThread->Close();
    }
    _workerThread.reset();

    CreateWorkerThread();
}


/// <summary>
/// Create event to synchronize APC procedures
/// </summary>
/// <returns>Status code</returns>
NTSTATUS RemoteExec::CreateAPCEvent()
{         
    if (_hWaitEvent[0] && _hWaitEvent[1])
        return STATUS_SUCCESS;

    // Unnamed: the target gets a duplicated handle, and a name would be global to the session,
    // so events of RemoteExec objects created close together could collide
    OBJECT_ATTRIBUTES obAttr = { };

    const wchar_t* szStringSecurityDis = L"S:(ML;;NW;;;LW)D:(A;;GA;;;S-1-15-2-1)(A;;GA;;;WD)";
    PSECURITY_DESCRIPTOR pDescriptor = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW( szStringSecurityDis, SDDL_REVISION_1, &pDescriptor, NULL );
    auto guard = std::unique_ptr<void, decltype(&LocalFree)>( pDescriptor, &LocalFree );

    obAttr.Length = sizeof(obAttr);
    obAttr.SecurityDescriptor = pDescriptor;

    // One event per ping-pong buffer: a dispatch's completion is attributed to the buffer it ran in,
    // so a late signal from a timed-out dispatch cannot satisfy the next dispatch, which waits on the
    // other buffer's event. The matching remote handle lives in each buffer's EVENT_OFFSET slot, which
    // the signaling stub reads at runtime.
    for (int i = 0; i < 2; i++)
    {
        if (_hWaitEvent[i])
            continue;

        auto status = SAFE_NATIVE_CALL( NtCreateEvent, &_hWaitEvent[i], EVENT_ALL_ACCESS, &obAttr, 0, static_cast<BOOLEAN>(FALSE) );
        if (!NT_SUCCESS( status ))
            return status;

        HANDLE hRemoteHandle = nullptr;
        if (!DuplicateHandle( GetCurrentProcess(), _hWaitEvent[i], _process.core().handle(), &hRemoteHandle, 0, FALSE, DUPLICATE_SAME_ACCESS ))
            return LastNtStatus();

        status = _userData[i].Write( EVENT_OFFSET, sizeof( uintptr_t ), &hRemoteHandle );
        if (!NT_SUCCESS( status ))
            return status;
    }

    return STATUS_SUCCESS;
}

/// <summary>
/// Generate assembly code for remote call.
/// </summary>
/// <param name="a">Underlying assembler object</param>
/// <param name="pfn">Remote function pointer</param>
/// <param name="args">Function arguments</param>
/// <param name="cc">Calling convention</param>
/// <param name="retType">Return type</param>
/// <returns>Status code</returns>
NTSTATUS RemoteExec::PrepareCallAssembly( 
    IAsmHelper& a, 
    ptr_t pfn,
    std::vector<AsmVariant>& args,
    eCalligConvention cc,
    eReturnType retType
    )
{
    uintptr_t data_offset = ARGS_OFFSET;

    // Invalid calling convention
    if (cc < cc_cdecl || cc > cc_fastcall)
        return STATUS_INVALID_PARAMETER_3;

    // Copy structures and strings
    for (auto& arg : args)
    {
        // Transform 64 bit imm values
        if (arg.type == AsmVariant::imm && arg.size > sizeof( uint32_t ) && a.assembler()->arch() == asmjit::Arch::kX86)
        {
            arg.type = AsmVariant::dataStruct;
            arg.buf.resize( arg.size );
            memcpy( arg.buf.data(), &arg.imm_val64, arg.size );
            arg.imm_val64 = reinterpret_cast<uint64_t>(arg.buf.data());
        }

        if (arg.type == AsmVariant::dataStruct || arg.type == AsmVariant::dataPtr)
        {
            _userData[_currentBufferIdx].Write( data_offset, arg.size, reinterpret_cast<const void*>(arg.imm_val) );
            arg.new_imm_val = _userData[_currentBufferIdx].ptr() + data_offset;

            // Add some padding after data
            data_offset += arg.size + 0x10;
        }
    }

    // Insert hidden variable if return type is struct.
    // This variable contains address of buffer in which return value is copied
    if (retType == rt_struct)
    {
        args.emplace( args.begin(), AsmVariant( _userData[_currentBufferIdx].ptr<uintptr_t>() + ARGS_OFFSET ) );
        args.front().new_imm_val = args.front().imm_val;
        args.front().type = AsmVariant::structRet;
    }
        
    a.GenPrologue();
    a.GenCall( pfn, args, cc );

    // Retrieve result from XMM0 or ST0
    if (retType == rt_float || retType == rt_double)
    {
        a->mov( a->zax(), _userData[_currentBufferIdx].ptr<size_t>() + RET_OFFSET );

#ifdef USE64
        if (retType == rt_double)
            a->movsd( asmjit::x86::Mem( a->zax(), 0 ), asmjit::x86::xmm0 );
        else
            a->movss( asmjit::x86::Mem( a->zax(), 0 ), asmjit::x86::xmm0 );
#else
        a->fstp( asmjit::x86::Mem( a->zax(), 0, retType * sizeof( float ) ) );
#endif
    }

    AddReturnWithEvent( a, mt_default, retType );
    a.GenEpilogue();

    return STATUS_SUCCESS;
}

/// <summary>
/// Reserve executable code and its wrapper before their execution addresses are fixed
/// </summary>
/// <param name="size">Code size</param>
/// <returns>Status</returns>
NTSTATUS RemoteExec::ReserveCode( size_t size )
{
    // G02 x64 bounds both wrappers: 55 instructions * 15 bytes + 14 raw bytes < 0x400.
    constexpr size_t wrapperHeadroom = 0x400;
    if (size > SIZE_MAX - wrapperHeadroom)
        return STATUS_INTEGER_OVERFLOW;

    const size_t capacity = size + wrapperHeadroom;
    if (!_userCode[_currentBufferIdx].valid())
    {
        auto mem = _memory.Allocate( capacity );
        if (!mem)
            return mem.status;

        _userCode[_currentBufferIdx] = std::move( mem.result() );
    }

    if (capacity > _userCode[_currentBufferIdx].size())
    {
        auto res = _userCode[_currentBufferIdx].Realloc( capacity );
        if (!res)
            return res.status;
    }

    return STATUS_SUCCESS;
}

NTSTATUS RemoteExec::CopyCode( PVOID pCode, size_t size )
{
    NTSTATUS status = ReserveCode( size );
    if (!NT_SUCCESS( status ))
        return status;

    return _userCode[_currentBufferIdx].Write( 0, size, pCode );
}


NTSTATUS RemoteExec::WaitForCodecaveQuiescence( ThreadPtr& thd )
{
    // A trampoline can live in either _userCode buffer, and a thread suspended mid-tail of an
    // earlier call resumes into that earlier buffer after the current one, so quiescence means the
    // thread is executing neither buffer. Checking both also covers that unwinding transition.
    auto inAnyCave = [this]( ptr_t addr )
    {
        for (const auto& cave : _userCode)
            if (cave.valid() && addr >= cave.ptr() && addr < cave.ptr() + cave.size())
                return true;

        return false;
    };

    const bool wow64 = _process.core().isWow64();

    // A signaled stub leaves the codecave within microseconds; a bounded deadline turns a thread
    // that never leaves (corrupted or terminating target) into a failure instead of a hang. The
    // poll is gentle - one context read, then Sleep - because a tight suspend/resume loop was
    // observed to destabilize the hijacked thread.
    const uint64_t deadline = GetTickCount64() + 10 * 1000;
    for (;;)
    {
        ptr_t ip = 0, sp = 0;
        if (wow64)
        {
            _CONTEXT32 ctx = { 0 };
            NTSTATUS status = thd->GetContext( ctx, WOW64_CONTEXT_CONTROL );
            if (!NT_SUCCESS( status ))
                return status;

            ip = ctx.Eip;
            sp = ctx.Esp;
        }
        else
        {
            _CONTEXT64 ctx = { 0 };
            NTSTATUS status = thd->GetContext( ctx, CONTEXT64_CONTROL );
            if (!NT_SUCCESS( status ))
                return status;

            ip = ctx.Rip;
            sp = ctx.Rsp;
        }

        bool pending = inAnyCave( ip );

        // The stub signals the event through `call NtSetEvent`, so while it is inside ntdll the
        // return address on top of the stack still points into the codecave tail it will resume. A
        // failed read must not pass as quiescent: keep waiting until it succeeds and clears the
        // return address (or until the context read fails and reports the thread gone).
        if (!pending && sp != 0)
        {
            ptr_t ret = 0;
            if (!NT_SUCCESS( _memory.Read( sp, wow64 ? sizeof( uint32_t ) : sizeof( uint64_t ), &ret ) ) || inAnyCave( ret ))
                pending = true;
        }

        if (!pending)
            return STATUS_SUCCESS;

        if (GetTickCount64() >= deadline)
            return STATUS_UNSUCCESSFUL;

        Sleep( 1 );
    }
}

/// <summary>
/// Generate return from function with event synchronization
/// </summary>
/// <param name="a">Target assembly helper</param>
/// <param name="mt">32/64bit loader</param>
/// <param name="retType">Function return type</param>
/// <param name="retOffset">Return value offset</param>
void RemoteExec::AddReturnWithEvent(
    IAsmHelper& a,
    eModType mt /*= mt_default*/,
    eReturnType retType /*= rt_int32 */,
    uint32_t retOffset /*= RET_OFFSET*/ 
    )
{
    // Allocate block if missing
    if (!_userData[_currentBufferIdx].valid())
    {
        auto mem = _memory.Allocate( 0x4000, PAGE_READWRITE );
        if (!mem)
            return;

        _userData[_currentBufferIdx] = std::move( mem.result() );
    }

    ptr_t ptr = _userData[_currentBufferIdx].ptr();
    auto pSetEvent = _process.modules().GetNtdllExport( "NtSetEvent", mt );
    if(pSetEvent)
        a.SaveRetValAndSignalEvent( pSetEvent->procAddress, ptr + retOffset, ptr + EVENT_OFFSET, ptr + ERR_OFFSET, retType );
}

/// <summary>
/// Terminate existing worker thread
/// </summary>
void RemoteExec::TerminateWorker()
{
    // Close the remote event handle each ping-pong buffer carries. A buffer a stranded hijack dispatch
    // disowned is invalid, so its read yields nothing and that handle is left for the process teardown
    // to reclaim.
    for (auto& data : _userData)
    {
        ptr_t hRemoteEvent = 0;
        data.Read( EVENT_OFFSET, hRemoteEvent );
        if (hRemoteEvent)
        {
            HANDLE hLocal = nullptr;
            DuplicateHandle(
                _process.core().handle(),
                reinterpret_cast<HANDLE>(hRemoteEvent),
                GetCurrentProcess(),
                &hLocal,
                0, false,
                DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS
            );

            if (hLocal)
                CloseHandle( hLocal );

            data.Write( EVENT_OFFSET, 0ll );
        }
    }

    // Close local events
    for (auto& hEvent : _hWaitEvent)
    {
        if (hEvent)
        {
            CloseHandle( hEvent );
            hEvent = NULL;
        }
    }

    // Stop thread. An abrupt TerminateThread races the loader on native x64 and can stall the next
    // worker's first APC for ~30 s, so ask the loop to leave through its own NtTerminateThread first:
    // set the stop flag, then wait briefly for the thread to exit. Fall back to a forced terminate
    // only if it does not observe the flag (for example a dead or corrupted target).
    if(_workerThread && _workerThread->valid())
    {
        if (_workerCode.valid())
            _workerCode.Write( WorkerStopOffset, 1ull );

        if (!_workerThread->Join( WorkerExitTimeoutMs ))
            _workerThread->Terminate();

        _workerThread->Join();
        _workerThread->Close();
        _workerThread.reset();
        _workerCode.Free();
    }

    _hijackThread.reset();
}

/// <summary>
/// Restore execution thread state saved before a failed caller operation,
/// stopping any worker thread created since that snapshot.
/// </summary>
/// <param name="prevWorker">Saved getWorker() value</param>
/// <param name="prevExec">Saved getExecThread() value</param>
void RemoteExec::RestoreExecThread( const ThreadPtr& prevWorker, const ThreadPtr& prevExec )
{
    if (!prevWorker && _workerThread && _workerThread->valid())
    {
        _workerThread->Terminate();
        _workerThread->Join();
        _workerThread->Close();
        _workerThread.reset();
        _workerCode.Free();
    }

    _hijackThread = (prevExec != prevWorker) ? prevExec : nullptr;
}

/// <summary>
/// Reset instance
/// </summary>
void RemoteExec::reset()
{
    TerminateWorker();

    _userCode[0].Reset();
    _userCode[1].Reset();
    _userData[0].Reset();
    _userData[1].Reset();
    _workerCode.Reset();
    _hijackStranded = false;
}

}
