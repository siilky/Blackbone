#include "Common.h"
#include <BlackBone/Include/Win8Specific.h>

namespace Testing
{
    struct DllLoadData
    {
        bool initialized = false;
        bool deinitialized = false;
        bool static_initialized = false;
        bool static_thread_initialized = false;
        bool static_func_initialized = false;
        bool seh_internal = false;
        bool seh_external = false;
        bool ceh_internal = false;
        bool ceh_external = false;
        bool ceh_uncaught = false;
    };

    TEST_CLASS( ManualMapping )
    {
    public:
        TEST_CLASS_INITIALIZE( Initialize )
        {
            nativeMods.emplace( L"combase.dll" );
            nativeMods.emplace( L"user32.dll" );

            modList.emplace( L"windows.storage.dll" );
            modList.emplace( L"shell32.dll" );
            modList.emplace( L"shlwapi.dll" );
        }

        TEST_METHOD_CLEANUP( Cleanup )
        {
            _proc.Terminate();
        }

        static LoadData MapCallback( CallbackType type, void* /*context*/, Process& /*process*/, const ModuleData& modInfo )
        {
            if (type == PreCallback)
            {
                if (nativeMods.count( modInfo.name ))
                    return LoadData( MT_Native, Ldr_None );
            }
            else
            {
                if (modList.count( modInfo.name ))
                    return LoadData( MT_Default, Ldr_ModList );
            }

            return LoadData( MT_Default, Ldr_None );
        };

        TEST_METHOD( FromFile32 )
        {
            MapFromFile( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( FromFile64 )
        {
            MapFromFile( GetTestHelperHost64(), GetTestHelperDll64() );
        }
 
        TEST_METHOD( FromMemory32 )
        {
            MapFromMemory( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( FromMemory64 )
        {
            MapFromMemory( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        TEST_METHOD( EarlierImageSurvivesFailedMap32 )
        {
            EarlierImageSurvivesFailedMap( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( EarlierImageSurvivesFailedMap64 )
        {
            EarlierImageSurvivesFailedMap( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        TEST_METHOD( RollsBackImageOnFailedAttach32 )
        {
            RollsBackImageOnFailedAttach( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( RollsBackImageOnFailedAttach64 )
        {
            RollsBackImageOnFailedAttach( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        TEST_METHOD( PerImageActivationContext32 )
        {
            PerImageActivationContext( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( PerImageActivationContext64 )
        {
            PerImageActivationContext( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        TEST_METHOD( UnmapReportsWorkerDetachTimeout32 )
        {
            UnmapReportsWorkerDetachTimeout( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( UnmapReportsWorkerDetachTimeout64 )
        {
            UnmapReportsWorkerDetachTimeout( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        TEST_METHOD( SwitchesToWorkerAfterNoThreads32 )
        {
            SwitchesToWorkerAfterNoThreads( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( SwitchesToWorkerAfterNoThreads64 )
        {
            SwitchesToWorkerAfterNoThreads( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        // A hijacked thread stranded in the codecave must never have the memory it still references
        // freed under it. The injected DllMain spins on a gate and never returns, so ExecInAnyThread's
        // wait times out: the attach fails, and the failing-map teardown (Cleanup -> RemoteExec::reset)
        // reclaims the environment while the borrowed thread is still inside the injected call chain.
        // This covers both the timeout reported as a failure and a later map step reclaiming memory
        // before the thread left it. When the gate is released the thread runs the rest of the blob -
        // which reads the image's activation-context block (RtlDeactivateActivationContext) and the
        // RPC buffers, then jumps back - so a clean resume proves both the codecave buffers and that
        // activation-context block were disowned rather than freed. The DLL carries a manifest, so the
        // activation context is created and exercised; mapping without NoSxS is deliberate.
        TEST_METHOD( ReclaimCodecaveWaitsForStrandedHijackThread64 )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost64(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            // Native x64 hijack path only; x86 targets take the WOW64 trampoline.
            if (proc.core().isWow64())
                return;

            auto gate = proc.memory().Allocate( sizeof( DWORD ), PAGE_READWRITE );
            AssertEx::NtSuccess( gate.status );
            AssertEx::NtSuccess( gate->Write<DWORD>( 0, 0 ) );

            auto [buf, size] = GetFileData( GetTestHelperDll64() );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            // Entry stub: spin while the gate is zero, then return TRUE. DllMain never returns while
            // the gate holds, so the attach call never signals and the controller's wait times out.
            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            auto spin = code.new_label();
            code.mov( rax, gate->ptr() );
            code.bind( spin );
            code.cmp( dword_ptr( rax ), 0 );
            code.je( spin );
            code.mov( eax, TRUE );
            code.ret();
            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            fixture.Release();

            // The helper's main thread stays suspended, so give the hijack a busy user-mode loop
            // thread to run on.
            auto loopCode = proc.memory().Allocate( 0x1000, PAGE_EXECUTE_READWRITE );
            AssertEx::NtSuccess( loopCode.status );
            const uint8_t jmpSelf[] = { 0xEB, 0xFE };
            AssertEx::NtSuccess( loopCode->Write( 0, sizeof( jmpSelf ), jmpSelf ) );
            auto loopThread = proc.threads().CreateNew( loopCode->ptr(), 0 );
            AssertEx::NtSuccess( loopThread.status );
            for (int i = 0; i < 100 && loopThread.result()->execTime() < 100000; ++i)
                Sleep( 5 );

            // The attach hijacks the loop thread and its DllMain spins on the gate, so the 20 s wait
            // times out and the map fails. A stale success here would be the timeout masked as NT
            // success.
            auto mapped = proc.mmap().MapImage( size, buf.get(), false, NoThreads | NoTLS | NoExceptions );
            AssertEx::IsFalse( NT_SUCCESS( mapped.status ), L"Stranded hijack timeout was reported as success" );
            AssertEx::IsTrue( proc.valid(), L"Target died while the hijacked thread was still stranded" );

            // Release the gate: DllMain returns, the thread runs the rest of the blob (deactivates the
            // activation context, writes _userData, signals), then jumps back to its loop. If the
            // codecave buffers or its activation-context block had been freed, it would fault on
            // reclaimed memory.
            AssertEx::NtSuccess( gate->Write<DWORD>( 0, 1 ) );
            Sleep( 1000 );
            AssertEx::IsTrue( proc.valid(), L"Reclaimed codecave crashed the hijacked thread after it resumed" );
        }

        // A worker dispatch that times out keeps its APC running and signals its own buffer's completion
        // event late. Two guarantees are checked: (1) that stale signal must not satisfy the next
        // dispatch - each ping-pong buffer owns its own event, and a shared event would wake the next
        // dispatch on the late signal and report a spurious success against its unwritten result slot;
        // (2) a timed-out worker is force-replaced, so the environment recovers and the stranded worker
        // no longer blocks the queue or references memory a caller may reclaim.
        //
        // Dispatch 1 sleeps past the 30 s wait, so it times out. Dispatch 2 runs code that never
        // signals and must report its own timeout, not consume dispatch 1's late signal. Dispatch 3 is
        // a normal call that must succeed on the recovered worker and return its own result - only
        // possible if the stranded workers were replaced rather than left blocking. Native x64 worker path.
        TEST_METHOD( WorkerTimeoutDoesNotSatisfyNextDispatch64 )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost64(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            if (proc.core().isWow64())
                return;

            AssertEx::NtSuccess( proc.remote().CreateRPCEnvironment( Worker_CreateNew, true ) );

            auto kernel32 = proc.modules().GetModule( L"kernel32.dll" );
            AssertEx::IsNotNull( kernel32.get() );
            auto pSleep = proc.modules().GetExport( kernel32, "Sleep" );
            AssertEx::NtSuccess( pSleep.status );

            // Dispatch 1: Sleep(40 s) then signal. The 30 s wait times out while the worker is still
            // sleeping, so it is reported as a timeout (not masked as success) and the worker is replaced.
            auto a = AsmFactory::GetAssembler( AsmFactory::asm64 );
            a->GenPrologue();
            a->GenCall( pSleep->procAddress, { 40 * 1000 } );
            proc.remote().AddReturnWithEvent( *a, mt_mod64 );
            a->GenEpilogue();

            uint64_t result1 = 0;
            NTSTATUS status1 = proc.remote().ExecInWorkerThread( *a->assembler(), result1 );
            AssertEx::AreEqual( STATUS_IO_TIMEOUT, status1, L"Parked worker dispatch must report a timeout, not success" );

            // Dispatch 2: spin forever, never signaling. It must time out on its own; a shared event
            // would let dispatch 1's late signal wake it and report a spurious success.
            uint8_t spin[] = { 0xEB, 0xFE };
            uint64_t result2 = 0;
            NTSTATUS status2 = proc.remote().ExecInWorkerThread( spin, sizeof( spin ), result2 );
            AssertEx::AreEqual( STATUS_IO_TIMEOUT, status2, L"Later worker dispatch consumed the timed-out call's late signal" );

            // Dispatch 3: a normal call returning a sentinel. It must succeed and return its own result,
            // which is only possible if the stranded workers were replaced rather than left blocking.
            constexpr uint64_t sentinel = 0x1234;
            auto b = AsmFactory::GetAssembler( AsmFactory::asm64 );
            b->GenPrologue();
            (*b)->mov( asmjit::x86::eax, static_cast<uint32_t>(sentinel) );
            proc.remote().AddReturnWithEvent( *b, mt_mod64 );
            b->GenEpilogue();

            uint64_t result3 = 0;
            NTSTATUS status3 = proc.remote().ExecInWorkerThread( *b->assembler(), result3 );
            AssertEx::NtSuccess( status3, L"Worker did not recover after a timed-out dispatch" );
            AssertEx::AreEqual<uint64_t>( sentinel, result3, L"Recovered dispatch returned a stale or wrong result" );

            AssertEx::IsTrue( proc.valid(), L"Target died during the worker-timeout attribution test" );
        }

        // The native x64 ExecInAnyThread trampoline must present the injected call with a
        // 16-byte-aligned stack no matter where the hijacked thread was suspended. Park the hijack
        // target deliberately on a 16-byte boundary (rsp % 16 == 0) and have the injected DllMain
        // record the low nibble of its entry rsp: the x64 ABI puts it at 8, and without the
        // trampoline's alignment the whole call chain shifts and DllMain would enter at 0 instead.
        TEST_METHOD( HijackTrampolineAlignsStack64 )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost64(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            // x86 targets take the WOW64 trampoline, which this alignment does not apply to.
            if (proc.core().isWow64())
                return;

            auto slot = proc.memory().Allocate( sizeof( DWORD ), PAGE_READWRITE );
            AssertEx::NtSuccess( slot.status );
            AssertEx::NtSuccess( slot->Write<DWORD>( 0, 0xFFFFFFFF ) );

            auto [buf, size] = GetFileData( GetTestHelperDll64() );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            // Entry stub: store the low nibble of rsp at entry into the result slot before touching
            // the stack. rdx holds the DllMain reason, which this test does not use.
            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            code.mov( rdx, rsp );
            code.and_( rdx, 0xF );
            code.mov( rax, slot->ptr() );
            code.mov( dword_ptr( rax ), edx );
            code.mov( eax, TRUE );
            code.ret();
            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            fixture.Release();

            // Loop thread deliberately parked with rsp % 16 == 0: "and rsp, -16 ; jmp $".
            auto loopCode = proc.memory().Allocate( 0x1000, PAGE_EXECUTE_READWRITE );
            AssertEx::NtSuccess( loopCode.status );
            const uint8_t misalignLoop[] = { 0x48, 0x83, 0xE4, 0xF0, 0xEB, 0xFE };
            AssertEx::NtSuccess( loopCode->Write( 0, sizeof( misalignLoop ), misalignLoop ) );
            auto loopThread = proc.threads().CreateNew( loopCode->ptr(), 0 );
            AssertEx::NtSuccess( loopThread.status );
            for (int i = 0; i < 100 && loopThread.result()->execTime() < 100000; ++i)
                Sleep( 5 );

            auto mapped = proc.mmap().MapImage( size, buf.get(), false, NoThreads | NoTLS | NoExceptions );
            AssertEx::NtSuccess( mapped.status );
            AssertEx::IsNotNull( mapped.result().get() );
            AssertEx::IsTrue( proc.remote().getExecThread()->id() == loopThread.result()->id(),
                L"Hijack did not select the crafted loop thread" );

            auto alignment = proc.memory().Read<DWORD>( slot->ptr() );
            AssertEx::NtSuccess( alignment.status );
            AssertEx::AreEqual<DWORD>( 8, alignment.result(), L"Injected call entered on a misaligned stack" );

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
        }

        // The native x64 stub saves RFLAGS in their own slot so popfq restores them and not a stale
        // rax. Park the hijack target with the trap-flag bit set in rax (mov rax, 0x100 ; jmp $): a
        // correct restore puts back the thread's real flags (trap flag clear), a broken one copies
        // rax into RFLAGS, sets the trap flag, and the thread faults the instant it resumes - so the
        // follow-up unmap (a second hijacked call) can no longer run on it.
        TEST_METHOD( HijackTrampolineRestoresFlags64 )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost64(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            // x86 targets take the WOW64 trampoline (pushad/pushfd), which is not affected.
            if (proc.core().isWow64())
                return;

            auto [buf, size] = GetFileData( GetTestHelperDll64() );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            code.mov( eax, TRUE );
            code.ret();
            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            fixture.Release();

            // Loop thread parked with the trap-flag bit live in rax: "mov rax, 0x100 ; jmp $".
            auto loopCode = proc.memory().Allocate( 0x1000, PAGE_EXECUTE_READWRITE );
            AssertEx::NtSuccess( loopCode.status );
            const uint8_t trapFlagLoop[] = { 0x48, 0xC7, 0xC0, 0x00, 0x01, 0x00, 0x00, 0xEB, 0xFE };
            AssertEx::NtSuccess( loopCode->Write( 0, sizeof( trapFlagLoop ), trapFlagLoop ) );
            auto loopThread = proc.threads().CreateNew( loopCode->ptr(), 0 );
            AssertEx::NtSuccess( loopThread.status );
            for (int i = 0; i < 100 && loopThread.result()->execTime() < 100000; ++i)
                Sleep( 5 );

            auto mapped = proc.mmap().MapImage( size, buf.get(), false, NoThreads | NoTLS | NoExceptions );
            AssertEx::NtSuccess( mapped.status );
            AssertEx::IsNotNull( mapped.result().get() );
            AssertEx::IsTrue( proc.remote().getExecThread()->id() == loopThread.result()->id(),
                L"Hijack did not select the crafted loop thread" );

            // A corrupted flags restore faulted the hijacked thread after the attach signaled; the
            // detach then cannot run on it, so a clean unmap proves the flags were restored intact.
            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
        }

        // A stable, unpatched prefix of MExcept::_handler64: the CreateVEH stub only rewrites the
        // 0xDEADBEEF... module-table placeholders that come after it, so this run is a reliable
        // signature of a registered x64 vectored handler in the target. The 0x63 0x73 0x6D 0xE0
        // bytes are the 'msc'|0xE0000000 exception-code compare, which makes the run distinctive.
        TEST_METHOD( OneHandlerPerMMap64 )
        {
            OneVEHPerMMap( GetTestHelperHost64(), GetTestHelperDll64(), {
                0x48, 0x83, 0xEC, 0x08, 0x48, 0x8B, 0x01, 0x4C, 0x8B, 0xD9, 0x81, 0x38, 0x63, 0x73, 0x6D, 0xE0,
                0x0F, 0x85, 0x7C, 0x00, 0x00, 0x00, 0x48, 0x89, 0x1C, 0x24, 0x45, 0x33, 0xC9
            } );
        }

        TEST_METHOD( OneHandlerPerMMap32 )
        {
            OneVEHPerMMap( GetTestHelperHost32(), GetTestHelperDll32(), handler32Sig );
        }

        TEST_METHOD( InvertedTableRemovedOnUnmap32 )
        {
            InvertedTableRemovedOnUnmap( GetTestHelperHost32(), GetTestHelperDll32(), mt_mod32 );
        }

        TEST_METHOD( InvertedTableRemovedOnUnmap64 )
        {
            InvertedTableRemovedOnUnmap( GetTestHelperHost64(), GetTestHelperDll64(), mt_mod64 );
        }

        TEST_METHOD( InvertedTableRemovedOnFailedMap32 )
        {
            InvertedTableRemovedOnFailedMap( GetTestHelperHost32(), GetTestHelperDll32(), mt_mod32 );
        }

        TEST_METHOD( InvertedTableRemovedOnFailedMap64 )
        {
            InvertedTableRemovedOnFailedMap( GetTestHelperHost64(), GetTestHelperDll64(), mt_mod64 );
        }

        TEST_METHOD( InvertedTableRemovedNoSeh32 )
        {
            auto [buf, size] = GetFileData( GetTestHelperDll32() );
            AssertEx::IsNotZero( size );

            const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(buf.get());
            const auto nt = reinterpret_cast<PIMAGE_NT_HEADERS32>(buf.get() + dos->e_lfanew);
            nt->OptionalHeader.DllCharacteristics |= IMAGE_DLLCHARACTERISTICS_NO_SEH;
            const uint32_t headersSize = nt->OptionalHeader.SizeOfHeaders;
            const uint32_t imageSize = nt->OptionalHeader.SizeOfImage;

            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost32(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );
            AssertEx::NtSuccess( proc.remote().CreateRPCEnvironment( Worker_CreateNew, true ) );

            auto img = proc.memory().Allocate( imageSize, PAGE_READWRITE );
            AssertEx::NtSuccess( img.status );
            AssertEx::NtSuccess( img->Write( 0, headersSize, buf.get() ) );

            NtLdrEntry entry = { };
            entry.baseAddress = img->ptr();
            entry.size = imageSize;
            entry.type = mt_mod32;

            AssertEx::NtSuccess( proc.nativeLdr().InsertInvertedFunctionTable( entry ) );
            AssertEx::IsTrue( entry.safeSEH, L"NO_SEH sentinel sets safeSEH" );

            ptr_t synthDir = 0;
            AssertEx::IsTrue( FindInvertedTableEntry( proc, mt_mod32, entry.baseAddress, synthDir ) );
            AssertEx::IsZero( synthDir, L"NO_SEH sentinel must not be treated as a synthetic directory" );

            SetLastNtStatus( STATUS_SUCCESS );
            AssertEx::NtSuccess( proc.nativeLdr().RemoveInvertedFunctionTable( entry ) );
            AssertEx::NtSuccess( LastNtStatus(), L"RemoveInvertedFunctionTable clobbered LastNtStatus on NO_SEH entry" );
            AssertEx::IsFalse( FindInvertedTableEntry( proc, mt_mod32, entry.baseAddress, synthDir ) );
        }

        TEST_METHOD( FailedTreeInsertionFailsReference32 )
        {
            FailedTreeInsertionFailsReference( GetTestHelperHost32(), mt_mod32 );
        }

        TEST_METHOD( FailedTreeInsertionFailsReference64 )
        {
            FailedTreeInsertionFailsReference( GetTestHelperHost64(), mt_mod64 );
        }

    private:
        // Two manifest-bearing images, each mapped as an independent top-level image (ForceRemap),
        // then a third manifest-bearing map that fails after its own CreateActx ran (a SecurityCookie
        // above the user address space fails InitializeCookie). Each image's injected DllMain records
        // the activation context active during its own DLL_PROCESS_DETACH. A single shared block makes
        // every image detach under the newest context (and the failed third frees an earlier block),
        // so distinct non-zero handles prove each image kept and detached under its own context.
        void PerImageActivationContext( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            // Each image's DllMain stores the handle GetCurrentActCtx returns on its detach here.
            auto slotA = proc.memory().Allocate( sizeof( uint64_t ), PAGE_READWRITE );
            AssertEx::NtSuccess( slotA.status );
            AssertEx::NtSuccess( slotA->Write<uint64_t>( 0, 0 ) );
            auto slotB = proc.memory().Allocate( sizeof( uint64_t ), PAGE_READWRITE );
            AssertEx::NtSuccess( slotB.status );
            AssertEx::NtSuccess( slotB->Write<uint64_t>( 0, 0 ) );

            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );
            const auto mtype = fixture.mType();
            fixture.Release();

            // kernel32!GetCurrentActCtx returns the context on top of the calling thread's activation
            // stack - the one RtlActivateActivationContext pushed around DllMain.
            auto kernel32 = proc.modules().GetModule( L"kernel32.dll", LdrList, mtype );
            AssertEx::IsNotNull( kernel32.get(), L"Target kernel32" );
            auto pGetCurrentActCtx = proc.modules().GetExport( kernel32, "GetCurrentActCtx" );
            AssertEx::NtSuccess( pGetCurrentActCtx.status );
            AssertEx::IsNotZero( pGetCurrentActCtx->procAddress, L"GetCurrentActCtx export" );

            // Entry stub: on DLL_PROCESS_DETACH store the active activation context into 'slot', then
            // return TRUE; on any other reason just return TRUE.
            auto writeDetachProbe = [&]( ptr_t slot )
            {
                using namespace asmjit::x86;
                auto helper = AsmFactory::GetAssembler( mtype );
                auto& code = *helper->assembler();
                auto skip = code.new_label();

                if (mtype == mt_mod32)
                {
                    code.mov( eax, dword_ptr( esp, 8 ) );                    // dwReason
                    code.cmp( eax, DLL_PROCESS_DETACH );
                    code.jne( skip );
                    code.push( static_cast<uint32_t>(slot) );                // HANDLE* lphActCtx
                    code.mov( eax, static_cast<uint32_t>(pGetCurrentActCtx->procAddress) );
                    code.call( eax );                                        // stdcall: callee pops its arg
                    code.bind( skip );
                    code.mov( eax, TRUE );
                    code.ret( 3 * sizeof( DWORD ) );
                }
                else
                {
                    code.cmp( edx, DLL_PROCESS_DETACH );                     // rdx = dwReason
                    code.jne( skip );
                    code.sub( rsp, 0x28 );                                   // shadow space + 16-byte alignment
                    code.mov( rcx, slot );                                   // HANDLE* lphActCtx
                    code.mov( rax, pGetCurrentActCtx->procAddress );
                    code.call( rax );
                    code.add( rsp, 0x28 );
                    code.bind( skip );
                    code.mov( eax, TRUE );
                    code.ret();
                }

                auto entryCode = IAsmHelper::Finalize( code, 0 );
                AssertEx::NtSuccess( entryCode.status );
                AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
                memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            };

            // Not NoSxS, so each image gets its own activation context. NoTLS/NoExceptions keep the
            // injected DllMain the only code that runs for the image.
            writeDetachProbe( slotA->ptr() );
            auto imageA = proc.mmap().MapImage( size, buf.get(), false, ForceRemap | NoTLS | NoExceptions );
            AssertEx::NtSuccess( imageA.status );
            AssertEx::IsNotNull( imageA.result().get(), L"First mapped image" );

            writeDetachProbe( slotB->ptr() );
            auto imageB = proc.mmap().MapImage( size, buf.get(), false, ForceRemap | NoTLS | NoExceptions );
            AssertEx::NtSuccess( imageB.status );
            AssertEx::IsNotNull( imageB.result().get(), L"Second mapped image" );

            // Fail a third manifest-bearing map inside the map, after its own CreateActx ran: a
            // SecurityCookie above the target's user address space fails InitializeCookie. The shared
            // block would be freed under an earlier image here; per-image blocks leave A and B intact.
            auto [badBuf, badSize] = GetFileData( dllPath );
            AssertEx::IsNotZero( badSize );
            pe::PEImage badPe;
            AssertEx::NtSuccess( badPe.Load( badBuf.get(), badSize, true ) );
            auto loadCfg = badPe.DirectoryAddress( IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG );
            AssertEx::IsNotZero( loadCfg, L"LoadConfig directory" );
            if (mtype == mt_mod64)
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY64>(loadCfg)->SecurityCookie = 0x8000000000000000ULL;
            else
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY32>(loadCfg)->SecurityCookie = 0xC0000000U;
            badPe.Release();

            auto failed = proc.mmap().MapImage( badSize, badBuf.get(), false, NoTLS | NoExceptions );
            AssertEx::IsFalse( NT_SUCCESS( failed.status ), L"Third map should fail in InitializeCookie" );
            AssertEx::IsTrue( proc.valid(), L"Target died during the failed third map" );

            // Unmap newest-first: each image detaches under its own recorded context.
            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            auto handleA = proc.memory().Read<uint64_t>( slotA->ptr() );
            AssertEx::NtSuccess( handleA.status );
            auto handleB = proc.memory().Read<uint64_t>( slotB->ptr() );
            AssertEx::NtSuccess( handleB.status );

            AssertEx::IsNotZero( handleA.result(), L"First image detached without an active activation context" );
            AssertEx::IsNotZero( handleB.result(), L"Second image detached without an active activation context" );
            AssertEx::IsTrue( handleA.result() != handleB.result(),
                              L"Both images detached under the same activation context" );
        }

        void FailedTreeInsertionFailsReference( const std::wstring& host, eModType type )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( host, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );
            AssertEx::NtSuccess( proc.remote().CreateRPCEnvironment( Worker_CreateNew, true ) );

            auto& ldr = proc.nativeLdr();
            AssertEx::IsTrue( ldr.Init( type ) );

            // Force the module-tree insertion to fail while the loader-heap allocation still
            // succeeds: an unreadable module index base makes InsertTreeNode fail after
            // CreateNTReference has already allocated the loader entry. Reaching this path in
            // production needs a broken ntdll, so the test invalidates the index base directly.
            ldr._LdrpModuleIndexBase = 0x1;

            auto img = proc.memory().Allocate( 0x1000, PAGE_READWRITE );
            AssertEx::NtSuccess( img.status );

            NtLdrEntry entry = { };
            entry.baseAddress = img->ptr();
            entry.size = 0x1000;
            entry.type = type;
            entry.flags = Ldr_ModList;

            AssertEx::IsFalse( ldr.CreateNTReference( entry ) );
            AssertEx::IsNotZero( entry.ldrPtr );
        }

        void EarlierImageSurvivesFailedMap( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            const auto missingDll = dllPath + L".missing";
            auto failed = proc.mmap().MapImage( missingDll );
            AssertEx::AreEqual<NTSTATUS>( STATUS_OBJECT_NAME_NOT_FOUND, failed.status );
            AssertEx::IsNull( proc.remote().getWorker().get(), L"Failed first map left the RPC worker running" );

            failed = proc.mmap().MapImage( missingDll, NoThreads );
            AssertEx::AreEqual<NTSTATUS>( STATUS_OBJECT_NAME_NOT_FOUND, failed.status );
            AssertEx::IsNull( proc.remote().getExecThread().get(), L"Failed first NoThreads map left an execution thread selected" );

            // The copied image reports its last DllMain reason to a block that survives unmap.
            auto reason = proc.memory().Allocate( sizeof( DWORD ), PAGE_READWRITE );
            AssertEx::NtSuccess( reason.status );
            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            code.mov( (*helper)->zax(), reason->ptr() );
            if (fixture.mType() == mt_mod32)
                code.mov( edx, dword_ptr( esp, 8 ) );
            code.mov( dword_ptr( (*helper)->zax() ), edx );
            code.mov( eax, TRUE );
            if (fixture.mType() == mt_mod32)
                code.ret( 3 * sizeof( DWORD ) );
            else
                code.ret();
            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            fixture.Release();

            auto first = proc.mmap().MapImage( size, buf.get(), false, NoTLS );
            AssertEx::NtSuccess( first.status );
            AssertEx::IsNotNull( first.result().get() );
            auto attached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( attached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_ATTACH, attached.result() );
            const auto base = first.result()->baseAddress;
            const auto worker = proc.remote().getWorker();
            AssertEx::IsNotNull( worker.get() );

            failed = proc.mmap().MapImage( missingDll );
            AssertEx::AreEqual<NTSTATUS>( STATUS_OBJECT_NAME_NOT_FOUND, failed.status );
            AssertEx::IsTrue( proc.remote().getWorker() == worker, L"Mapping failure reset the RPC worker" );

            failed = proc.mmap().MapImage( missingDll, NoThreads );
            AssertEx::AreEqual<NTSTATUS>( STATUS_OBJECT_NAME_NOT_FOUND, failed.status );
            AssertEx::IsTrue( proc.remote().getExecThread() == worker, L"Failed NoThreads map changed the execution thread" );

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            MEMORY_BASIC_INFORMATION64 region = { };
            AssertEx::NtSuccess( proc.memory().Query( base, &region ) );
            AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(region.State), L"Earlier image memory after unmap" );
            auto detached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( detached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_DETACH, detached.result(), L"Earlier image never detached" );

            // Inverse direction: an earlier NoThreads image keeps its hijacked execution thread and
            // no worker thread after a failed default MapImage, then unmaps cleanly. On a native x64
            // target the attach and the unmap detach both run through the ExecInAnyThread hijack
            // path; a wrong flags restore in the x64 stub corrupted the hijacked thread there (with
            // an unaligned trampoline stack as a second latent fault), so the block was WOW64-only.
            // Both are fixed now, so it runs on native x64 too. The helper's main thread stays
            // suspended, so give the hijack a user-mode loop thread to run on.

            AssertEx::NtSuccess( reason->Write<DWORD>( 0, 0 ) );
            auto loopCode = proc.memory().Allocate( 0x1000, PAGE_EXECUTE_READWRITE );
            AssertEx::NtSuccess( loopCode.status );
            const uint8_t jmpSelf[] = { 0xEB, 0xFE };
            AssertEx::NtSuccess( loopCode->Write( 0, sizeof( jmpSelf ), jmpSelf ) );
            auto loopThread = proc.threads().CreateNew( loopCode->ptr(), 0 );
            AssertEx::NtSuccess( loopThread.status );
            for (int i = 0; i < 100 && loopThread.result()->execTime() < 100000; ++i)
                Sleep( 5 );

            auto noThreads = proc.mmap().MapImage( size, buf.get(), false, NoThreads | NoTLS | NoExceptions );
            AssertEx::NtSuccess( noThreads.status );
            AssertEx::IsNotNull( noThreads.result().get() );
            AssertEx::IsNull( proc.remote().getWorker().get(), L"NoThreads map created an RPC worker" );
            const auto hijackExec = proc.remote().getExecThread();
            AssertEx::IsNotNull( hijackExec.get() );
            const auto noThreadsBase = noThreads.result()->baseAddress;

            failed = proc.mmap().MapImage( missingDll );
            AssertEx::AreEqual<NTSTATUS>( STATUS_OBJECT_NAME_NOT_FOUND, failed.status );
            AssertEx::IsNull( proc.remote().getWorker().get(), L"Failed map left a newly created RPC worker running" );
            AssertEx::IsTrue( proc.remote().getExecThread() == hijackExec, L"Failed map changed the NoThreads execution thread" );

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
            AssertEx::IsNull( proc.remote().getExecThread().get(), L"UnmapAllModules left an execution thread selected" );

            region = { };
            AssertEx::NtSuccess( proc.memory().Query( noThreadsBase, &region ) );
            AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(region.State), L"NoThreads image memory after unmap" );

            auto inverseDetached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( inverseDetached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_DETACH, inverseDetached.result(), L"NoThreads image never detached on native x64" );
        }

        // Overwrite the fixture's entry point with a DllMain that returns TRUE, except on dwParkReason
        // where it parks the calling thread in a non-alertable NtDelayExecution inside ntdll - not a
        // spin in the image. A teardown can then free the image under the parked worker and
        // TerminateThread it without the worker faulting in freed code, so a worker timeout surfaces
        // without crashing the target. The delay interval lives in intervalPtr in the target.
        void InjectParkingEntry( const std::unique_ptr<uint8_t[]>& buf, uint32_t size, pe::PEImage& fixture,
                                 Process& proc, DWORD dwParkReason, ptr_t intervalPtr )
        {
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            auto ntDelay = proc.modules().GetNtdllExport( "NtDelayExecution", fixture.mType() );
            AssertEx::NtSuccess( ntDelay.status );

            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            auto skip = code.new_label();

            if (fixture.mType() == mt_mod32)
            {
                code.mov( eax, dword_ptr( esp, 8 ) );                        // dwReason
                code.cmp( eax, dwParkReason );
                code.jne( skip );
                code.push( static_cast<uint32_t>(intervalPtr) );             // PLARGE_INTEGER Interval
                code.push( 0 );                                              // BOOLEAN Alertable = FALSE
                code.mov( eax, static_cast<uint32_t>(ntDelay->procAddress) );
                code.call( eax );                                            // NtDelayExecution, never returns
                code.bind( skip );
                code.mov( eax, TRUE );
                code.ret( 3 * sizeof( DWORD ) );
            }
            else
            {
                code.cmp( edx, dwParkReason );                               // rdx = dwReason
                code.jne( skip );
                code.mov( rcx, 0 );                                          // BOOLEAN Alertable = FALSE
                code.mov( rdx, intervalPtr );                                // PLARGE_INTEGER Interval
                code.sub( rsp, 0x28 );                                       // shadow space + 16-byte alignment
                code.mov( rax, ntDelay->procAddress );
                code.call( rax );                                            // NtDelayExecution, never returns
                code.add( rsp, 0x28 );
                code.bind( skip );
                code.mov( eax, TRUE );
                code.ret();
            }

            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
        }

        // A map whose DLL_PROCESS_ATTACH never returns must fail with the worker timeout and roll the
        // appended image back out of ProcessModules, not leave it registered. Worker path (no
        // NoThreads); NoExceptions|NoTLS|NoSxS so the rollback itself issues no RPC and the only wait
        // is the single 30 s attach timeout.
        //
        // This covers an appended image that had NOT yet attached. The sibling case - an appended image
        // that already attached must receive DLL_PROCESS_DETACH on rollback (UnmapImage runs it when
        // initialized) - is unverified: it needs two images in one MapImage call where the first
        // attaches before a later one fails, i.e. a manually-mapped dependency. The single TestDll
        // cannot force one (FindOrMapDependency reuses already-loaded system DLLs, and a DllMain
        // returning FALSE does not fail the map), so closing it would need an importer plus a
        // not-preloaded dependency fixture DLL.
        void RollsBackImageOnFailedAttach( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto interval = proc.memory().Allocate( sizeof( LARGE_INTEGER ), PAGE_READWRITE );
            AssertEx::NtSuccess( interval.status );
            AssertEx::NtSuccess( interval->Write<int64_t>( 0, -10LL * 1000 * 1000 * 1000 ) );

            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            InjectParkingEntry( buf, size, fixture, proc, DLL_PROCESS_ATTACH, interval->ptr() );
            fixture.Release();

            const size_t manualBefore = proc.modules().GetManualModules().size();

            auto mapped = proc.mmap().MapImage( size, buf.get(), false, NoExceptions | NoTLS | NoSxS );
            AssertEx::IsFalse( NT_SUCCESS( mapped.status ), L"Parked attach must time out, not succeed" );
            AssertEx::IsTrue( proc.valid(), L"Target died during failed-map rollback" );

            // The appended image is torn down (memory freed and registrations undone inside UnmapImage)
            // and gone from the ProcessModules manual list. Without the rollback the entry leaks here.
            AssertEx::AreEqual( manualBefore, proc.modules().GetManualModules().size(),
                                L"Failed map left its image registered in ProcessModules" );
        }

        // A DLL_PROCESS_DETACH that never returns must make UnmapAllModules report a failure, not mask
        // the worker timeout (STATUS_TIMEOUT is itself NT_SUCCESS). Same parking trick keeps the freed
        // image unexecuted and the worker killable inside ntdll.
        void UnmapReportsWorkerDetachTimeout( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto interval = proc.memory().Allocate( sizeof( LARGE_INTEGER ), PAGE_READWRITE );
            AssertEx::NtSuccess( interval.status );
            AssertEx::NtSuccess( interval->Write<int64_t>( 0, -10LL * 1000 * 1000 * 1000 ) );

            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            InjectParkingEntry( buf, size, fixture, proc, DLL_PROCESS_DETACH, interval->ptr() );
            fixture.Release();

            auto mapped = proc.mmap().MapImage( size, buf.get(), false, NoExceptions | NoTLS | NoSxS );
            AssertEx::NtSuccess( mapped.status );
            AssertEx::IsNotNull( mapped.result().get() );

            NTSTATUS unmapStatus = proc.mmap().UnmapAllModules();
            AssertEx::IsFalse( NT_SUCCESS( unmapStatus ), L"UnmapAllModules masked the worker detach timeout as success" );
            AssertEx::IsTrue( proc.valid(), L"Target died during detach-timeout teardown" );
        }

        // A default MapImage that follows an earlier NoThreads map must create a worker thread and
        // switch RPC execution to it, clearing the thread hijacked for the NoThreads image. Without
        // the switch ExecInWorkerThread keeps dispatching through the stale hijack thread and never
        // uses the worker, which on a native x64 target timed the default map out and returned
        // STATUS_PROCESS_IS_TERMINATING. The earlier NoThreads image then detaches through the worker
        // at unmap. The helper's main thread stays suspended, so the NoThreads map hijacks a busy
        // user-mode loop thread; the default remap of the same image (ForceRemap) drives the worker
        // path end to end. Runs on both x86 (WOW64 trampoline) and native x64 hijack paths.
        void SwitchesToWorkerAfterNoThreads( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            // The copied image reports its last DllMain reason to a block that survives unmap.
            auto reason = proc.memory().Allocate( sizeof( DWORD ), PAGE_READWRITE );
            AssertEx::NtSuccess( reason.status );
            AssertEx::NtSuccess( reason->Write<DWORD>( 0, 0 ) );

            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );
            pe::PEImage fixture;
            AssertEx::NtSuccess( fixture.Load( buf.get(), size, true ) );
            const auto entryPoint = fixture.ResolveRVAToVA( static_cast<uintptr_t>(fixture.entryPoint( 0 )) );
            AssertEx::IsNotZero( entryPoint );

            // Entry stub records the DllMain reason and returns TRUE, so attach and detach stay
            // trivial and controllable on both the hijack and the worker path.
            using namespace asmjit::x86;
            auto helper = AsmFactory::GetAssembler( fixture.mType() );
            auto& code = *helper->assembler();
            code.mov( (*helper)->zax(), reason->ptr() );
            if (fixture.mType() == mt_mod32)
                code.mov( edx, dword_ptr( esp, 8 ) );
            code.mov( dword_ptr( (*helper)->zax() ), edx );
            code.mov( eax, TRUE );
            if (fixture.mType() == mt_mod32)
                code.ret( 3 * sizeof( DWORD ) );
            else
                code.ret();
            auto entryCode = IAsmHelper::Finalize( code, 0 );
            AssertEx::NtSuccess( entryCode.status );
            AssertEx::IsTrue( entryPoint + entryCode->size() <= reinterpret_cast<uintptr_t>(buf.get() + size) );
            memcpy( reinterpret_cast<void*>(entryPoint), entryCode->data(), entryCode->size() );
            fixture.Release();

            // Main thread stays suspended, so give the NoThreads hijack a busy user-mode loop thread.
            auto loopCode = proc.memory().Allocate( 0x1000, PAGE_EXECUTE_READWRITE );
            AssertEx::NtSuccess( loopCode.status );
            const uint8_t jmpSelf[] = { 0xEB, 0xFE };
            AssertEx::NtSuccess( loopCode->Write( 0, sizeof( jmpSelf ), jmpSelf ) );
            auto loopThread = proc.threads().CreateNew( loopCode->ptr(), 0 );
            AssertEx::NtSuccess( loopThread.status );
            for (int i = 0; i < 100 && loopThread.result()->execTime() < 100000; ++i)
                Sleep( 5 );

            // NoThreads map hijacks the loop thread and creates no worker.
            auto noThreads = proc.mmap().MapImage( size, buf.get(), false, NoThreads | NoTLS | NoExceptions );
            AssertEx::NtSuccess( noThreads.status );
            AssertEx::IsNotNull( noThreads.result().get() );
            AssertEx::IsNull( proc.remote().getWorker().get(), L"NoThreads map created an RPC worker" );
            AssertEx::IsTrue( proc.remote().getExecThread()->id() == loopThread.result()->id(),
                L"NoThreads map did not hijack the loop thread" );
            const auto noThreadsBase = noThreads.result()->baseAddress;
            auto attached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( attached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_ATTACH, attached.result(), L"NoThreads image never attached" );

            // Default remap of the same image must create a worker and switch RPC to it, clearing the
            // hijack. A regression keeps getExecThread on the hijacked loop thread; before the x64
            // trampoline fix that routing also timed the map out and returned STATUS_PROCESS_IS_TERMINATING.
            AssertEx::NtSuccess( reason->Write<DWORD>( 0, 0 ) );
            auto onWorker = proc.mmap().MapImage( size, buf.get(), false, ForceRemap | NoTLS | NoExceptions );
            AssertEx::NtSuccess( onWorker.status );
            AssertEx::IsNotNull( onWorker.result().get() );
            const auto worker = proc.remote().getWorker();
            AssertEx::IsNotNull( worker.get(), L"Default map after NoThreads created no worker" );
            AssertEx::IsTrue( proc.remote().getExecThread() == worker,
                L"Default map after NoThreads kept routing through the hijack thread" );
            AssertEx::IsTrue( proc.remote().getExecThread()->id() != loopThread.result()->id(),
                L"Execution thread is still the hijacked loop thread" );
            const auto workerBase = onWorker.result()->baseAddress;
            attached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( attached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_ATTACH, attached.result(), L"Default remap never attached through the worker" );

            // Both images detach cleanly and their memory is released.
            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
            AssertEx::IsNull( proc.remote().getExecThread().get(), L"UnmapAllModules left an execution thread selected" );

            auto detached = proc.memory().Read<DWORD>( reason->ptr() );
            AssertEx::NtSuccess( detached.status );
            AssertEx::AreEqual<DWORD>( DLL_PROCESS_DETACH, detached.result(), L"Images never detached after the switch" );

            MEMORY_BASIC_INFORMATION64 region = { };
            AssertEx::NtSuccess( proc.memory().Query( noThreadsBase, &region ) );
            AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(region.State), L"NoThreads image memory after unmap" );
            region = { };
            AssertEx::NtSuccess( proc.memory().Query( workerBase, &region ) );
            AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(region.State), L"Worker image memory after unmap" );
        }

        void MapFromFile( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            // Initialize through a separate thread while the main thread stays suspended.
            NTSTATUS status = proc.CreateAndAttach( hostPath, true, false );
            AssertEx::NtSuccess( status );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( dllPath, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            auto g_loadDataPtr = proc.modules().GetExport( image.result(), "g_LoadData" );
            AssertEx::NtSuccess( g_loadDataPtr.status );
            AssertEx::IsNotZero( g_loadDataPtr->procAddress, L"g_LoadData export" );

            auto g_loadData = proc.memory().Read<DllLoadData>( g_loadDataPtr->procAddress );
            AssertEx::NtSuccess( g_loadData.status );

            ValidateDllLoad( g_loadData.result() );

            // The helper DLL has static TLS, so unmapping includes the loader TLS release step
            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
        }

        void MapFromMemory( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            auto[buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );

            Process& proc = _proc;
            NTSTATUS status = proc.CreateAndAttach( hostPath, true, false );
            AssertEx::NtSuccess( status );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( size, buf.get(), false, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            auto g_loadDataPtr = proc.modules().GetExport( image.result(), "g_LoadData" );
            AssertEx::NtSuccess( g_loadDataPtr.status );
            AssertEx::IsNotZero( g_loadDataPtr->procAddress, L"g_LoadData export" );

            auto g_loadData = proc.memory().Read<DllLoadData>( g_loadDataPtr->procAddress );
            AssertEx::NtSuccess( g_loadData.status );

            ValidateDllLoad( g_loadData.result() );
        }

        // Map the same image twice as two independent top-level images on one MMap (ForceRemap
        // skips the already-mapped check). Each would register the vectored handler on its own (x86
        // always; x64 only when inverted-function-table insertion fails), so the fix must leave at
        // most one shared handler and none after unmap. The handler code is the only copy of
        // 'handlerSig' in the target, so counting it counts the registered handlers.
        // If this build gives the images exception support without a VEH (an x64 image whose
        // inverted-function-table insertion succeeds registers none), the scan finds zero, which the
        // "at most one" assertion still accepts; the fix is then exercised only on the x86 target.
        void OneVEHPerMMap( const std::wstring& hostPath, const std::wstring& dllPath, std::vector<uint8_t> handlerSig )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto first = proc.mmap().MapImage( dllPath, ManualImports | ForceRemap, &MapCallback );
            AssertEx::NtSuccess( first.status );
            AssertEx::IsNotNull( first.result().get(), L"First mapped image" );

            auto second = proc.mmap().MapImage( dllPath, ManualImports | ForceRemap, &MapCallback );
            AssertEx::NtSuccess( second.status );
            AssertEx::IsNotNull( second.result().get(), L"Second mapped image" );

            PatternSearch sig( handlerSig );
            std::vector<ptr_t> hits;
            sig.SearchRemoteWhole( proc, false, 0, hits );

            // At most one shared handler for the whole MMap, no matter how many images need it.
            // Zero means this build gave the images exception support without a VEH (an x64 image
            // whose inverted-function-table insertion succeeds registers none); the invariant holds
            // either way. The buggy per-image registration leaves two here.
            Logger::WriteMessage( (L"VEH handlers found while two images are mapped: "
                + std::to_wstring( hits.size() ) + L"\n").c_str() );
            std::wstring mapped = L"at most one shared VEH handler while mapped, found "
                + std::to_wstring( hits.size() );
            AssertEx::IsTrue( hits.size() <= 1, mapped.c_str() );

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            hits.clear();
            sig.SearchRemoteWhole( proc, false, 0, hits );
            std::wstring unmapped = L"no VEH handler left registered after unmap, found "
                + std::to_wstring( hits.size() );
            AssertEx::IsTrue( hits.empty(), unmapped.c_str() );
        }

        ptr_t GetInvertedTableAddress( Process& proc, eModType type )
        {
            SymbolData symbols;
            AssertEx::NtSuccess( SymbolLoader( false ).Load( symbols ), L"Symbol loading failed" );

            const uint32_t rva = type == mt_mod64 ? symbols.LdrpInvertedFunctionTable64 : symbols.LdrpInvertedFunctionTable32;
            AssertEx::IsNotZero( rva, L"LdrpInvertedFunctionTable RVA" );

            auto ntdll = proc.modules().GetModule( L"ntdll.dll", LdrList, type );
            AssertEx::IsNotNull( ntdll.get(), L"Target ntdll" );
            return ntdll->baseAddress + rva;
        }

        bool FindInvertedTableEntry( Process& proc, eModType type, ptr_t imageBase, ptr_t& synthDir )
        {
            synthDir = 0;
            const ptr_t tableAddr = GetInvertedTableAddress( proc, type );

            auto inspect = [&]( auto table ) -> bool
            {
                AssertEx::NtSuccess( proc.memory().Read( tableAddr, sizeof( table ), &table ) );
                const ULONG count = table.Count < _countof( table.Entries ) ? table.Count : static_cast<ULONG>(_countof( table.Entries ));
                for (ULONG i = 0; i < count; i++)
                {
                    const auto& entry = table.Entries[i];
                    if (entry.ImageBase != imageBase)
                        continue;

                    synthDir = DecodeSyntheticExceptionDir( entry );
                    return true;
                }

                return false;
            };

            return type == mt_mod64
                ? inspect( _RTL_INVERTED_FUNCTION_TABLE8<DWORD64>() )
                : inspect( _RTL_INVERTED_FUNCTION_TABLE8<DWORD>() );
        }

        size_t CountFreedInvertedTableEntries( Process& proc, eModType type )
        {
            const ptr_t tableAddr = GetInvertedTableAddress( proc, type );

            auto countFreed = [&]( auto table ) -> size_t
            {
                AssertEx::NtSuccess( proc.memory().Read( tableAddr, sizeof( table ), &table ) );
                const ULONG count = table.Count < _countof( table.Entries ) ? table.Count : static_cast<ULONG>(_countof( table.Entries ));
                size_t freed = 0;
                for (ULONG i = 0; i < count; i++)
                {
                    MEMORY_BASIC_INFORMATION64 mbi = { };
                    AssertEx::NtSuccess( proc.memory().Query( table.Entries[i].ImageBase, &mbi ) );
                    if (mbi.State == MEM_FREE)
                        freed++;
                }

                return freed;
            };

            return type == mt_mod64
                ? countFreed( _RTL_INVERTED_FUNCTION_TABLE8<DWORD64>() )
                : countFreed( _RTL_INVERTED_FUNCTION_TABLE8<DWORD>() );
        }

        void InvertedTableRemovedOnUnmap( const std::wstring& hostPath, const std::wstring& dllPath, eModType type )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( dllPath, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            ptr_t synthDir = 0;
            AssertEx::IsTrue( FindInvertedTableEntry( proc, type, image.result()->baseAddress, synthDir ),
                              L"Mapped image missing from LdrpInvertedFunctionTable" );

            // TestDll32 has no SafeSEH table, so InsertInvertedFunctionTable allocates a synthetic directory for it
            if (type == mt_mod32)
            {
                AssertEx::IsNotZero( synthDir, L"Synthetic x86 ExceptionDirectory" );
                MEMORY_BASIC_INFORMATION64 mbi = { };
                AssertEx::NtSuccess( proc.memory().Query( synthDir, &mbi ) );
                AssertEx::AreEqual<DWORD>( MEM_COMMIT, static_cast<DWORD>(mbi.State), L"Synthetic ExceptionDirectory state while mapped" );
            }

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            ptr_t afterSynthDir = 0;
            AssertEx::IsFalse( FindInvertedTableEntry( proc, type, image.result()->baseAddress, afterSynthDir ),
                               L"Unmapped image stayed in LdrpInvertedFunctionTable" );

            if (synthDir != 0)
            {
                MEMORY_BASIC_INFORMATION64 mbi = { };
                AssertEx::NtSuccess( proc.memory().Query( synthDir, &mbi ) );
                AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(mbi.State), L"Synthetic ExceptionDirectory state after unmap" );
            }

            // Removing an image that is no longer in the table is an idempotent no-op
            AssertEx::AreEqual<NTSTATUS>( STATUS_SUCCESS, proc.nativeLdr().RemoveInvertedFunctionTable( *image.result() ) );
        }

        void InvertedTableRemovedOnFailedMap( const std::wstring& hostPath, const std::wstring& dllPath, eModType type )
        {
            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );

            // Point LoadConfig.SecurityCookie above the target's user address space (WriteProcessMemory
            // unprotects committed read-only sections, so an unmapped address is needed). EnableExceptions
            // inserts the image into LdrpInvertedFunctionTable first, then InitializeCookie fails writing
            // the cookie and triggers per-image rollback before imgMem is freed.
            pe::PEImage localPe;
            AssertEx::NtSuccess( localPe.Load( buf.get(), size, true ) );
            auto loadCfg = localPe.DirectoryAddress( IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG );
            AssertEx::IsNotZero( loadCfg, L"LoadConfig directory" );
            if (type == mt_mod64)
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY64>(loadCfg)->SecurityCookie = 0x8000000000000000ULL;
            else
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY32>(loadCfg)->SecurityCookie = 0xC0000000U;
            localPe.Release();

            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( size, buf.get(), false, NoFlags );
            AssertEx::IsFalse( NT_SUCCESS( image.status ), L"MapImage should fail in InitializeCookie" );

            AssertEx::IsZero( CountFreedInvertedTableEntries( proc, type ),
                              L"Failed mapping left a freed image in LdrpInvertedFunctionTable" );

            if (type == mt_mod32)
            {
                PatternSearch sig( handler32Sig );
                std::vector<ptr_t> hits;
                sig.SearchRemoteWhole( proc, false, 0, hits );
                AssertEx::IsTrue( hits.empty(), L"Failed first mapping left the shared VEH registered" );
            }
        }

        void ValidateDllLoad( const DllLoadData& data )
        {
            AssertEx::IsTrue( data.initialized, L"initialized" );
            AssertEx::IsFalse( data.deinitialized, L"deinitialized" );
            AssertEx::IsTrue( data.static_initialized, L"static_initialized" );
            AssertEx::IsTrue( data.static_thread_initialized, L"static_thread_initialized" );
            AssertEx::IsTrue( data.static_func_initialized, L"static_func_initialized" );
            AssertEx::IsFalse( data.seh_internal, L"seh_internal" );
            AssertEx::IsTrue( data.seh_external, L"seh_external" );
            AssertEx::IsFalse( data.ceh_internal, L"ceh_internal" );
            AssertEx::IsTrue( data.ceh_external, L"ceh_external" );
            AssertEx::IsFalse( data.ceh_uncaught, L"ceh_uncaught" );
        }

        std::pair<std::unique_ptr<uint8_t[]>, uint32_t> GetFileData( const std::wstring& path )
        {
            auto hFile = Handle( CreateFileW( path.c_str(), FILE_GENERIC_READ, 0x7, nullptr, OPEN_EXISTING, 0, nullptr ) );
            if (hFile)
            {
                uint32_t size = GetFileSize( hFile, nullptr );
                auto buf = std::make_unique<uint8_t[]>( size );

                DWORD bytes = 0;
                if (ReadFile( hFile, buf.get(), size, &bytes, nullptr ))
                    return std::make_pair( std::move( buf ), size );
            }

            return std::pair<std::unique_ptr<uint8_t[]>, uint32_t>();
        }

    private:
        Process _proc;
        static inline std::set<std::wstring> nativeMods, modList;

        // A stable, unpatched run from MExcept::_handler32 (the two fs-segment reads and the PEB
        // access), located past the 0xDEADDA7A / 0xDEADC0D2 placeholders the stub rewrites.
        static inline const std::vector<uint8_t> handler32Sig = {
            0x64, 0x8B, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x64, 0x8B, 0x0D, 0x30, 0x00, 0x00, 0x00,
            0x89, 0x5D, 0xF8, 0x8B, 0x81, 0xA4, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x06
        };
    };
}
