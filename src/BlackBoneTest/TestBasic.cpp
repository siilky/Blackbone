#include "Common.h"
#include <sddl.h>

namespace Testing
{		
    TEST_MODULE_INITIALIZE( ModuleInit )
    {
        InitializeOnce();

        // Manual mapping needs ntdll symbols; the run allows the symbol server once for all tests
        LoadSymbols( true );
    }

    TEST_CLASS( Generic )
    {
    public:
        TEST_METHOD_INITIALIZE( ClassInitialize )
        {
            AssertEx::NtSuccess( _proc.Attach( GetCurrentProcessId() ) );
        }

        TEST_METHOD( InitializeOnceOptions )
        {
            // Module initialization fixed the default options for the process
            AssertEx::IsTrue( InitializeOnce() );
            AssertEx::IsFalse( InitializeOnce( None ) );
        }

        TEST_METHOD( PEB )
        {
            _PEB32 peb32 = { };
            _PEB64 peb64 = { };

            auto ppeb32 = _proc.core().peb32( &peb32 );
            auto ppeb64 = _proc.core().peb64( &peb64 );

            AssertEx::IsNotZero( ppeb64 );
            AssertEx::IsNotZero( peb64.Ldr );

            if (_proc.barrier().targetWow64)
            {
                AssertEx::IsNotZero( ppeb32 );
                AssertEx::IsNotZero( peb32.Ldr );
            }
        }

        TEST_METHOD( TEB )
        {
            _TEB32 teb32 = { };
            _TEB64 teb64 = { };

            auto pteb32 = _proc.threads().getMain()->teb( &teb32 );
            auto pteb64 = _proc.threads().getMain()->teb( &teb64 );

            AssertEx::IsNotZero( pteb64 );
            AssertEx::IsNotZero( teb64.ClientId.UniqueThread );

            if (_proc.barrier().targetWow64)
            {
                AssertEx::IsNotZero( pteb32 );
                AssertEx::IsNotZero( teb32.ClientId.UniqueThread );
                AssertEx::IsNotZero( teb32.ClientId.UniqueThread );
            }
        }

        static DWORD CALLBACK VoidFn( void* )
        {
            return 0;
        }

        TEST_METHOD( InvalidHandles )
        {
            Process baseProc;
            baseProc.CreateAndAttach( GetTestHelperHost32() );

            Process proc1;
            AssertEx::NtSuccess( proc1.Attach( baseProc.pid(), PROCESS_ALL_ACCESS & ~PROCESS_CREATE_THREAD ) );
            AssertEx::AreEqual( STATUS_ACCESS_DENIED, proc1.threads().CreateNew( reinterpret_cast<ptr_t>(&VoidFn), 0 ).status );

            Process proc2;
            AssertEx::NtSuccess( proc2.Attach( baseProc.pid(), PROCESS_ALL_ACCESS & ~PROCESS_VM_READ ) );

            PEB_T peb = { };
            AssertEx::IsNotZero( proc2.core().peb( &peb ) );
            AssertEx::IsZero( peb.ImageBaseAddress );
            AssertEx::AreEqual( STATUS_ACCESS_DENIED, LastNtStatus() );

            baseProc.Terminate();
        }

        TEST_METHOD( AttachOnce )
        {
            Process proc;

            // Failed attempts leave the object unattached
            AssertEx::IsFalse( NT_SUCCESS( proc.Attach( 0xFFFFFFFC ) ) );
            AssertEx::AreEqual( STATUS_NOT_FOUND, proc.Attach( L"no-such-process.exe" ) );
            AssertEx::IsFalse( NT_SUCCESS( proc.CreateAndAttach( GetTestHelperDir() + L"\\no-such-file.exe" ) ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.Attach( static_cast<HANDLE>(nullptr) ) );
            AssertEx::AreEqual( 0ul, proc.pid() );
            AssertEx::NtSuccess( proc.Attach( GetCurrentProcessId() ) );

            AssertEx::AreEqual( STATUS_ALREADY_INITIALIZED, proc.Attach( GetCurrentProcessId() ) );
            AssertEx::AreEqual( STATUS_ALREADY_INITIALIZED, proc.Attach( L"no-such-process.exe" ) );

            // A rejected handle stays owned by the caller
            HANDLE handle = OpenProcess( PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId() );
            AssertEx::AreEqual( STATUS_ALREADY_INITIALIZED, proc.Attach( handle ) );
            AssertEx::AreEqual( GetCurrentProcessId(), GetProcessId( handle ) );
            CloseHandle( handle );

            // The helper path is valid, so only the guard keeps CreateAndAttach from starting it
            auto helpers = Process::EnumByName( L"TestHelper32.exe" ).size();
            AssertEx::AreEqual( STATUS_ALREADY_INITIALIZED, proc.CreateAndAttach( GetTestHelperHost32(), true, false ) );
            AssertEx::AreEqual( helpers, Process::EnumByName( L"TestHelper32.exe" ).size() );

            AssertEx::AreEqual( GetCurrentProcessId(), proc.pid() );
        }

        TEST_METHOD( AttachOwnHandleReopenFails )
        {
            HANDLE handle = OpenProcess( PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId() );
            AssertEx::IsTrue( handle != nullptr );

            DWORD size = 0;
            GetKernelObjectSecurity( GetCurrentProcess(), DACL_SECURITY_INFORMATION, nullptr, 0, &size );
            std::vector<uint8_t> savedDacl( size );
            AssertEx::IsTrue( GetKernelObjectSecurity( GetCurrentProcess(), DACL_SECURITY_INFORMATION, savedDacl.data(), size, &size ) != FALSE );

            // Restores the process DACL even when an assertion unwinds the test
            struct DaclRestore
            {
                std::vector<uint8_t>& dacl;
                ~DaclRestore() { SetKernelObjectSecurity( GetCurrentProcess(), DACL_SECURITY_INFORMATION, dacl.data() ); }
            };

            Process proc;
            NTSTATUS status = STATUS_SUCCESS;

            {
                DaclRestore restore { savedDacl };

                // The owner may only query limited information, so the full-access reopen is denied
                PSECURITY_DESCRIPTOR sd = nullptr;
                AssertEx::IsTrue( ConvertStringSecurityDescriptorToSecurityDescriptorW( L"D:(A;;0x1000;;;OW)", SDDL_REVISION_1, &sd, nullptr ) != FALSE );
                BOOL applied = SetKernelObjectSecurity( GetCurrentProcess(), DACL_SECURITY_INFORMATION, sd );
                LocalFree( sd );
                AssertEx::IsTrue( applied != FALSE );

                // SeDebugPrivilege of an elevated host bypasses the DACL, so the failure cannot be produced
                HANDLE full = OpenProcess( PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId() );
                if (full)
                {
                    CloseHandle( full );
                    CloseHandle( handle );
                    Logger::WriteMessage( "Skipped: the process DACL does not restrict this host" );
                    return;
                }

                AssertEx::AreEqual( DWORD( ERROR_ACCESS_DENIED ), GetLastError() );
                status = proc.Attach( handle );
            }

            // A failed attach neither attaches nor takes the caller's handle
            AssertEx::AreEqual( STATUS_ACCESS_DENIED, status );
            AssertEx::AreEqual( 0ul, proc.pid() );
            AssertEx::AreEqual( GetCurrentProcessId(), GetProcessId( handle ) );

            // The object stays retryable and owns the handle after success
            AssertEx::NtSuccess( proc.Attach( handle ) );
            AssertEx::AreEqual( GetCurrentProcessId(), proc.pid() );
        }

        TEST_METHOD( TerminateStatus )
        {
            Process proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost(), true, false ) );

            // A successful TerminateProcess leaves a stale thread status in place
            SetLastNtStatus( STATUS_ACCESS_DENIED );
            AssertEx::NtSuccess( proc.Terminate() );
        }

        TEST_METHOD( Unattached )
        {
            Process proc;
            uint8_t byte = 0;

            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().Read( 0x10000, sizeof( byte ), &byte ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().Read( 0x10000, sizeof( byte ), &byte, true ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().Allocate( 0x1000 ).status );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().remote().Map( false ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().remote().Map( 0x10000, 0x1000 ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().remote().Unmap() );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.memory().remote().Unmap( 0x10000, 0x1000 ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.remote().CreateRPCEnvironment( Worker_None, true ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.hooks().Apply( RemoteHook::int3, 0x10000, nullptr ) );
            AssertEx::AreEqual( STATUS_INVALID_HANDLE, proc.EnumHandles().status );
            AssertEx::IsTrue( proc.threads().getAll().empty() );
            AssertEx::IsTrue( proc.modules().GetMainModule() == nullptr );

            // Discovery before Attach would cache zero loader addresses for the later target
            AssertEx::IsFalse( proc.nativeLdr().Init( mt_mod64 ) );
        }

        TEST_METHOD( ExecWithoutEnvironment )
        {
            // Running this code would write its result through the unallocated _userData
            uint8_t code[] = { 0xC3 };
            uint64_t result = 0;

            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, _proc.remote().ExecInNewThread( code, sizeof( code ), result ) );
            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, _proc.remote().ExecInWorkerThread( code, sizeof( code ), result ) );

            auto thread = _proc.threads().getMain();
            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, _proc.remote().ExecInAnyThread( code, sizeof( code ), result, thread ) );
        }

        TEST_METHOD( LdrReferenceWithoutEnvironment )
        {
            // The loader heap allocation and the module tree insertion both run in the worker thread
            NtLdrEntry entry;
            entry.baseAddress = 0x10000;
            entry.name = L"unused.dll";
            entry.fullPath = L"C:\\unused.dll";
            entry.size = 0x1000;
            entry.type = sizeof( void* ) == sizeof( uint64_t ) ? mt_mod64 : mt_mod32;
            entry.ldrPtr = 0;
            entry.manual = true;
            entry.flags = Ldr_ModList;

            AssertEx::IsFalse( _proc.nativeLdr().CreateNTReference( entry ) );
            AssertEx::IsZero( entry.ldrPtr );
        }

        TEST_METHOD( UnloadTlsWithoutEnvironment )
        {
            // UnloadTLS no longer creates its own RPC environment; without one the worker-thread
            // call reports STATUS_INVALID_PARAMETER instead of silently spinning up a thread
            NtLdrEntry entry;
            entry.baseAddress = 0x10000;
            entry.ldrPtr = 0x20000;     // non-zero so it passes the "no loader entry" guard
            entry.type = sizeof( void* ) == sizeof( uint64_t ) ? mt_mod64 : mt_mod32;

            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, _proc.nativeLdr().UnloadTLS( entry ) );
        }

        TEST_METHOD( UnlinkWithoutEnvironment )
        {
            // Unlink's tree removal needs the worker RPC environment. Without one Unlink reports
            // the failure before touching the loader lists, even when a loader entry is present,
            // instead of half-unlinking the module and failing midway.
            NtLdrEntry entry;
            entry.baseAddress = 0x10000;
            entry.size = 0x1000;
            entry.ldrPtr = 0x20000;     // a loader entry is present; Unlink must still refuse without RPC
            entry.type = sizeof( void* ) == sizeof( uint64_t ) ? mt_mod64 : mt_mod32;

            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, _proc.nativeLdr().Unlink( entry ) );
        }

    private:
        Process _proc;
    };
}