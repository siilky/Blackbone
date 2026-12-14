#include "Common.h"

#include <BlackBone/Asm/AsmFactory.h>

#include <memory>
#include <vector>

namespace Testing
{
    namespace
    {
        // RWX buffer holding hand-written machine code used as a hook target. Writing the prologue by
        // hand keeps it identical across build configurations and both architectures, which the
        // compiler-emitted prologue of a C++ function does not guarantee.
        class CodeBuffer
        {
        public:
            explicit CodeBuffer( const uint8_t* code, size_t size, size_t capacity = 0x1000 )
                : _ptr( static_cast<uint8_t*>(VirtualAlloc( nullptr, capacity, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE )) )
            {
                if (_ptr && code && size <= capacity)
                {
                    memcpy( _ptr, code, size );
                    FlushInstructionCache( GetCurrentProcess(), _ptr, size );
                }
            }

            ~CodeBuffer()
            {
                if (_ptr)
                    VirtualFree( _ptr, 0, MEM_RELEASE );
            }

            CodeBuffer( const CodeBuffer& ) = delete;
            CodeBuffer& operator =( const CodeBuffer& ) = delete;

            uint8_t* ptr() const { return _ptr; }
            ptr_t    addr() const { return reinterpret_cast<uintptr_t>(_ptr); }

        private:
            uint8_t* _ptr;
        };

        // Emit a detour that replaces the target with `mov eax, value; ret`. It returns to the caller
        // without touching the relocated prologue, so a hooked call observably yields `value`.
        AsmHelperPtr MakeReturnDetour( uint32_t value )
        {
            auto asmp = AsmFactory::GetAssembler();
            (*asmp)->mov( asmjit::x86::eax, value );
            (*asmp)->ret();
            return asmp;
        }

        // mov eax, 0x1234; ret  -- identical encoding on x86 and x64; returns 0x1234.
        constexpr uint8_t kReturn0x1234[] = { 0xB8, 0x34, 0x12, 0x00, 0x00, 0xC3 };
        constexpr int     kOriginalResult = 0x1234;
        constexpr int     kHookedResult = 0xBEEF;

        DWORD ProtectionAt( const void* p )
        {
            MEMORY_BASIC_INFORMATION mbi = { };
            VirtualQuery( p, &mbi, sizeof( mbi ) );
            return mbi.Protect;
        }

        // Reserve the closest block to an address, return where it landed, and release it again.
        ptr_t ClosestAddr( ProcessMemory& mem, ptr_t desired )
        {
            auto block = mem.AllocateClosest( 0x1000, PAGE_EXECUTE_READWRITE, desired );
            if (!block)
                return 0;

            ptr_t addr = block.result().ptr();
            block.result().Free();
            return addr;
        }

        // Carve a controlled layout: reserve a 3 MiB range, release it, then re-occupy only a 512 KiB
        // block in its middle. Both sides of that block are then known-free regardless of the rest of
        // the address space, so the nearest free granule to a target inside the block is on whichever
        // side is closer - the signal these tests need without depending on ambient memory. The caller
        // frees occ; occ is null if setup lost the race for the freed range.
        struct OccupiedWithFreeSides { LPVOID occ; ptr_t occBase; size_t occSize; };

        OccupiedWithFreeSides MakeOccupiedWithFreeSides()
        {
            constexpr size_t total = 0x300000, occSize = 0x80000;
            auto* reserve = VirtualAlloc( nullptr, total, MEM_RESERVE, PAGE_NOACCESS );
            if (!reserve)
                return { nullptr, 0, 0 };

            const ptr_t base = reinterpret_cast<uintptr_t>(reserve);
            VirtualFree( reserve, 0, MEM_RELEASE );

            const ptr_t occBase = base + 0x100000;
            auto* occ = VirtualAlloc( reinterpret_cast<LPVOID>(static_cast<uintptr_t>(occBase)), occSize,
                                      MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE );
            return { occ, occBase, occSize };
        }
    }

    TEST_CLASS( RemoteLocalHookTest )
    {
    public:
        TEST_METHOD_INITIALIZE( AttachSelf )
        {
            AssertEx::NtSuccess( _proc.Attach( GetCurrentProcessId() ) );
        }

        // PrepareHook() publishes the trampoline block before SetHook() patches the prologue.
        TEST_METHOD( PrepareHookExposesBlock )
        {
            CodeBuffer target( kReturn0x1234, sizeof( kReturn0x1234 ) );
            RemoteLocalHook hook( _proc );

            AssertEx::NtSuccess( hook.PrepareHook( target.addr(), sizeof( kReturn0x1234 ) ) );

            AssertEx::IsNotZero( hook.thunkAddress() );
            AssertEx::IsNotZero( hook.blockAddress() );
            AssertEx::IsNotZero( hook.blockSize() );
            AssertEx::IsFalse( hook.isHooked() );

            // PrepareHook() must not touch the target prologue.
            AssertEx::AreEqual( uint8_t( 0xB8 ), target.ptr()[0] );
        }

        // A failed PrepareHook() frees the block and leaves every accessor at zero.
        TEST_METHOD( FailedPrepareHookZeroesBlock )
        {
            const uint8_t retOnly[] = { 0xC3 };
            CodeBuffer target( retOnly, sizeof( retOnly ) );
            RemoteLocalHook hook( _proc );

            AssertEx::IsFalse( NT_SUCCESS( hook.PrepareHook( target.addr(), sizeof( kReturn0x1234 ) ) ) );

            AssertEx::IsZero( hook.thunkAddress() );
            AssertEx::IsZero( hook.blockAddress() );
            AssertEx::IsZero( hook.blockSize() );
        }

        // SetHook() redirects the call through a near jmp, and Disable() restores the exact prologue
        // while keeping the block mapped.
        TEST_METHOD( SetHookRedirectsAndDisableRestores )
        {
            CodeBuffer target( kReturn0x1234, sizeof( kReturn0x1234 ) );
            uint8_t original[sizeof( kReturn0x1234 )];
            memcpy( original, target.ptr(), sizeof( original ) );

            auto fn = reinterpret_cast<int(*)()>(target.ptr());
            AssertEx::AreEqual( kOriginalResult, fn() );

            RemoteLocalHook hook( _proc );
            auto detour = MakeReturnDetour( kHookedResult );
            AssertEx::NtSuccess( hook.SetHook( target.addr(), *detour->assembler() ) );
            AssertEx::IsTrue( hook.isHooked() );

            // Same-process targets sit within +/-2 GiB of the trampoline, so the prologue is patched
            // with a 5-byte near jmp (E9 rel32) that lands on the block.
            AssertEx::AreEqual( uint8_t( 0xE9 ), target.ptr()[0] );
            int32_t rel = 0;
            memcpy( &rel, target.ptr() + 1, sizeof( rel ) );
            const int32_t expected = static_cast<int32_t>(static_cast<int64_t>(hook.blockAddress()) - (static_cast<int64_t>(target.addr()) + 5));
            AssertEx::AreEqual( expected, rel );

            AssertEx::AreEqual( kHookedResult, fn() );

            AssertEx::NtSuccess( hook.Disable() );
            AssertEx::IsFalse( hook.isHooked() );
            AssertEx::IsZero( memcmp( original, target.ptr(), sizeof( original ) ) );
            AssertEx::IsNotZero( hook.blockAddress() );
            AssertEx::AreEqual( kOriginalResult, fn() );
        }

        // Free() refuses to release the still-live trampoline while hooked, and succeeds once Disable()
        // has removed the detour.
        TEST_METHOD( FreeFailsWhileHookedSucceedsAfterDisable )
        {
            CodeBuffer target( kReturn0x1234, sizeof( kReturn0x1234 ) );
            RemoteLocalHook hook( _proc );
            auto detour = MakeReturnDetour( kHookedResult );
            AssertEx::NtSuccess( hook.SetHook( target.addr(), *detour->assembler() ) );

            AssertEx::AreEqual( STATUS_INVALID_DEVICE_STATE, hook.Free() );
            AssertEx::IsTrue( hook.isHooked() );
            AssertEx::IsNotZero( hook.blockAddress() );

            AssertEx::NtSuccess( hook.Disable() );
            AssertEx::NtSuccess( hook.Free() );
            AssertEx::IsZero( hook.blockAddress() );
        }

        // Release() disowns a still-installed detour: the remote block stays mapped after destruction.
        TEST_METHOD( ReleaseKeepsActiveBlockMapped )
        {
            CodeBuffer target( kReturn0x1234, sizeof( kReturn0x1234 ) );
            ptr_t block = 0;
            {
                RemoteLocalHook hook( _proc );
                auto detour = MakeReturnDetour( kHookedResult );
                AssertEx::NtSuccess( hook.SetHook( target.addr(), *detour->assembler() ) );

                block = hook.blockAddress();
                AssertEx::IsNotZero( block );

                hook.Release();
                AssertEx::IsZero( hook.blockAddress() );
            }

            // Release() disowned a still-live detour, so ProcessMemory keeps the arena mapped at
            // teardown; free it here. This single hook's block is the arena base, so releasing it
            // drops the whole arena.
            AssertEx::AreEqual<DWORD>( MEM_COMMIT, StateAt( block ) );
            VirtualFree( reinterpret_cast<LPVOID>(block), 0, MEM_RELEASE );
        }

        // Release() after Disable() keeps the trampoline mapped as well.
        TEST_METHOD( ReleaseKeepsDisabledBlockMapped )
        {
            CodeBuffer target( kReturn0x1234, sizeof( kReturn0x1234 ) );
            ptr_t block = 0;
            {
                RemoteLocalHook hook( _proc );
                auto detour = MakeReturnDetour( kHookedResult );
                AssertEx::NtSuccess( hook.SetHook( target.addr(), *detour->assembler() ) );
                AssertEx::NtSuccess( hook.Disable() );

                block = hook.blockAddress();
                AssertEx::IsNotZero( block );

                hook.Release();
                AssertEx::IsZero( hook.blockAddress() );
            }

            // Disable() restored the prologue but Release() disowned the detour without dropping the arena
            // liveness count (only Free() does), so ProcessMemory keeps the arena mapped at teardown; free it
            // here. This single hook's block is the arena base, so releasing it drops the whole arena.
            AssertEx::AreEqual<DWORD>( MEM_COMMIT, StateAt( block ) );
            VirtualFree( reinterpret_cast<LPVOID>(block), 0, MEM_RELEASE );
        }

        // A prologue shorter than the hook jump (a terminator or an undecodable byte reached before
        // enough bytes accumulate) must fail without patching the target.
        TEST_METHOD( ShortPrologueFailsLeavingTargetUnchanged )
        {
            const uint8_t retOnly[] = { 0xC3 };                 // ret
            const uint8_t int3Only[] = { 0xCC };                // int3
            const uint8_t invalidOp[] = { 0x0F, 0x04 };         // undecodable two-byte opcode
            const uint8_t nopThenRet[] = { 0x90, 0xC3 };        // one byte, then ret before 5 accumulate

            struct Case { const uint8_t* code; size_t size; const wchar_t* name; };
            const Case cases[] = {
                { retOnly,    sizeof( retOnly ),    L"ret" },
                { int3Only,   sizeof( int3Only ),   L"int3" },
                { invalidOp,  sizeof( invalidOp ),  L"invalid opcode" },
                { nopThenRet, sizeof( nopThenRet ), L"nop; ret" },
            };

            for (const auto& c : cases)
            {
                CodeBuffer target( c.code, c.size );
                uint8_t original[16];
                memcpy( original, target.ptr(), sizeof( original ) );

                RemoteLocalHook hook( _proc );
                auto detour = MakeReturnDetour( kHookedResult );
                NTSTATUS status = hook.SetHook( target.addr(), *detour->assembler() );

                AssertEx::IsFalse( NT_SUCCESS( status ), c.name );
                AssertEx::IsFalse( hook.isHooked(), c.name );
                AssertEx::IsZero( hook.blockAddress(), c.name );
                AssertEx::IsZero( memcmp( original, target.ptr(), sizeof( original ) ), c.name );
            }
        }

        // A hook whose jump straddles a page boundary must restore each spanned page to its own
        // original protection, not the first page's, on both SetHook() and Disable().
        TEST_METHOD( PageBoundaryRestoresPerPageProtection )
        {
            SYSTEM_INFO si = { };
            GetSystemInfo( &si );
            const DWORD pg = si.dwPageSize;

            auto* base = static_cast<uint8_t*>(VirtualAlloc( nullptr, size_t( pg ) * 2, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE ));
            AssertEx::IsTrue( base != nullptr );

            // Place the prologue so the 5-byte jmp spans the page boundary (2 bytes on page 1, 3 on page 2).
            uint8_t* address = base + pg - 2;
            memcpy( address, kReturn0x1234, sizeof( kReturn0x1234 ) );
            FlushInstructionCache( GetCurrentProcess(), address, sizeof( kReturn0x1234 ) );

            // Give the two pages distinct, execute-free protections so protection casting cannot alter
            // them and a whole-span restore would visibly clobber page 2.
            DWORD old = 0;
            AssertEx::IsTrue( VirtualProtect( base, pg, PAGE_READONLY, &old ) != FALSE );
            AssertEx::IsTrue( VirtualProtect( base + pg, pg, PAGE_READWRITE, &old ) != FALSE );

            {
                RemoteLocalHook hook( _proc );
                auto detour = MakeReturnDetour( kHookedResult );
                AssertEx::NtSuccess( hook.SetHook( reinterpret_cast<uintptr_t>(address), *detour->assembler() ) );

                AssertEx::AreEqual<DWORD>( PAGE_READONLY, ProtectionAt( base ) );
                AssertEx::AreEqual<DWORD>( PAGE_READWRITE, ProtectionAt( base + pg ) );

                AssertEx::NtSuccess( hook.Disable() );

                AssertEx::AreEqual<DWORD>( PAGE_READONLY, ProtectionAt( base ) );
                AssertEx::AreEqual<DWORD>( PAGE_READWRITE, ProtectionAt( base + pg ) );
            }

            VirtualFree( base, 0, MEM_RELEASE );
        }

        // Several hooks whose targets share one module must draw their trampolines from a single
        // reserved arena. If each still reserved its own granule, the blocks would span N * 64 KiB;
        // packed into one arena they fit a single 64 KiB window.
        TEST_METHOD( NearbyHooksShareOneArena )
        {
            constexpr int N = 7;
            constexpr ptrdiff_t stride = 0x40;

            CodeBuffer region( kReturn0x1234, sizeof( kReturn0x1234 ) );
            for (int i = 1; i < N; i++)
                memcpy( region.ptr() + i * stride, kReturn0x1234, sizeof( kReturn0x1234 ) );

            std::vector<std::unique_ptr<RemoteLocalHook>> hooks;
            ptr_t lo = ~ptr_t( 0 ), hi = 0;
            for (int i = 0; i < N; i++)
            {
                auto hook = std::make_unique<RemoteLocalHook>( _proc );
                AssertEx::NtSuccess( hook->PrepareHook( region.addr() + i * stride, sizeof( kReturn0x1234 ) ) );

                lo = min( lo, hook->blockAddress() );
                hi = max( hi, hook->blockAddress() + hook->blockSize() );
                hooks.push_back( std::move( hook ) );
            }

            AssertEx::IsTrue( hi - lo <= 0x10000, L"trampolines were not packed into one arena" );
        }

        // AllocateClosest must probe the side nearer an unaligned target. With the target in the top
        // granule of an occupied block whose two sides are free, the nearer free space is just above it,
        // so the block must land above the target instead of marching down across the whole block. This
        // is the case the signed distance fix repairs: the old unsigned (right - desired) wrapped and
        // always scanned left.
        TEST_METHOD( UnalignedTargetWithFreeAboveGoesRight )
        {
            auto sb = MakeOccupiedWithFreeSides();
            AssertEx::IsTrue( sb.occ != nullptr );

            const ptr_t desired = sb.occBase + sb.occSize - 0x8000 + 0x40;   // unaligned, near the top edge
            const ptr_t addr = ClosestAddr( _proc.memory(), desired );
            VirtualFree( sb.occ, 0, MEM_RELEASE );

            AssertEx::IsNotZero( addr );
            AssertEx::IsTrue( addr > desired, L"closest allocation marched to the far side of an unaligned target" );
        }

        // Inverse side: nearer free space below an unaligned target. The block must land below it,
        // guarding the fix against over-correcting into an always-scan-right choice.
        TEST_METHOD( UnalignedTargetWithFreeBelowGoesLeft )
        {
            auto sb = MakeOccupiedWithFreeSides();
            AssertEx::IsTrue( sb.occ != nullptr );

            const ptr_t desired = sb.occBase + 0x40;   // unaligned, near the bottom edge
            const ptr_t addr = ClosestAddr( _proc.memory(), desired );
            VirtualFree( sb.occ, 0, MEM_RELEASE );

            AssertEx::IsNotZero( addr );
            AssertEx::IsTrue( addr < desired, L"closest allocation ignored the nearer free space below the target" );
        }

    private:
        static DWORD StateAt( ptr_t p )
        {
            MEMORY_BASIC_INFORMATION mbi = { };
            VirtualQuery( reinterpret_cast<LPCVOID>(p), &mbi, sizeof( mbi ) );
            return mbi.State;
        }

        Process _proc;
    };
}
