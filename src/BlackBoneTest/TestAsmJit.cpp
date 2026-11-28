#include "Common.h"

namespace Testing
{
    namespace
    {
        // Executable memory for code a test runs locally. It only allocates and publishes bytes:
        // each test method calls Finalize itself, so the method stays the first frame outside AsmJit.
        class ExecBuffer
        {
        public:
            explicit ExecBuffer( size_t capacity )
                : _size( capacity )
                , _ptr( VirtualAlloc( nullptr, capacity, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE ) )
            {
            }

            ~ExecBuffer()
            {
                if (_ptr)
                    VirtualFree( _ptr, 0, MEM_RELEASE );
            }

            ExecBuffer( const ExecBuffer& ) = delete;
            ExecBuffer& operator =( const ExecBuffer& ) = delete;

            void* ptr() const { return _ptr; }
            uint64_t base() const { return reinterpret_cast<uintptr_t>(_ptr); }

            bool Publish( const std::vector<uint8_t>& code )
            {
                if (!_ptr || code.size() > _size)
                    return false;

                memcpy( _ptr, code.data(), code.size() );
                return FlushInstructionCache( GetCurrentProcess(), _ptr, code.size() ) != FALSE;
            }

        private:
            size_t _size;
            void* _ptr;
        };
    }

    TEST_CLASS( AsmJIT )
    {
    public:
        TEST_METHOD( Add )
        {
            auto asmPtr = AsmFactory::GetAssembler();
            auto& a = *asmPtr;

            a.GenPrologue();
            a->add( a->zcx(), a->zdx() );
            a->mov( a->zax(), a->zcx() );
            a.GenEpilogue();

            ExecBuffer exec( a->code()->code_size() );
            AssertEx::IsTrue( exec.ptr() != nullptr );
            auto code = IAsmHelper::Finalize( *a.assembler(), exec.base() );
            AssertEx::NtSuccess( code.status );
            AssertEx::IsTrue( exec.Publish( *code ) );

            auto func = reinterpret_cast<intptr_t( __fastcall* )(intptr_t, intptr_t)>(exec.ptr());

            AssertEx::AreEqual( intptr_t( 15 ), func( 10, 5 ) );
            AssertEx::AreEqual( intptr_t( 5 ), func( 10, -5 ) );
        }

        TEST_METHOD( Call )
        {
            auto asmPtr = AsmFactory::GetAssembler();
            auto& a = *asmPtr;

            wchar_t buf[MAX_PATH] = { };

            a.GenPrologue();
            a.GenCall( reinterpret_cast<uintptr_t>(&GetModuleHandle), { ModuleName } );
            a.GenCall( reinterpret_cast<uintptr_t>(&GetModuleFileNameW), { a->zax(), buf, _countof( buf ) } );
            a.GenEpilogue();

            ExecBuffer exec( a->code()->code_size() );
            AssertEx::IsTrue( exec.ptr() != nullptr );
            auto code = IAsmHelper::Finalize( *a.assembler(), exec.base() );
            AssertEx::NtSuccess( code.status );
            AssertEx::IsTrue( exec.Publish( *code ) );

            auto func = reinterpret_cast<void(*)()>(exec.ptr());
            func();

            std::wstring name = Utils::ToLower( buf );
            AssertEx::AreNotEqual( name.npos, name.rfind( Utils::ToLower( ModuleName ) ) );
        }

#ifdef USE32
        TEST_METHOD( StructCallPreservesNonvolatileRegisters )
        {
            struct Payload
            {
                uint32_t first;
                uint32_t second;
                uint32_t third;
            };

            Payload payload = { 0x12345678, 0x9ABCDEF0, 0x13579BDF };
            Payload received = { };
            uint64_t returnValue = 0;
            uint64_t( __cdecl* callback )(Payload, Payload*) = []( Payload value, Payload* output ) -> uint64_t
            {
                *output = value;
                return 0x123456789ABCDEF0ull;
            };

            auto innerPtr = AsmFactory::GetAssembler();
            auto& inner = *innerPtr;
            std::vector<AsmVariant> args = { payload, &received };
            // Resolve the struct source locally, as RPC does for the target process.
            args.front().new_imm_val = reinterpret_cast<uintptr_t>(args.front().buf.data());

            inner.GenPrologue();
            inner.GenCall( reinterpret_cast<uintptr_t>(callback), args, cc_cdecl );
            inner.GenEpilogue();

            // The outer code embeds the inner code address, so the inner allocation must outlive the call below.
            ExecBuffer innerExec( inner->code()->code_size() );
            AssertEx::IsTrue( innerExec.ptr() != nullptr );
            auto innerCode = IAsmHelper::Finalize( *inner.assembler(), innerExec.base() );
            AssertEx::NtSuccess( innerCode.status );
            AssertEx::IsTrue( innerExec.Publish( *innerCode ) );

            auto outerPtr = AsmFactory::GetAssembler();
            auto& outer = *outerPtr;
            // Preserve the test caller independently of the prologue/epilogue under test.
            outer->push( asmjit::x86::esi );
            outer->push( asmjit::x86::edi );
            outer->mov( asmjit::x86::esi, 0x13572468 );
            outer->mov( asmjit::x86::edi, 0x24681357 );
            outer.GenCall( innerExec.ptr(), { } );
            outer->mov( asmjit::x86::ecx, reinterpret_cast<uintptr_t>(&returnValue) );
            outer->mov( asmjit::x86::dword_ptr( asmjit::x86::ecx ), asmjit::x86::eax );
            outer->mov( asmjit::x86::dword_ptr( asmjit::x86::ecx, 4 ), asmjit::x86::edx );
            outer->xor_( asmjit::x86::esi, 0x13572468 );
            outer->xor_( asmjit::x86::edi, 0x24681357 );
            outer->or_( asmjit::x86::esi, asmjit::x86::edi );
            outer->mov( asmjit::x86::eax, asmjit::x86::esi );
            outer->pop( asmjit::x86::edi );
            outer->pop( asmjit::x86::esi );
            outer->ret();

            ExecBuffer outerExec( outer->code()->code_size() );
            AssertEx::IsTrue( outerExec.ptr() != nullptr );
            auto outerCode = IAsmHelper::Finalize( *outer.assembler(), outerExec.base() );
            AssertEx::NtSuccess( outerCode.status );
            AssertEx::IsTrue( outerExec.Publish( *outerCode ) );

            auto func = reinterpret_cast<uint32_t(*)()>(outerExec.ptr());
            auto mismatch = func();

            AssertEx::AreEqual( payload.first, received.first );
            AssertEx::AreEqual( payload.second, received.second );
            AssertEx::AreEqual( payload.third, received.third );
            AssertEx::AreEqual( uint64_t( 0x123456789ABCDEF0ull ), returnValue );
            AssertEx::IsZero( mismatch, L"Struct marshaling must preserve ESI and EDI" );
        }
#endif

        TEST_METHOD( MultiCall )
        {
            auto asmPtr = AsmFactory::GetAssembler();
            auto& a = *asmPtr;

            a.EnableX64CallStack( false );
            auto skip = a->new_label();

            uint8_t writeBuf[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 0 };
            auto filePath = L"DummyFile_MultiCall.dat";
            DWORD bytes = 0;

            AsmStackAllocator stack( a.assembler() );
            ALLOC_STACK_VAR( stack, handle, HANDLE );

            a.GenPrologue();
            a->sub( a->zsp(), 0x48 );
            a.GenCall( reinterpret_cast<uintptr_t>(&CreateFileW), { a->zcx(), GENERIC_WRITE, 0x7, nullptr, CREATE_ALWAYS, 0, nullptr } );
            a->mov( handle, a->zax() );
            a->cmp( a->zax(), reinterpret_cast<uintptr_t>(INVALID_HANDLE_VALUE) );
            a->je( skip );
            a.GenCall( reinterpret_cast<uintptr_t>(&WriteFile), { handle, writeBuf, sizeof( writeBuf ), &bytes, nullptr } );
            a->test( a->zax(), a->zax() );
            a->jz( skip );
            a.GenCall( reinterpret_cast<uintptr_t>(&CloseHandle), { handle } );
            a->bind( skip );
            a->add( a->zsp(), 0x48 );
            a.GenEpilogue();
            
            ExecBuffer exec( a->code()->code_size() );
            AssertEx::IsTrue( exec.ptr() != nullptr );
            auto code = IAsmHelper::Finalize( *a.assembler(), exec.base() );
            AssertEx::NtSuccess( code.status );
            AssertEx::IsTrue( exec.Publish( *code ) );

            auto func = reinterpret_cast<BOOL( __fastcall * )(LPCWSTR)>(exec.ptr());
            BOOL b = func( filePath );
            AssertEx::IsTrue( b );

            // Check locally
            auto hFile = Handle( CreateFileW( filePath, GENERIC_READ, 0x7, nullptr, OPEN_EXISTING, FILE_DELETE_ON_CLOSE, nullptr ) );
            AssertEx::IsTrue( hFile );

            uint8_t readBuf[sizeof( writeBuf )] = { };
            b = ReadFile( hFile, readBuf, sizeof( readBuf ), &bytes, nullptr );

            AssertEx::IsTrue( b );
            AssertEx::AreEqual( static_cast<DWORD>(sizeof( readBuf )), bytes );
            AssertEx::IsZero( memcmp( writeBuf, readBuf, sizeof( readBuf ) ) );
        }

        TEST_METHOD( FinalizeAbsoluteTargetsAtBase )
        {
            // x86 encodes `E8 rel32`, and the displacement ends where the next instruction starts
            {
                const uint64_t base = 0x20000000;
                const uint32_t target = 0x10001000;

                auto a = AsmFactory::GetAssembler( AsmFactory::asm32 );
                (*a)->nop();
                (*a)->call( asmjit::imm( target ) );
                (*a)->ret();

                auto code = IAsmHelper::Finalize( *a->assembler(), base );
                AssertEx::NtSuccess( code.status );

                const auto& bytes = *code;
                AssertEx::AreEqual( uint8_t( 0xE8 ), bytes[1] );

                int32_t rel = 0;
                memcpy( &rel, &bytes[2], sizeof( rel ) );
                AssertEx::AreEqual( target, uint32_t( base + 6 + rel ) );
            }

            // x64 prefixes the call with an unused REX byte, so that it can be patched into an address-table call
            {
                const uint64_t base = 0x00007FF610000000ull;
                const uint64_t target = base - 0x1000000;

                auto a = AsmFactory::GetAssembler( AsmFactory::asm64 );
                (*a)->nop();
                (*a)->call( asmjit::imm( target ) );
                (*a)->ret();

                auto code = IAsmHelper::Finalize( *a->assembler(), base );
                AssertEx::NtSuccess( code.status );

                const auto& bytes = *code;
                AssertEx::AreEqual( uint8_t( 0xE8 ), bytes[2] );

                int32_t rel = 0;
                memcpy( &rel, &bytes[3], sizeof( rel ) );
                AssertEx::AreEqual( target, base + 7 + rel );
            }

            // x86 [label] is an absolute address, so it moves with the base
            {
                const uint64_t base = 0x30000000;

                auto a = AsmFactory::GetAssembler( AsmFactory::asm32 );
                (*a)->nop();
                (*a)->nop();
                (*a)->nop();

                auto label = (*a)->new_label();
                const size_t labelOffset = (*a)->offset();
                (*a)->bind( label );
                (*a)->mov( asmjit::x86::ecx, asmjit::x86::dword_ptr( label ) );
                (*a)->ret();

                auto code = IAsmHelper::Finalize( *a->assembler(), base );
                AssertEx::NtSuccess( code.status );

                // mov ecx, [disp32] is `8B 0D disp32`
                const auto& bytes = *code;
                AssertEx::AreEqual( uint8_t( 0x8B ), bytes[labelOffset] );

                uint32_t address = 0;
                memcpy( &address, &bytes[labelOffset + 2], sizeof( address ) );
                AssertEx::AreEqual( uint32_t( base + labelOffset ), address );
            }
        }

        TEST_METHOD( FinalizeUnboundLabel )
        {
            auto a = AsmFactory::GetAssembler( AsmFactory::asm64 );
            (*a)->jmp( (*a)->new_label() );
            (*a)->ret();

            auto code = IAsmHelper::Finalize( *a->assembler(), 0x10000000 );
            AssertEx::AreEqual( STATUS_UNSUCCESSFUL, code.status );
            AssertEx::IsFalse( code.result_data.has_value() );
        }

        TEST_METHOD( FinalizeKnownBase )
        {
            constexpr uint64_t knownBase = 0x10000000;

            // The holder is not owned by a helper: it already knows its base before the code is emitted
            auto finalize = []( uint64_t base )
            {
                asmjit::CodeHolder holder;
                AssertEx::IsTrue( holder.init( asmjit::Environment( asmjit::Arch::kX64 ), knownBase ) == asmjit::Error::kOk );

                asmjit::x86::Assembler assembler;
                AssertEx::IsTrue( holder.attach( &assembler ) == asmjit::Error::kOk );

                assembler.mov( asmjit::x86::eax, 1 );
                assembler.ret();

                return IAsmHelper::Finalize( assembler, base );
            };

            auto other = finalize( knownBase + 0x1000 );
            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, other.status );
            AssertEx::IsFalse( other.result_data.has_value() );

            auto same = finalize( knownBase );
            AssertEx::NtSuccess( same.status );
            AssertEx::IsTrue( same.result_data.has_value() );
        }

        TEST_METHOD( FinalizeRelocationOutOfRange )
        {
            constexpr uint64_t target = 0x10000;

            // An absolute conditional jump has no address-table form, so its displacement must fit 32 bits
            auto distant = AsmFactory::GetAssembler( AsmFactory::asm64 );
            (*distant)->jz( asmjit::imm( target ) );
            (*distant)->ret();

            auto code = IAsmHelper::Finalize( *distant->assembler(), 0x00007FF600000000ull );
            AssertEx::AreEqual( STATUS_UNSUCCESSFUL, code.status );
            AssertEx::IsFalse( code.result_data.has_value() );

            // The same code finalizes next to its target, so the failure above comes from the distance
            auto adjacent = AsmFactory::GetAssembler( AsmFactory::asm64 );
            (*adjacent)->jz( asmjit::imm( target ) );
            (*adjacent)->ret();

            AssertEx::NtSuccess( IAsmHelper::Finalize( *adjacent->assembler(), 0x20000 ).status );
        }

        TEST_METHOD( FinalizeUnattachedAssembler )
        {
            asmjit::x86::Assembler detached;

            auto code = IAsmHelper::Finalize( detached, 0x10000000 );
            AssertEx::AreEqual( STATUS_INVALID_PARAMETER, code.status );
            AssertEx::IsFalse( code.result_data.has_value() );
        }
    };
}