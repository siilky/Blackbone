#pragma once

#include "AsmVariant.hpp"
#include "AsmStack.hpp"
#include "../Include/CallResult.h"
#include "../Include/Macro.h"
#include "../Misc/Trace.hpp"

#include <cassert>
#include <initializer_list>
#include <new>
#include <vector>

namespace blackbone
{
    //
    // Function calling convention
    //
    enum eCalligConvention
    {
        cc_cdecl,       // cdecl
        cc_stdcall,     // stdcall
        cc_thiscall,    // thiscall
        cc_fastcall     // fastcall
    };

    //
    // Function return type
    // Do not change numeric values!
    //
    enum eReturnType
    {
        rt_int32  = 4,  // 32bit value
        rt_int64  = 8,  // 64bit value
        rt_float  = 1,  // float value
        rt_double = 2,  // double value
        rt_struct = 3,  // structure returned by value
    };

    // Argument pass method
    enum eArgType
    {
        at_ecx   = 0,   // In ecx
        at_edx   = 1,   // In edx
        at_stack = 2,   // On stack
    };


    /// <summary>
    /// Assembly generation helper
    /// </summary>
    class IAsmHelper
    {
    public:
        BLACKBONE_API explicit IAsmHelper( asmjit::Arch arch )
        {
            if (_code.init( asmjit::Environment( arch ) ) != asmjit::Error::kOk)
                throw std::bad_alloc();

            // Attaching a fresh x86::Assembler to an initialized x86/x64 CodeHolder cannot fail.
            [[maybe_unused]] const asmjit::Error err = _code.attach( &_assembler );
            assert( err == asmjit::Error::kOk );
        }

        virtual ~IAsmHelper() { }

        virtual void GenPrologue( bool switchMode = false ) = 0;
        virtual void GenEpilogue( bool switchMode = false, int retSize = -1) = 0;
        virtual void GenCall( const AsmFunctionPtr&, const std::vector<AsmVariant>& args, eCalligConvention cc = cc_stdcall ) = 0;
        virtual void ExitThreadWithStatus( uint64_t pExitThread, uint64_t resultPtr ) = 0;
        virtual void SaveRetValAndSignalEvent( uint64_t pSetEvent, uint64_t ResultPtr, uint64_t EventPtr, uint64_t errPtr, eReturnType rtype = rt_int32 ) = 0;
        virtual void EnableX64CallStack( bool state ) = 0;

        /// <summary>
        /// Switch processor into WOW64 emulation mode
        /// </summary>
        BLACKBONE_API void SwitchTo86()
        {
            asmjit::Label l = _assembler.new_label();

            _assembler.call( l ); _assembler.bind( l );
            _assembler.mov( asmjit::x86::dword_ptr( asmjit::x86::esp, 4 ), 0x23 );
            _assembler.add( asmjit::x86::dword_ptr( asmjit::x86::esp ), 0xD );
            _assembler.embed_uint8( 0xCB );    // retf
        }

        /// <summary>
        /// Switch processor into x64 mode (long mode)
        /// </summary>
        BLACKBONE_API void SwitchTo64()
        {
            asmjit::Label l = _assembler.new_label();

            _assembler.push( 0x33 );
            _assembler.call( l );  _assembler.bind( l );
            //_assembler.add( asmjit::x86::dword_ptr( asmjit::x86::esp ), 5 );
            _assembler.embed_uint32( '\x83\x04\x24\x05' );
            _assembler.embed_uint8( 0xCB );    // retf
        }

        /// <summary>
        /// Finalize emitted code for execution at <paramref name="base"/>.
        /// Consumes the attached CodeHolder on both success and failure; do not reuse or retry.
        /// </summary>
        /// <param name="assembler">Assembler with an attached, non-empty CodeHolder</param>
        /// <param name="base">Target execution address</param>
        /// <returns>Finalized instruction bytes or failure status</returns>
        BLACKBONE_API static call_result_t<std::vector<uint8_t>> Finalize(
            asmjit::x86::Assembler& assembler,
            uint64_t base )
        {
            asmjit::CodeHolder* code = assembler.code();
            if (!code || base == asmjit::Globals::kNoBaseAddress || code->code_size() == 0)
                return STATUS_INVALID_PARAMETER;

            if (code->has_base_address() && code->base_address() != base)
                return STATUS_INVALID_PARAMETER;

            auto fail = []( asmjit::Error err ) -> NTSTATUS
            {
                BLACKBONE_TRACE( "AsmJit: Finalize failed with error %u", static_cast<uint32_t>(err) );
                return err == asmjit::Error::kOutOfMemory ? STATUS_NO_MEMORY : STATUS_UNSUCCESSFUL;
            };

            if (asmjit::Error err = code->flatten(); err != asmjit::Error::kOk)
                return fail( err );

            if (asmjit::Error err = code->resolve_cross_section_fixups(); err != asmjit::Error::kOk)
                return fail( err );

            if (code->has_unresolved_fixups())
                return fail( asmjit::Error::kUnresolvedFixups );

            if (asmjit::Error err = code->relocate_to_base( base ); err != asmjit::Error::kOk)
                return fail( err );

            std::vector<uint8_t> bytes( code->code_size() );
            if (asmjit::Error err = code->copy_flattened_data( bytes.data(), bytes.size() ); err != asmjit::Error::kOk)
                return fail( err );

            return bytes;
        }

        BLACKBONE_API inline asmjit::x86::Assembler* assembler() { return &_assembler; }
        BLACKBONE_API inline asmjit::x86::Assembler* operator ->() { return &_assembler; }

    private:
        IAsmHelper( const IAsmHelper& ) = delete;
        IAsmHelper& operator =(const IAsmHelper&) = delete;

    protected:
        // _code must outlive _assembler because ~BaseEmitter detaches from _code on destruction.
        asmjit::CodeHolder _code;
        asmjit::x86::Assembler _assembler;
    };
}