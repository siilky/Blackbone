#pragma once

#include "../../Config.h"
#include "../../Asm/AsmFactory.h"
#include "../../Include/Types.h"
#include "../MemBlock.h"



namespace blackbone
{


/// <summary>
/// In-process remote hook
/// </summary>
class RemoteLocalHook
{
public:
	// Must be large enough to hold ANY jump this code uses
	static const size_t MaxHookJumpCodeLen = 14;

	// The displaced code should be at most 1 hook length + 1 instruction - 1 byte (if the hook jump overlaps with only the
	// first byte of the following instruction), and x86_64 instructions can be at most 15 bytes.
	static const size_t MaxOriginalCodeLen = MaxHookJumpCodeLen + 14;

	static const size_t MaxPatchedOriginalCodeLen = MaxOriginalCodeLen;

	enum eJumpStrategy
	{
		JumpPushMovRet,
		JumpMovRegRet
	};

private:
	/// <summary>
	/// Hook data
	/// </summary>
	#pragma pack(push, 1)
	struct HookCtx
	{
		ptr_t address; // Hooked address in original code
		ptr_t thunkAddr;
		uint8_t origCodeSize; // Size of displaced original code
		uint8_t origCode[MaxOriginalCodeLen]; // Copy of displaced original code
		uint8_t patchedOrigCode[MaxPatchedOriginalCodeLen];
		uint8_t hookJumpCode[MaxHookJumpCodeLen];
		uint8_t hookJumpCodeSize;
	};
	#pragma pack(pop)

public:
    BLACKBONE_API RemoteLocalHook( class Process& process );
    BLACKBONE_API ~RemoteLocalHook();

    BLACKBONE_API void SetJumpStrategy(eJumpStrategy strategy);
    BLACKBONE_API void SetJumpRegister( asmjit::x86::Gp reg );

    /// <summary>
    /// Install remote hook using emitted code.
    /// Consumes <paramref name="hook"/>'s attached CodeHolder on both success and failure; do not reuse or retry.
    /// </summary>
    BLACKBONE_API NTSTATUS SetHook( ptr_t address, asmjit::x86::Assembler& hook );
    /// <summary>
    /// Restore the original prologue and free the trampoline block (Disable() then Free()).
    /// </summary>
    BLACKBONE_API NTSTATUS Restore();

    /// <summary>
    /// Restore the original prologue while keeping the trampoline block allocated and executable.
    /// A no-op returning STATUS_SUCCESS when the hook is not installed.
    /// </summary>
    BLACKBONE_API NTSTATUS Disable();

    /// <summary>
    /// Free the trampoline block. Fails without freeing while the hook is still installed.
    /// </summary>
    BLACKBONE_API NTSTATUS Free();

    /// <summary>
    /// Disown the trampoline block: the remote pages stay mapped and untouched on destruction,
    /// whether the detour is still installed or already Disable()d.
    /// </summary>
    BLACKBONE_API void Release();

    BLACKBONE_API NTSTATUS PrepareHook( ptr_t address, size_t maxHookSize );

    BLACKBONE_API size_t GetDisplacedOriginalCode( uint8_t* code = nullptr );

    bool isHooked() const { return _hooked; }

    /// <summary>
    /// Relocated original-prologue thunk address; 0 before PrepareHook()/SetHook() succeeds.
    /// </summary>
    ptr_t thunkAddress() const { return _prepared ? _ctx.thunkAddr : 0; }

    /// <summary>
    /// Base address of the trampoline block (hook stub and relocated thunk); 0 when not allocated.
    /// </summary>
    ptr_t blockAddress() const { return _hookData.valid() ? _hookData.ptr() : 0; }

    /// <summary>
    /// Byte size of the trampoline block; 0 when not allocated.
    /// </summary>
    size_t blockSize() const { return _hookData.valid() ? _hookData.size() : 0; }

private:
    RemoteLocalHook( const RemoteLocalHook& ) = delete;
    RemoteLocalHook& operator = (const RemoteLocalHook&) = delete;

    NTSTATUS AllocateMem( ptr_t address, size_t hookCodeSize );

    NTSTATUS CopyOldCode( bool x64 );

    uint8_t GenerateJump( uint8_t* code, ptr_t toAddr, ptr_t fromAddr, bool x64 ) const;

    /// <summary>
    /// Write code into the target, making each spanned page writable and restoring its own original
    /// protection afterward, then flushing the instruction cache. A jump straddling a page boundary
    /// may cover pages with different protections; restoring one saved value to the whole span would
    /// clobber the others.
    /// </summary>
    NTSTATUS WriteCodeWithProtection( ptr_t address, size_t size, const void* data );

private:
    class Process& _process;
    HookCtx _ctx;
    MemBlock _hookData;
    eJumpStrategy _jumpStrategy = JumpPushMovRet;
    asmjit::x86::Gp _jumpRegister = asmjit::x86::rax;

    bool _prepared = false;
    bool _hooked = false;
    bool _counted = false; // held in ProcessMemory's live-hook count from a successful SetHook() until Free()
};

}
