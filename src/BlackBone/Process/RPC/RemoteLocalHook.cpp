#include "RemoteLocalHook.h"

#include "../Process.h"
#include "../../Asm/LDasm.h"

#include <cstdio>



// Must be enough to hold the displaced original code (instr_align(sizeof(1*jmp64))) plus the return jmp (sizeof(1*jmp64))
#define THUNK_MAX_SIZE 50



namespace blackbone
{

RemoteLocalHook::RemoteLocalHook( class Process& process )
    : _process( process )
{
}

RemoteLocalHook::~RemoteLocalHook()
{
	// Free() and Release() both leave _hookData invalid; after either, destruction is a no-op and
	// never touches the (possibly disowned) target process.
	if (!_hookData.valid())
		return;

	// If teardown fails while the detour is still installed, disown the block instead of letting
	// MemBlock free it: freeing a trampoline the live prologue still jumps into is a use-after-free.
	if (!NT_SUCCESS( Restore() ))
		Release();
}

NTSTATUS RemoteLocalHook::AllocateMem( ptr_t address, size_t hookCodeSize )
{
	auto pagesize = _process.core().native()->pageSize();
    auto size = Align( hookCodeSize + THUNK_MAX_SIZE, pagesize );

    auto allocation = _process.memory().AllocateClosest( size, PAGE_EXECUTE_READWRITE, address );
    if (!allocation)
        return allocation.status;

    _hookData   = std::move( allocation.result() );
    return allocation.status;
}

void RemoteLocalHook::SetJumpStrategy(eJumpStrategy strategy)
{
	_jumpStrategy = strategy;
}

void RemoteLocalHook::SetJumpRegister( asmjit::x86::Gp reg )
{
	_jumpRegister = reg;
}

size_t RemoteLocalHook::GetDisplacedOriginalCode( uint8_t* code )
{
	if (!_prepared)
		return 0;
	if (code)
		memcpy(code, _ctx.origCode, _ctx.origCodeSize);
	return _ctx.origCodeSize;
}

NTSTATUS RemoteLocalHook::PrepareHook( ptr_t address, size_t maxHookSize )
{
	// Invalidate any prior preparation first: every failure path below frees _hookData, and a
	// stale _prepared would let SetHook() skip re-preparation and publish a jump into freed memory.
	_prepared = false;

	_ctx.address = address;
    NTSTATUS status = AllocateMem( address, maxHookSize );
    if (!NT_SUCCESS( status ))
        return status;

    _ctx.thunkAddr = _hookData.ptr() + maxHookSize;


    bool x64 = !_process.core().isWow64();

    _ctx.hookJumpCodeSize = GenerateJump( _ctx.hookJumpCode, _hookData.ptr(), address, x64 );
    if (_ctx.hookJumpCodeSize == 0)
    {
		_hookData.Free();
		_hookData = MemBlock();
		return STATUS_UNSUCCESSFUL;
    }

    status = CopyOldCode( x64 );
    if (!NT_SUCCESS( status )) {
    	_hookData.Free();
    	_hookData = MemBlock();
		return status;
    }

    _prepared = true;

    return STATUS_SUCCESS;
}

NTSTATUS RemoteLocalHook::SetHook( ptr_t address, asmjit::x86::Assembler& hook )
{
	bool x64 = !_process.core().isWow64();
    auto& mem = _process.memory();

    NTSTATUS status = STATUS_SUCCESS;

    if (!_prepared) {
		asmjit::CodeHolder* code = hook.code();
		if (!code || code->code_size() == 0) {
			return STATUS_INVALID_PARAMETER;
		}

		status = PrepareHook( address, code->code_size() );
    	if (!NT_SUCCESS( status )) {
    		return status;
    	}
    }

    auto hookCode = IAsmHelper::Finalize( hook, _hookData.ptr() );
    if (!hookCode) {
		return hookCode.status;
    }

	if (hookCode->size() > (_ctx.thunkAddr - _hookData.ptr())) {
		// Can happen if PrepareHook() was called manually with maxHookSize < finalized hook size.
    	return STATUS_NO_MEMORY;
    }

	uint8_t jmpBackCode[sizeof(_ctx.hookJumpCode)];
	uint8_t jmpBackCodeSize = GenerateJump( jmpBackCode, address + _ctx.origCodeSize, _ctx.thunkAddr + _ctx.origCodeSize, x64 );
	if (jmpBackCodeSize == 0) {
		return STATUS_UNSUCCESSFUL;
	}

    mem.Write( _hookData.ptr(), hookCode->size(), hookCode->data() );
	mem.Write( _ctx.thunkAddr, _ctx.origCodeSize, _ctx.patchedOrigCode );
	mem.Write( _ctx.thunkAddr + _ctx.origCodeSize, jmpBackCodeSize, jmpBackCode );

	// Fill region between end of hook and start of thunk with nop. This region is normally empty, but can be non-empty
	// if PrepareHook() was called manually with maxHookSize > finalized hook size or relocation shrank the address table.
	for (ptr_t addr = _hookData.ptr() + hookCode->size(); addr < _ctx.thunkAddr; addr++)
	{
		uint8_t nop = 0x90;
		mem.Write(addr, nop);
	}

	// Flush the freshly written trampoline (hook stub, relocated prologue, jump back) so no
	// thread executes stale cached bytes once it reaches it through the prologue jump.
	FlushInstructionCache(
		_process.core().handle(),
		reinterpret_cast<LPCVOID>( _hookData.ptr() ),
		static_cast<SIZE_T>( _ctx.thunkAddr + _ctx.origCodeSize + jmpBackCodeSize - _hookData.ptr() ) );

	status = WriteCodeWithProtection( address, _ctx.hookJumpCodeSize, _ctx.hookJumpCode );
	if (NT_SUCCESS( status ))
		_hooked = true;

	return status;
}

NTSTATUS RemoteLocalHook::Restore()
{
	NTSTATUS status = Disable();
	if (!NT_SUCCESS( status ))
		return status;

	return Free();
}

NTSTATUS RemoteLocalHook::Disable()
{
	if (!_hooked)
		return STATUS_SUCCESS;

	// Restore only the bytes the hook jump overwrote. origCode holds the full displaced
	// prologue, but only its first hookJumpCodeSize bytes were patched into the target;
	// writing origCodeSize bytes here could spill into the next, possibly read-only, page.
	NTSTATUS status = WriteCodeWithProtection( _ctx.address, _ctx.hookJumpCodeSize, _ctx.origCode );
	if (!NT_SUCCESS( status ))
		return status;

	_hooked = false;
	return STATUS_SUCCESS;
}

NTSTATUS RemoteLocalHook::Free()
{
	// The trampoline is still live code (target prologue jumps into it) while hooked.
	if (_hooked)
		return STATUS_INVALID_DEVICE_STATE;

	if (_hookData.valid())
	{
		// On a failed release keep the block owned and the preparation intact: resetting _hookData
		// would drop the remote pointer while MemBlock's destructor still retries the release, so the
		// status returned here could disagree with the eventual outcome. The caller still owns the block.
		NTSTATUS status = _hookData.Free();
		if (!NT_SUCCESS( status ))
			return status;

		_hookData = MemBlock();
	}

	_prepared = false;
	_ctx = HookCtx{};
	return STATUS_SUCCESS;
}

void RemoteLocalHook::Release()
{
	// Disown the remote block: drop ownership so the shared impl's destructor won't free it,
	// then detach our reference. Target memory and remote pages are left exactly as they are,
	// whether the detour is still installed or already Disable()d.
	_hookData.Release();
	_hookData = MemBlock();

	_hooked = false;
	_prepared = false;
}

NTSTATUS RemoteLocalHook::CopyOldCode( bool x64 )
{
	NTSTATUS status = _process.memory().Read( _ctx.address, sizeof( _ctx.origCode ), _ctx.origCode );
	if (!NT_SUCCESS( status ))
		return status;

	memcpy( _ctx.patchedOrigCode, _ctx.origCode, sizeof( _ctx.patchedOrigCode ) );

	// Store original bytes
	uint8_t* src = _ctx.origCode;
	ptr_t newAddr = _ctx.thunkAddr;
	uint32_t thunkSize = 0;
	ldasm_data ld = { 0 };

	const int64_t diffMinVals[] = {0ll, -128ll, -32768ll, -8388608ll, -2147483648ll, -549755813888ll, -140737488355328ll, -36028797018963968ll, -9223372036854775807ll};
	const int64_t diffMaxVals[] = {0ll, 127ll, 32767ll, 8388607ll, 2147483647ll, 549755813887ll, 140737488355327ll, 36028797018963967ll, 9223372036854775807ll};

	do
	{
		uint32_t len = ldasm( src, &ld, x64 );

		// Determine code end
		if (ld.flags & F_INVALID
			|| (len == 1 && (src[ld.opcd_offset] == 0xCC || src[ld.opcd_offset] == 0xC3))
			|| (len == 3 && src[ld.opcd_offset] == 0xC2)
			|| len + thunkSize > 128)
		{
			break;
		}

		// if instruction has relative offset, calculate new offset
		if (ld.flags & F_RELATIVE)
		{
			const uintptr_t ofst = (ld.disp_offset != 0 ? ld.disp_offset : ld.imm_offset);
			const uintptr_t sz = ld.disp_size != 0 ? ld.disp_size : ld.imm_size;

			// Sign-extend the signed relative immediate/displacement. Zero-extending a negative
			// 1- or 2-byte value would turn a backward reference into a huge forward one.
			int64_t diff = 0;
			switch (sz)
			{
			case 1: { int8_t  v; memcpy( &v, src + ofst, sizeof( v ) ); diff = v; break; }
			case 2: { int16_t v; memcpy( &v, src + ofst, sizeof( v ) ); diff = v; break; }
			case 4: { int32_t v; memcpy( &v, src + ofst, sizeof( v ) ); diff = v; break; }
			default: memcpy( &diff, src + ofst, sz ); break;
			}

			// An attempted (partial) solution to https://github.com/DarthTon/Blackbone/issues/418
			// TODO: Do NOT adjust the offset if it points to WITHIN the code that's being moved!

			if (!x64 && sz == 4)
			{
				// A WoW64 rel32 wraps around the 4 GiB address space. Relocate the target in
				// 32-bit modular arithmetic instead of rejecting a 64-bit distance beyond
				// +/-2 GiB, so chaining over an existing 0xE9 across the 0x80000000 boundary in
				// a LARGEADDRESSAWARE process still encodes.
				const uint32_t target32 = static_cast<uint32_t>(_ctx.address + thunkSize) + len
					+ static_cast<uint32_t>(static_cast<int32_t>(diff));
				const int32_t newDiff = static_cast<int32_t>(target32 - (static_cast<uint32_t>(newAddr) + len));
				memcpy( _ctx.patchedOrigCode + thunkSize + ofst, &newDiff, sz );
			}
			else
			{
				const int64_t newDiff = diff + (static_cast<int64_t>(_ctx.address + thunkSize) - static_cast<int64_t>(newAddr));
				if (newDiff < diffMinVals[sz] || newDiff > diffMaxVals[sz])
				{
					status = STATUS_NOT_IMPLEMENTED;
					break;
				}
				memcpy( _ctx.patchedOrigCode + thunkSize + ofst, &newDiff, sz );
			}
		}

		src += len;
		newAddr += len;
		thunkSize += len;
	} while (thunkSize < _ctx.hookJumpCodeSize);

	assert(thunkSize <= MaxOriginalCodeLen);

	if (!NT_SUCCESS( status ))
		return status;

	// The hook jump needs at least hookJumpCodeSize bytes of decodable, relocatable prologue.
	// Bailing short (a function ending in ret/int3, an undecodable byte, or the 128-byte limit)
	// must fail rather than leave origCodeSize == 0 for SetHook to patch past the function end.
	if (thunkSize < _ctx.hookJumpCodeSize)
		return STATUS_NOT_SUPPORTED;

	_ctx.origCodeSize = static_cast<uint8_t>(thunkSize);
	return STATUS_SUCCESS;
}

uint8_t RemoteLocalHook::GenerateJump( uint8_t* code, ptr_t toAddr, ptr_t fromAddr, bool x64 ) const
{
	size_t size = 0;

	auto asmp = AsmFactory::GetAssembler();
	auto& a = *asmp;

	int64_t relJmp = toAddr >= fromAddr ? (int64_t) (toAddr-fromAddr) : -(int64_t)(fromAddr-toAddr);

	// A near jmp encodes rel32 = relJmp - 5 (relative to the instruction's end). Pick the far path
	// from that encoded displacement, not from |relJmp|: a relJmp within INT32_MAX whose - 5
	// underflows int32 (e.g. -0x7FFFFFFC) would otherwise be encoded near and wrap to a wrong target.
	if (x64 && (relJmp - 5 < INT32_MIN || relJmp - 5 > INT32_MAX))
	{
		switch (_jumpStrategy)
		{
		case JumpPushMovRet:
			// A relatively non-intrusive way to jmp far on x86_64, leaving all registers intact.
			// As described on Nikolay Igotti's blog:
			//		https://web.archive.org/web/20090504135800/http://blogs.sun.com/nike/entry/long_absolute_jumps_on_amd64
			// See also Gil Dabah's blog post, where it's #3:
			//		https://www.ragestorm.net/blogs/?p=107

			// push toAddr[0:31]
			*code = 0x68;
			*((uint32_t*) (code+1)) = (uint32_t) (toAddr & 0xFFFFFFFF);

			// Use the 6-byte push/ret only when the destination fits a sign-extended push imm32,
			// i.e. bit 31 is clear. With bit 31 set (0x80000000-0xFFFFFFFF) push sign-extends the low
			// dword to 0xFFFFFFFF`xxxxxxxx, so emit the high-dword fixup to overwrite it to the real value.
			if ((toAddr >> 31) != 0)
			{
				// mov [rsp+4], toAddr[32:63]
				*((uint32_t*) (code+5)) = 0x042444C7;
				*((uint32_t*) (code+9)) = (uint32_t) (toAddr >> 32);

				// ret
				*(code+13) = 0xC3;

				size = 14;
			}
			else
			{
				// ret
				*(code+5) = 0xC3;
				size = 6;
			}
			break;
		case JumpMovRegRet:
		{
			// Alternative method that overwrites a register, but keeps the stack untouched. See #2:
			//		https://www.ragestorm.net/blogs/?p=107
			if (a->mov( _jumpRegister, (uint64_t)toAddr ) != asmjit::Error::kOk ||
				a->jmp( _jumpRegister ) != asmjit::Error::kOk)
			{
				return 0;
			}

			auto jumpCode = IAsmHelper::Finalize( *a.assembler(), fromAddr );
			if (!jumpCode || jumpCode->size() > sizeof( _ctx.hookJumpCode ))
				return 0;

			size = jumpCode->size();
			memcpy( code, jumpCode->data(), size );
			break;
		}
		}
	}
	else
	{
		// jmp rel toAddr
		*code = 0xE9;
		if (x64)
		{
			*((int32_t*) (code+1)) = (int32_t) (relJmp - 5);
		}
		else
		{
			// A WoW64 (32-bit target) rel32 wraps around the 4 GiB address space; compute it in
			// 32-bit modular arithmetic so a jump across the 0x80000000 boundary in a
			// LARGEADDRESSAWARE process encodes correctly.
			*((int32_t*) (code+1)) = (int32_t) (static_cast<uint32_t>(toAddr) - static_cast<uint32_t>(fromAddr) - 5u);
		}

		size = 5;
	}

	assert(size <= sizeof(_ctx.hookJumpCode));
	return static_cast<uint8_t>(size);
}

NTSTATUS RemoteLocalHook::WriteCodeWithProtection( ptr_t address, size_t size, const void* data )
{
	auto& mem = _process.memory();

	// Capture the original protection of every region the write spans before changing any of them.
	// A jump is at most MaxHookJumpCodeLen bytes while a page is far larger, so it straddles at most
	// one page boundary and therefore touches at most two protection regions.
	struct ProtRegion { ptr_t base; size_t size; DWORD prot; };
	ProtRegion regions[2];
	size_t count = 0;

	ptr_t cur = address;
	const ptr_t end = address + size;
	while (cur < end)
	{
		if (count >= _countof( regions ))
			return STATUS_NOT_SUPPORTED;

		MEMORY_BASIC_INFORMATION64 mbi = { 0 };
		NTSTATUS status = mem.Query( cur, &mbi );
		if (!NT_SUCCESS( status ))
			return status;

		const ptr_t regionEnd = mbi.BaseAddress + mbi.RegionSize;
		regions[count++] = { cur, static_cast<size_t>( (end < regionEnd ? end : regionEnd) - cur ), mbi.Protect };
		cur = regionEnd;
	}

	NTSTATUS status = mem.Protect( address, size, PAGE_EXECUTE_READWRITE );
	if (!NT_SUCCESS( status ))
		return status;

	status = mem.Write( address, size, data );

	// Restore each spanned region to its own protection, even on a failed write. The write status is
	// the operation's result and drives the hooked/removed state, so a best-effort restore or flush
	// failure must not override it.
	for (size_t i = 0; i < count; i++)
		mem.Protect( regions[i].base, regions[i].size, regions[i].prot );

	if (NT_SUCCESS( status ))
		FlushInstructionCache( _process.core().handle(), reinterpret_cast<LPCVOID>( address ), static_cast<SIZE_T>( size ) );

	return status;
}

}
