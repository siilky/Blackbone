#include "ProcessMemory.h"
#include "Process.h"
#include "../Misc/Trace.hpp"

#include <cstdint>

namespace blackbone
{

namespace
{
    constexpr size_t kTrampolineArenaSize = 0x10000;   // one allocation granule per arena

    // A near jmp reaches +/-2 GiB. Keep the whole arena within that of desired, with a small margin
    // for the jmp's own length and the few displaced prologue bytes the return jump skips. A 32-bit
    // target's rel32 wraps the 4 GiB space, so this can conservatively reject a reachable far arena
    // there and reserve another; never a correctness loss, only a missed reuse.
    bool arenaReaches( ptr_t base, size_t size, ptr_t desired )
    {
        const int64_t lo = static_cast<int64_t>(base) - static_cast<int64_t>(desired);
        const int64_t hi = static_cast<int64_t>(base + size - 1) - static_cast<int64_t>(desired);
        constexpr int64_t margin = 64;
        return lo >= static_cast<int64_t>(INT32_MIN) + margin
            && hi <= static_cast<int64_t>(INT32_MAX) - margin;
    }
}

ProcessMemory::ProcessMemory( Process* process )
    : _process( process )
    , _core( process->core() )
{
}

ProcessMemory::~ProcessMemory()
{
    // A non-zero live-hook count means at least one detour's trampoline has not been Freed, so a target
    // prologue may still jump into it or a thread may still be running inside it; freeing the arenas would
    // be a use-after-free in the target. Disown them so the reservations stay mapped (the target reclaims
    // them on exit), mirroring RemoteLocalHook::Release. Only once every detour is Freed (its trampoline
    // proven unused) do the arenas own their reservations and free them normally on destruction.
    if (_liveLocalHooks != 0)
        for (auto& arena : _trampolineArenas)
            arena.block.Release();
}

/// <summary>
/// Get remote address space mapping, created on first call and kept until the Process is destroyed
/// </summary>
/// <returns>Remote memory mapping</returns>
RemoteMemory& ProcessMemory::remote()
{
    if (!_remote)
        _remote = { new RemoteMemory( _process ), []( RemoteMemory* p ) { delete p; } };

    return *_remote;
}

/// <summary>
/// Allocate new memory block
/// </summary>
/// <param name="size">Block size</param>
/// <param name="protection">Memory protection</param>
/// <param name="desired">Desired base address of new block</param>
/// <param name="own">false if caller will be responsible for block deallocation</param>
/// <returns>Memory block. If failed - returned block will be invalid</returns>
call_result_t<MemBlock> ProcessMemory::Allocate( size_t size, DWORD protection /*= PAGE_EXECUTE_READWRITE*/, ptr_t desired /*= 0*/, bool own /*= true*/ )
{
    return MemBlock::Allocate( *this, size, desired, protection, own );
}

call_result_t<MemBlock> ProcessMemory::AllocateClosest( size_t size, DWORD protection /*= PAGE_EXECUTE_READWRITE*/, ptr_t desired /*= 0*/, bool own /*= true*/ )
{
    return MemBlock::AllocateClosest( *this, size, desired, protection, own );
}

call_result_t<MemBlock> ProcessMemory::AllocateTrampoline( ptr_t desired, size_t size )
{
    const size_t slot = (size + 15) & ~static_cast<size_t>(15);

    // Reuse an arena that both reaches desired and still has room: the common case for several hooks
    // in one module, and the whole point of the arena - no address-space walk on this path.
    for (auto& arena : _trampolineArenas)
    {
        if (arena.bump + slot <= arena.block.size() && arenaReaches( arena.block.ptr(), arena.block.size(), desired ))
        {
            MemBlock view( this, arena.block.ptr() + arena.bump, slot, PAGE_EXECUTE_READWRITE, false );
            arena.bump += slot;
            return view;
        }
    }

    // None fit: reserve one arena near desired. This is the only address-space walk, run once per
    // arena instead of once per trampoline, and it keeps AllocateClosest's WoW64 collision handling.
    const size_t arenaSize = slot > kTrampolineArenaSize ? slot : kTrampolineArenaSize;
    auto reserved = AllocateClosest( arenaSize, PAGE_EXECUTE_READWRITE, desired );
    if (!reserved)
        return reserved.status;

    _trampolineArenas.push_back( { std::move( reserved.result() ), slot } );
    const TrampolineArena& arena = _trampolineArenas.back();
    return MemBlock( this, arena.block.ptr(), slot, PAGE_EXECUTE_READWRITE, false );
}

/// <summary>
/// Free memory
/// </summary>
/// <param name="pAddr">Memory address to release.</param>
/// <param name="size">Region size</param>
/// <param name="freeType">Release/decommit</param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Free( ptr_t pAddr, size_t size /*= 0*/, DWORD freeType /*= MEM_RELEASE*/ )
{
#ifdef _DEBUG
    assert( freeType != MEM_RELEASE || size == 0 );
    if (freeType == MEM_DECOMMIT) {
        BLACKBONE_TRACE( L"Free: Decommit at address 0x%p (0x%x bytes)", static_cast<uintptr_t>(pAddr), size );
    } else {
        BLACKBONE_TRACE( L"Free: Free at address 0x%p", static_cast<uintptr_t>(pAddr) );
    }
#endif
    return _core.native()->VirtualFreeExT( pAddr, size, freeType );
}

/// <summary>
/// Get memory region info
/// </summary>
/// <param name="pAddr">Memory address</param>
/// <param name="pInfo">Retrieved info</param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Query( ptr_t pAddr, PMEMORY_BASIC_INFORMATION64 pInfo )
{
    return _core.native()->VirtualQueryExT( pAddr, pInfo );
}

/// <summary>
/// Change memory protection
/// </summary>
/// <param name="pAddr">Memory address</param>
/// <param name="size">Region size</param>
/// <param name="flProtect">New memory protection flags</param>
/// <param name="pOld">Old protection flags</param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Protect( ptr_t pAddr, size_t size, DWORD flProtect, DWORD *pOld /*= NULL*/ )
{
    DWORD junk = 0;
    if (pOld == nullptr)
        pOld = &junk;

    DWORD finalProt = flProtect;
    if (_casting == MemProtectionCasting::useDep)
        finalProt = CastProtection( flProtect, _core.DEP() );

    return _core.native()->VirtualProtectExT( pAddr, size, finalProt, pOld );
}

/// <summary>
/// Read data
/// </summary>
/// <param name="dwAddress">Memoey address to read from</param>
/// <param name="dwSize">Size of data to read</param>
/// <param name="pResult">Output buffer</param>
/// <param name="handleHoles">
/// If true, function will try to read all committed pages in range ignoring uncommitted ones.
/// Otherwise function will fail if there is at least one non-committed page in region.
/// </param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Read( ptr_t dwAddress, size_t dwSize, PVOID pResult, bool handleHoles /*= false*/ )
{
    DWORD64 dwRead = 0;
    if (dwAddress == 0)
        return STATUS_INVALID_ADDRESS;

    // Simple read
    if (!handleHoles)
    {
        return _core.native()->ReadProcessMemoryT( dwAddress, pResult, dwSize, &dwRead );
    }
    // Read all committed memory regions
    else
    {
        MEMORY_BASIC_INFORMATION64 mbi = { 0 };

        for (ptr_t memptr = dwAddress; memptr < dwAddress + dwSize; memptr = mbi.BaseAddress + mbi.RegionSize)
        {
            // A failed query leaves mbi without the next region, so the loop could not advance
            auto status = _core.native()->VirtualQueryExT( memptr, &mbi );
            if (!NT_SUCCESS( status ))
                return status;

            // Filter empty regions
            if (mbi.State != MEM_COMMIT || mbi.Protect == PAGE_NOACCESS)
                continue;

            uint64_t region_ptr = memptr - dwAddress;

            status = _core.native()->ReadProcessMemoryT(
                mbi.BaseAddress,
                reinterpret_cast<uint8_t*>(pResult) + region_ptr,
                static_cast<size_t>(mbi.RegionSize),
                &dwRead
            );

            if (!NT_SUCCESS( status ))
                return status;
        }
    }

    return STATUS_SUCCESS;
}

/// <summary>
/// Read data
/// </summary>
/// <param name="adrList">Base address + list of offsets</param>
/// <param name="dwSize">Size of data to read</param>
/// <param name="pResult">Output buffer</param>
/// <param name="handleHoles">
/// If true, function will try to read all committed pages in range ignoring uncommitted ones.
/// Otherwise function will fail if there is at least one non-committed page in region.
/// </param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Read( const std::vector<ptr_t>& adrList, size_t dwSize, PVOID pResult, bool handleHoles /*= false */ )
{
    if (adrList.empty())
        return STATUS_INVALID_PARAMETER;
    if(adrList.size() == 1)
        return Read( adrList.front(), dwSize, pResult, handleHoles );

    bool wow64 = _process->barrier().targetWow64;
    ptr_t ptr = wow64 ? Read<uint32_t>( adrList[0] ).result( 0 ) : Read<ptr_t>( adrList[0] ).result( 0 );

    for (size_t i = 1; i < adrList.size() - 1; i++)
        ptr = wow64 ? Read<uint32_t>( ptr + adrList[i] ).result( 0 ) : Read<ptr_t>( ptr + adrList[i] ).result( 0 );

    return Read( ptr + adrList.back(), dwSize, pResult, handleHoles );
}

/// <summary>
/// Write data
/// </summary>
/// <param name="pAddress">Memory address to write to</param>
/// <param name="dwSize">Size of data to write</param>
/// <param name="pData">Buffer to write</param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Write( ptr_t pAddress, size_t dwSize, const void* pData )
{
    return _core.native()->WriteProcessMemoryT( pAddress, pData, dwSize );
}

/// <summary>
/// Write data
/// </summary>
/// <param name="adrList">Base address + list of offsets</param>
/// <param name="dwSize">Size of data to write</param>
/// <param name="pData">Buffer to write</param>
/// <returns>Status</returns>
NTSTATUS ProcessMemory::Write( const std::vector<ptr_t>& adrList, size_t dwSize, const void* pData )
{
    if (adrList.empty())
        return STATUS_INVALID_PARAMETER;
    if (adrList.size() == 1)
        return Write( adrList.front(), dwSize, pData );

    bool wow64 = _process->barrier().targetWow64;
    ptr_t ptr = wow64 ? Read<uint32_t>( adrList[0] ).result( 0 ) : Read<ptr_t>( adrList[0] ).result( 0 );

    for (size_t i = 1; i < adrList.size() - 1; i++)
        ptr = wow64 ? Read<uint32_t>( ptr + adrList[i] ).result( 0 ) : Read<ptr_t>( ptr + adrList[i] ).result( 0 );

    return Write( ptr + adrList.back(), dwSize, pData );
}

/// <summary>
/// Enumerate valid memory regions
/// </summary>
/// <param name="includeFree">If true - non-allocated regions will be included in list</param>
/// <returns>Found regions</returns>
std::vector<MEMORY_BASIC_INFORMATION64> ProcessMemory::EnumRegions( bool includeFree /*= false*/ )
{
    return _core.native()->EnumRegions( includeFree );
}

}
