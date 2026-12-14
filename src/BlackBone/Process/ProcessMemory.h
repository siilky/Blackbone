#pragma once

#include "../Include/Winheaders.h"
#include "RPC/RemoteMemory.h"
#include "MemBlock.h"

#include <vector>
#include <list>
#include <memory>

namespace blackbone
{


enum class MemProtectionCasting
{
    none,   // Don't change provided memory protection flags
    useDep  // Strip executable flag if DEP is off
};

class ProcessMemory
{
public:
    BLACKBONE_API ProcessMemory( class Process* process );
    BLACKBONE_API ~ProcessMemory();

    /// <summary>
    /// Allocate new memory block
    /// </summary>
    /// <param name="size">Block size</param>
    /// <param name="protection">Memory protection</param>
    /// <param name="desired">Desired base address of new block</param>
    /// <param name="own">false if caller will be responsible for block deallocation</param>
    /// <returns>Memory block. If failed - returned block will be invalid</returns>
    BLACKBONE_API call_result_t<MemBlock> Allocate( size_t size, DWORD protection = PAGE_EXECUTE_READWRITE, ptr_t desired = 0, bool own = true );

    /// <summary>
    /// Allocate new memory block as close to a desired location as possible
    /// </summary>
    /// <param name="size">Block size</param>
    /// <param name="protection">Memory protection</param>
    /// <param name="desired">Desired base address of new block</param>
    /// <param name="own">false if caller will be responsible for block deallocation</param>
    /// <returns>Memory block. If failed - returned block will be invalid</returns>
    BLACKBONE_API call_result_t<MemBlock> AllocateClosest( size_t size, DWORD protection = PAGE_EXECUTE_READWRITE, ptr_t desired = 0, bool own = true );

    /// <summary>
    /// Allocate a small trampoline block within near-jump reach of a desired address, bump-allocated
    /// from a shared per-process arena. Nearby requests reuse one reserved arena instead of each
    /// walking the address space for a free region, so installing N trampolines near one module
    /// probes the address space about once rather than N times.
    /// The returned block is a non-owning view into the arena: it must not be freed individually (its
    /// base may coincide with the arena's, so releasing it would drop the whole arena). The arena is
    /// released only when this ProcessMemory is destroyed with no local hook still installed.
    /// </summary>
    /// <param name="desired">Address the trampoline must stay within +/-2 GiB of for a near jump.</param>
    /// <param name="size">Required trampoline size in bytes.</param>
    /// <returns>Non-owning block view, or an error status.</returns>
    call_result_t<MemBlock> AllocateTrampoline( ptr_t desired, size_t size );

    /// <summary>
    /// Local-hook detour liveness, maintained by RemoteLocalHook on the transitions that install and
    /// restore a detour. A non-zero count at teardown means a target prologue still jumps into arena
    /// memory, so ~ProcessMemory must leave the arenas mapped instead of freeing them.
    /// </summary>
    void noteLocalHookInstalled() { ++_liveLocalHooks; }
    void noteLocalHookRemoved()   { if (_liveLocalHooks) --_liveLocalHooks; }

    /// <summary>
    /// Free memory
    /// </summary>
    /// <param name="pAddr">Memory address to release.</param>
    /// <param name="size">Region size</param>
    /// <param name="freeType">Release/decommit</param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Free( ptr_t pAddr, size_t size = 0, DWORD freeType = MEM_RELEASE );

    /// <summary>
    /// Get memory region info
    /// </summary>
    /// <param name="pAddr">Memory address</param>
    /// <param name="pInfo">Retrieved info</param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Query( ptr_t pAddr, PMEMORY_BASIC_INFORMATION64 pInfo );

    /// <summary>
    /// Change memory protection
    /// </summary>
    /// <param name="pAddr">Memory address</param>
    /// <param name="size">Region size</param>
    /// <param name="flProtect">New memory protection flags</param>
    /// <param name="pOld">Old protection flags</param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Protect( ptr_t pAddr, size_t size, DWORD flProtect, DWORD *pOld = NULL );

    /// <summary>
    /// Read data
    /// </summary>
    /// <param name="dwAddress">Memory address to read from</param>
    /// <param name="dwSize">Size of data to read</param>
    /// <param name="pResult">Output buffer</param>
    /// <param name="handleHoles">
    /// If true, function will try to read all committed pages in range ignoring uncommitted ones.
    /// Otherwise function will fail if there is at least one non-committed page in region.
    /// </param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Read( ptr_t dwAddress, size_t dwSize, PVOID pResult, bool handleHoles = false );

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
    BLACKBONE_API NTSTATUS Read( const std::vector<ptr_t>& adrList, size_t dwSize, PVOID pResult, bool handleHoles = false );

    /// <summary>
    /// Write data
    /// </summary>
    /// <param name="pAddress">Memory address to write to</param>
    /// <param name="dwSize">Size of data to write</param>
    /// <param name="pData">Buffer to write</param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Write( ptr_t pAddress, size_t dwSize, const void* pData );

    /// <summary>
    /// Write data
    /// </summary>
    /// <param name="adrList">Base address + list of offsets</param>
    /// <param name="dwSize">Size of data to write</param>
    /// <param name="pData">Buffer to write</param>
    /// <returns>Status</returns>
    BLACKBONE_API NTSTATUS Write( const std::vector<ptr_t>& adrList, size_t dwSize, const void* pData );

    /// <summary>
    /// Read data
    /// </summary>
    /// <param name="dwAddress">Address to read from</param>
    /// <returns>Read data</returns>
    template<class T>
    inline call_result_t<T> Read( ptr_t dwAddress )
    {
        auto res = reinterpret_cast<T*>(_malloca( sizeof( T ) ));
        auto status = Read( dwAddress, sizeof( T ), res );
        return call_result_t<T>( *res, status );
    };

    /// <summary>
    /// Read data
    /// </summary>
    /// <param name="adrList">Base address + list of offsets</param>
    /// <returns>Read data</returns>
    template<class T>
    inline call_result_t<T> Read( std::vector<ptr_t>&& adrList )
    {
        auto res = reinterpret_cast<T*>(_malloca( sizeof( T ) ));
        auto status = Read( std::forward<std::vector<ptr_t>>( adrList ), sizeof( T ), res );
        return call_result_t<T>( *res, status );
    }

    /// <summary>
    /// Read data
    /// </summary>
    /// <param name="dwAddress">Address to read from</param>
    /// <param name="result">Read data</param>
    /// <returns>Status code</returns>
    template<class T>
    inline NTSTATUS Read( ptr_t dwAddress, T& result )
    {
        return Read( dwAddress, sizeof( result ), &result );
    };

    /// <summary>
    /// Read data
    /// </summary>
    /// <param name="adrList">Base address + list of offsets</param>
    /// <param name="result">Read data</param>
    /// <returns>Status code</returns>
    template<class T>
    inline NTSTATUS Read( std::vector<ptr_t>&& adrList, T& result )
    {
        return Read( std::forward<std::vector<ptr_t>>( adrList ), sizeof( result ), &result );
    };

    /// <summary>
    /// Write data
    /// </summary>
    /// <param name="dwSize">Size of data to write</param>
    /// <param name="data">Data to write</param>
    /// <returns>Status</returns>
    template<class T>
    inline NTSTATUS Write( ptr_t dwAddress, const T& data )
    {
        return Write( dwAddress, sizeof( T ), &data );
    }

    /// <summary>
    /// Write data
    /// </summary>
    /// <param name="adrList">Base address + list of offset</param>
    /// <param name="data">Data to write</param>
    /// <returns>Status</returns>
    template<class T>
    inline NTSTATUS Write( std::vector<ptr_t>&& adrList, const T& data )
    {
        return Write( std::forward<std::vector<ptr_t>>( adrList ), sizeof( T ), &data );
    }

    /// <summary>
    /// Enumerate valid memory regions
    /// </summary>
    /// <param name="includeFree">If true - non-allocated regions will be included in list</param>
    /// <returns>Found regions</returns>
    BLACKBONE_API std::vector<MEMORY_BASIC_INFORMATION64> EnumRegions( bool includeFree = false );

    /// <summary>
    /// Get memory protection casting behavior 
    /// </summary>
    /// <returns>current behavior</returns>
    BLACKBONE_API MemProtectionCasting protectionCasting() {  return _casting; }

    /// <summary>
    /// Set memory protection casting behavior 
    /// </summary>
    /// <param name="flag">new behavior</param>
    BLACKBONE_API void protectionCasting( MemProtectionCasting casting ) { _casting = casting; }

    /// <summary>
    /// Get remote address space mapping, created on first call and kept until the Process is destroyed
    /// </summary>
    /// <returns>Remote memory mapping</returns>
    BLACKBONE_API RemoteMemory& remote();

    BLACKBONE_API inline class ProcessCore& core() { return _core; }
    BLACKBONE_API inline class Process* process()  { return _process; }

private:
    ProcessMemory( const ProcessMemory& ) = delete;
    ProcessMemory& operator =( const ProcessMemory& ) = delete;

private:
    // One reserved, committed arena that many nearby RemoteLocalHook trampolines are bump-allocated
    // from. bump is the next free offset; handed-out slices are non-owning views, never reclaimed
    // individually. block owns the reservation and frees it on destruction unless disowned first.
    struct TrampolineArena
    {
        MemBlock block;
        size_t   bump = 0;
    };

private:
    class Process* _process;    // Owning process object
    class ProcessCore& _core;   // Core routines
    MemProtectionCasting _casting = MemProtectionCasting::useDep;

    std::vector<TrampolineArena> _trampolineArenas;  // Shared trampoline arenas (see AllocateTrampoline)
    size_t _liveLocalHooks = 0;                      // Installed detours whose trampolines live in them

    // The deleter is bound in remote(), so code that only destroys ProcessMemory (~Process)
    // does not reference ~RemoteMemory and does not link the mapping, hook, and driver code
    // behind it. A default deleter would.
    std::unique_ptr<RemoteMemory, void( *)(RemoteMemory*)> _remote{ nullptr, nullptr };
};

}
