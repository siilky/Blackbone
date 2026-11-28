set(BLACKBONE_TRACE "" CACHE STRING "Trace output: OFF, FILE, or CONSOLE (console and file); empty selects CONSOLE in Debug and OFF otherwise")
set_property(CACHE BLACKBONE_TRACE PROPERTY STRINGS "" OFF FILE CONSOLE)
option(BLACKBONE_EXPORT_ASMJIT "DLL build: export AsmJit from BlackBone.dll instead of keeping it internal" OFF)

# Upstream AsmJit compiles from its sources, not through its own CMake project. BlackBone links
# the object library, so its objects go into BlackBone; dependents of BlackBone inherit only the
# usage requirements, never a second copy of the objects.
add_library(AsmJit OBJECT
    ../3rd_party/asmjit-upstream/asmjit/axl/arena.cpp
    ../3rd_party/asmjit-upstream/asmjit/axl/arena_bit_set.cpp
    ../3rd_party/asmjit-upstream/asmjit/axl/arena_hash.cpp
    ../3rd_party/asmjit-upstream/asmjit/axl/arena_vector.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/arch_traits.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/assembler.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/builder.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/code_holder.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/code_writer.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/compiler.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/const_pool.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/cpu_info.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/debug_utils.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/emit_helper.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/emitter.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/emitter_utils.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/environment.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/error.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/error_handler.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/formatter.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/func.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/func_args_context.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/inst.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/inst_db.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/jit_allocator.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/jit_runtime.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/logger.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/pauth.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/ra_local.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/ra_pass.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/ra_stack.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/string.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/target.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/type.cpp
    ../3rd_party/asmjit-upstream/asmjit/core/virt_mem.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_assembler.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_builder.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_compiler.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_emit_helper.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_formatter.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_func.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_inst_api.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_inst_db.cpp
    ../3rd_party/asmjit-upstream/asmjit/x86/x86_ra_pass.cpp)

target_include_directories(AsmJit PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../3rd_party/asmjit-upstream)

# Upstream AsmJit's feature cascade sits inside a Doxygen-only guard, so
# ASMJIT_NO_BUILDER, ASMJIT_NO_COMPILER, and ASMJIT_NO_UJIT must all be set
# explicitly. These macros affect public headers and must match in consumers.
target_compile_definitions(AsmJit PUBLIC
    ASMJIT_NO_FOREIGN
    ASMJIT_NO_BUILDER
    ASMJIT_NO_COMPILER
    ASMJIT_NO_UJIT
    ASMJIT_NO_LOGGING
    ASMJIT_NO_TEXT
    ASMJIT_NO_INTROSPECTION
    ASMJIT_NO_JIT)

# /Gw puts each global variable in its own COMDAT, so /OPT:REF drops data that no linked code
# references, such as the AsmJit instruction tables in a consumer that never assembles code.
target_compile_options(AsmJit PRIVATE $<$<COMPILE_LANGUAGE:C,CXX>:/wd4100 /wd4996 /Gw>)

add_library(BlackBone
    Asm/AsmHelper32.cpp
    Asm/AsmHelper64.cpp
    Asm/LDasm.c
    DriverControl/DriverControl.cpp
    LocalHook/LocalHookBase.cpp
    LocalHook/TraceHook.cpp
    ManualMap/MExcept.cpp
    ManualMap/MMap.cpp
    ManualMap/Native/NtLoader.cpp
    Misc/InitOnce.cpp
    Misc/NameResolve.cpp
    Misc/Utils.cpp
    Patterns/PatternSearch.cpp
    PE/ImageNET.cpp
    PE/PEImage.cpp
    Process/MemBlock.cpp
    Process/Process.cpp
    Process/ProcessCore.cpp
    Process/ProcessMemory.cpp
    Process/ProcessModules.cpp
    Process/RPC/RemoteExec.cpp
    Process/RPC/RemoteHook.cpp
    Process/RPC/RemoteLocalHook.cpp
    Process/RPC/RemoteMemory.cpp
    Process/Threads/Thread.cpp
    Process/Threads/Threads.cpp
    Subsystem/NativeSubsystem.cpp
    Symbols/PDBHelper.cpp
    Symbols/SymbolCatalog.cpp
    Symbols/SymbolCatalogData.cpp
    Symbols/SymbolData.cpp
    Symbols/SymbolLoader.cpp)

target_include_directories(BlackBone PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_compile_options(BlackBone PRIVATE $<$<COMPILE_LANGUAGE:C,CXX>:/wd4100 /wd4996 /Gw>)

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    target_sources(BlackBone PRIVATE Syscalls/Syscall64.asm)
    target_link_libraries(BlackBone PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../3rd_party/DIA/lib/amd64/diaguids.lib)
    set(DIA_RUNTIME_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../DIA/x64)
else()
    target_sources(BlackBone PRIVATE
        ../3rd_party/rewolf-wow64ext/src/wow64ext.cpp
        Subsystem/Wow64Subsystem.cpp
        Subsystem/x86Subsystem.cpp
        Syscalls/Syscall32.asm)
    target_compile_options(BlackBone PRIVATE $<$<COMPILE_LANGUAGE:ASM_MASM>:/safeseh>)
    target_link_libraries(BlackBone PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../3rd_party/DIA/lib/diaguids.lib)
    set(DIA_RUNTIME_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../DIA/Win32)
endif()
target_link_libraries(BlackBone PUBLIC AsmJit PRIVATE ole32 shlwapi)

# Exports.def exports the assembly syscall_stub, which the Syscall.h templates call from the consumer.
if(BUILD_SHARED_LIBS)
    target_sources(BlackBone PRIVATE DllMain.cpp Exports.def)
    target_compile_definitions(BlackBone PRIVATE BLACKBONE_EXPORTS INTERFACE BLACKBONE_IMPORTS)
else()
    target_compile_definitions(BlackBone PUBLIC BLACKBONE_STATIC)
endif()

# Upstream AsmJit defaults to dllimport unless ASMJIT_STATIC or ASMJIT_EXPORTS is defined.
# An exporting DLL compiles AsmJit and its own callers with private empty ASMJIT_EXPORTS=, which
# matches upstream's api_build_p.h without C4005 redefinition warnings; consumers inherit neither
# macro and import the AsmJit copy inside BlackBone.dll. Otherwise AsmJit stays internal to every
# binary, and a DLL consumer that emits code through the public AsmJit types links its own copy:
# here BlackBoneTest and Samples link the AsmJit object library under the same condition.
if(BUILD_SHARED_LIBS AND BLACKBONE_EXPORT_ASMJIT)
    target_compile_definitions(AsmJit PRIVATE ASMJIT_EXPORTS=)
    target_compile_definitions(BlackBone PRIVATE ASMJIT_EXPORTS=)
else()
    target_compile_definitions(AsmJit PUBLIC ASMJIT_STATIC)
endif()

# Public headers depend on these macros (Trace.hpp),
# so consumers must compile with the same values as the library.
if(BLACKBONE_TRACE STREQUAL "")
    target_compile_definitions(BlackBone PUBLIC $<IF:$<CONFIG:Debug>,CONSOLE_TRACE,BLACKBONE_NO_TRACE>)
elseif(BLACKBONE_TRACE STREQUAL "OFF")
    target_compile_definitions(BlackBone PUBLIC BLACKBONE_NO_TRACE)
elseif(BLACKBONE_TRACE STREQUAL "CONSOLE")
    target_compile_definitions(BlackBone PUBLIC CONSOLE_TRACE)
elseif(NOT BLACKBONE_TRACE STREQUAL "FILE")
    message(FATAL_ERROR "BLACKBONE_TRACE must be empty, OFF, FILE, or CONSOLE, got '${BLACKBONE_TRACE}'")
endif()

# PDBHelper loads msdia140.dll at run time from the executable directory.
add_custom_command(TARGET BlackBone POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/$<CONFIG>
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${DIA_RUNTIME_DIR}/msdia140.dll ${DIA_RUNTIME_DIR}/symsrv.dll ${CMAKE_BINARY_DIR}/$<CONFIG>)
