add_executable(Samples Main.cpp ManualMap.cpp)
target_link_libraries(Samples PRIVATE BlackBone)
# Emits code through the public AsmJit types; see BLACKBONE_EXPORT_ASMJIT in BlackBone.
if(BUILD_SHARED_LIBS AND NOT BLACKBONE_EXPORT_ASMJIT)
    target_link_libraries(Samples PRIVATE AsmJit)
endif()

add_executable(MinimalSample MinimalSample.cpp)
target_link_libraries(MinimalSample PRIVATE BlackBone)
