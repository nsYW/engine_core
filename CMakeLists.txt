cmake_minimum_required(VERSION 3.22)
project(engine_core LANGUAGES C CXX)

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

set(SIG_ENGINE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../sig_engine" CACHE PATH "Path to sig_engine repo")
set(THIRD_PARTY_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party" CACHE PATH "Path containing mimalloc, zlib-ng, libdeflate")

if(NOT TARGET sig_engine AND EXISTS "${SIG_ENGINE_DIR}/CMakeLists.txt")
    add_subdirectory("${SIG_ENGINE_DIR}" "${CMAKE_BINARY_DIR}/sig_engine")
endif()

if(NOT TARGET mimalloc_static AND EXISTS "${THIRD_PARTY_DIR}/mimalloc/src/static.c")
    add_library(mimalloc_static OBJECT "${THIRD_PARTY_DIR}/mimalloc/src/static.c")
    set_source_files_properties("${THIRD_PARTY_DIR}/mimalloc/src/static.c" PROPERTIES LANGUAGE CXX)
    target_include_directories(mimalloc_static PUBLIC "${THIRD_PARTY_DIR}/mimalloc/include")
    target_compile_options(mimalloc_static PRIVATE /nologo /TP /std:c++17 /O2 /Ob2 /Oi /Ot /W0 /DNDEBUG)
    target_compile_definitions(mimalloc_static PRIVATE MI_DEBUG=0 MI_WIN_USE_FLS=1 MI_SKIP_COLLECT_ON_EXIT=1)
endif()

if(NOT TARGET zlibstatic AND EXISTS "${THIRD_PARTY_DIR}/zlib-ng/CMakeLists.txt")
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(ZLIB_COMPAT OFF CACHE BOOL "" FORCE)
    set(ZLIB_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
    set(WITH_GTEST OFF CACHE BOOL "" FORCE)
    set(WITH_BENCHMARKS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${THIRD_PARTY_DIR}/zlib-ng" "${CMAKE_BINARY_DIR}/zlib-ng" EXCLUDE_FROM_ALL)
endif()

if(NOT TARGET libdeflate_static AND EXISTS "${THIRD_PARTY_DIR}/libdeflate/CMakeLists.txt")
    set(LIBDEFLATE_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
    set(LIBDEFLATE_BUILD_GZIP OFF CACHE BOOL "" FORCE)
    set(LIBDEFLATE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${THIRD_PARTY_DIR}/libdeflate" "${CMAKE_BINARY_DIR}/libdeflate" EXCLUDE_FROM_ALL)
endif()

add_library(engine_core STATIC
    src/cpu_features.cpp
    src/os_tune.cpp
    src/async_log.cpp
    src/hook_util.cpp
    src/compat_shield.cpp
    src/slab_alloc.cpp
    src/zip_core.cpp
    src/virtual_arena.cpp
    src/par_pool.cpp
    src/deferred_mt_init.cpp
    src/d3d_shader_cache.cpp
    src/threadpool_tamer.cpp
    src/crash_dump.cpp
    src/parallel_save_arena.cpp
    src/async_commit_spool.cpp
    src/startup_prefetch.cpp
    src/present_adapter.cpp
)
target_compile_features(engine_core PUBLIC cxx_std_20)
if(MSVC)
    target_compile_options(engine_core PUBLIC /nologo /O2 /W4 /wd4324 /utf-8 /EHsc /fp:precise)
endif()
target_include_directories(engine_core
    PUBLIC  "${CMAKE_CURRENT_SOURCE_DIR}/src"
    PRIVATE "${SIG_ENGINE_DIR}/src" "${CMAKE_BINARY_DIR}/zlib-ng" "${THIRD_PARTY_DIR}/libdeflate"
)
target_link_libraries(engine_core PRIVATE sig_engine mimalloc_static zlibstatic libdeflate_static advapi32 psapi)

if(PROJECT_IS_TOP_LEVEL)
    include(CTest)
    if(BUILD_TESTING)
        add_executable(test_config_ini tests/test_config_ini.cpp)
        target_link_libraries(test_config_ini PRIVATE engine_core)
        add_test(NAME config_ini COMMAND test_config_ini)
        set_tests_properties(config_ini PROPERTIES TIMEOUT 90)

        add_executable(test_text_codec tests/test_text_codec.cpp)
        target_link_libraries(test_text_codec PRIVATE engine_core)
        add_test(NAME text_codec COMMAND test_text_codec)
        set_tests_properties(text_codec PROPERTIES TIMEOUT 90)

        add_executable(test_par_pool tests/test_par_pool.cpp)
        target_link_libraries(test_par_pool PRIVATE engine_core)
        add_test(NAME par_pool COMMAND test_par_pool)
        set_tests_properties(par_pool PROPERTIES TIMEOUT 90)
    endif()
endif()
