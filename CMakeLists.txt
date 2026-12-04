cmake_minimum_required(VERSION 3.16)
project(doorman VERSION 1.0.0 LANGUAGES C)

find_package(Threads REQUIRED)

include(CheckCSourceCompiles)
include(CMakePushCheckState)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(DOORMAN_BUILD_TESTS "Build the test suite" ON)
option(DOORMAN_BUILD_CLI "Build the doorman CLI application" ON)
option(DOORMAN_ENABLE_ASAN "Build with AddressSanitizer/UBSanitizer" OFF)
# Directory holding the sanitizer runtime DLL (llvm-mingw layout); needed
# so that ctest-spawned processes can load the runtime on Windows.
set(DOORMAN_SANITIZER_DLL_DIR "" CACHE PATH "Path to sanitizer runtime DLLs")
option(DOORMAN_ENABLE_FUZZ "Build the fuzzing harness (requires Clang + libFuzzer)" OFF)
option(DOORMAN_WERROR "Treat compiler warnings as errors" ON)

# ---- Compiler flags -------------------------------------------------
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set(DOORMAN_STRICT_FLAGS
        -Wall -Wextra -Wpedantic -Wshadow -Wcast-qual -Wstrict-prototypes
        -Wmissing-prototypes -Wpointer-arith -Wconversion)
    if(DOORMAN_WERROR)
        list(APPEND DOORMAN_STRICT_FLAGS -Werror)
    endif()
    if(DOORMAN_ENABLE_ASAN)
        set(DOORMAN_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
        set(DOORMAN_SAN_LINK_FLAGS -fsanitize=address,undefined)
        list(APPEND DOORMAN_STRICT_FLAGS ${DOORMAN_SAN_FLAGS})
        link_libraries(${DOORMAN_SAN_LINK_FLAGS})
    endif()
elseif(MSVC)
    set(DOORMAN_STRICT_FLAGS /W4)
    if(DOORMAN_WERROR)
        list(APPEND DOORMAN_STRICT_FLAGS /WX)
    endif()
    if(DOORMAN_ENABLE_ASAN)
        set(DOORMAN_SAN_FLAGS /fsanitize=address)
        set(DOORMAN_SAN_LINK_FLAGS /fsanitize=address)
        list(APPEND DOORMAN_STRICT_FLAGS ${DOORMAN_SAN_FLAGS})
        link_libraries(${DOORMAN_SAN_LINK_FLAGS})
    endif()
endif()

# Sanitizer support is probed with the actual compiler and runtime instead of
# being assumed from the compiler name. GCC on Windows (WinLibs) builds fine
# but ships no libasan/libubsan, so the probe fails there and the configure
# step reports the available alternatives instead of a broken build.
if(DOORMAN_ENABLE_ASAN)
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_FLAGS "${DOORMAN_SAN_FLAGS}")
    set(CMAKE_REQUIRED_LINK_OPTIONS "${DOORMAN_SAN_LINK_FLAGS}")
    check_c_source_compiles("int main(void) { return 0; }"
                            DOORMAN_SANITIZER_AVAILABLE)
    cmake_pop_check_state()
    if(NOT DOORMAN_SANITIZER_AVAILABLE)
        message(FATAL_ERROR
            "DOORMAN_ENABLE_ASAN=ON but the selected compiler cannot link "
            "the sanitizer runtime. Use Clang/llvm-mingw (Linux/macOS or "
            "llvm-mingw on Windows) or MSVC with /fsanitize=address. "
            "WinLibs GCC lacks libasan/libubsan. See README build section.")
    endif()
endif()

# libFuzzer detection drives the target, not a manual compile line. When the
# toolchain lacks -fsanitize=fuzzer (for example llvm-mingw on Windows), the
# harness is built with its portable deterministic driver instead.
if(DOORMAN_ENABLE_FUZZ AND NOT MSVC)
    # Always re-probe so a cached result from an earlier compiler choice
    # cannot pin the fallback driver in place.
    unset(DOORMAN_HAVE_LIBFUZZER CACHE)
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
    set(CMAKE_REQUIRED_LINK_OPTIONS "-fsanitize=fuzzer")
    check_c_source_compiles(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }"
        DOORMAN_HAVE_LIBFUZZER)
    cmake_pop_check_state()
endif()
if(DOORMAN_ENABLE_FUZZ AND NOT DOORMAN_HAVE_LIBFUZZER)
    message(STATUS
        "libFuzzer runtime unavailable; building the portable replay/mutation "
        "driver for the fuzz harness")
endif()

# ---- Third party: cJSON (vendored, MIT) ------------------------------
# Compiled with relaxed warnings: it is upstream code we do not own.
add_library(doorman_cjson OBJECT third_party/cJSON.c)
target_include_directories(doorman_cjson PRIVATE third_party)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(doorman_cjson PRIVATE -w)
endif()

# ---- Core library ----------------------------------------------------
add_library(doorman
    src/util.c
    src/parser.c
    src/schema.c
    src/policy.c
    src/scan.c
    src/audit.c
    src/engine.c
)
target_compile_options(doorman PRIVATE ${DOORMAN_STRICT_FLAGS})
target_include_directories(doorman
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
            ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(doorman PRIVATE doorman_cjson Threads::Threads)
set_target_properties(doorman PROPERTIES
    C_STANDARD 11
    PUBLIC_HEADER include/doorman/doorman.h
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

# math library for isfinite/floor on some platforms
if(UNIX AND NOT APPLE)
    target_link_libraries(doorman PRIVATE m)
endif()

# ---- CLI -------------------------------------------------------------
if(DOORMAN_BUILD_CLI)
    add_executable(doorman-cli app/cli.c)
    target_compile_options(doorman-cli PRIVATE ${DOORMAN_STRICT_FLAGS})
    target_link_libraries(doorman-cli PRIVATE doorman doorman_cjson)
    target_include_directories(doorman-cli PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
    set_target_properties(doorman-cli PROPERTIES OUTPUT_NAME doorman)
endif()

# ---- Tests -----------------------------------------------------------
if(DOORMAN_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ---- Install ---------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS doorman
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/doorman
)
if(DOORMAN_BUILD_CLI)
    install(TARGETS doorman-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
