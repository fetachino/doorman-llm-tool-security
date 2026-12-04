# Doorman test suite.
#
# Unit tests per module, an integration test over the shipped policy, a
# regression test that replays the evaluation corpus, and fuzz harnesses.
# Everything is compiled with the same strict flags as the library.

# Under sanitizer builds, ctest-spawned processes must be able to load the
# sanitizer runtime DLL (llvm-mingw ships it in the compiler bin dir).
if(DOORMAN_SANITIZER_DLL_DIR)
    set(DOORMAN_TEST_ENV "PATH=${DOORMAN_SANITIZER_DLL_DIR};$ENV{PATH}")
    # CMake list separator escaping for ENVIRONMENT values:
    string(REPLACE ";" "\\;" DOORMAN_TEST_ENV "${DOORMAN_TEST_ENV}")
else()
    set(DOORMAN_TEST_ENV "")
endif()

function(dm_add_test name)
    add_executable(${name} ${name}.c)
    target_link_libraries(${name} PRIVATE doorman doorman_cjson)
    target_include_directories(${name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    target_compile_options(${name} PRIVATE ${DOORMAN_STRICT_FLAGS})
    add_test(NAME ${name} COMMAND ${name})
    if(DOORMAN_SANITIZER_DLL_DIR)
        set_property(TEST ${name} PROPERTY ENVIRONMENT "${DOORMAN_TEST_ENV}")
    endif()
endfunction()

dm_add_test(smoke)
dm_add_test(test_util)
dm_add_test(test_parser)
dm_add_test(test_policy)
dm_add_test(test_schema)
dm_add_test(test_engine)
dm_add_test(test_thread)
target_link_libraries(test_thread PRIVATE Threads::Threads)

# Integration: exercises the CLI binary and the shipped example policy.
if(DOORMAN_BUILD_CLI)
    add_executable(test_integration test_integration.c)
    target_link_libraries(test_integration PRIVATE doorman doorman_cjson)
    target_include_directories(test_integration PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    target_compile_options(test_integration PRIVATE ${DOORMAN_STRICT_FLAGS})
    add_test(NAME test_integration COMMAND test_integration
        $<TARGET_FILE:doorman-cli>
        ${CMAKE_CURRENT_SOURCE_DIR}/../examples/policy/default.json
        ${CMAKE_CURRENT_SOURCE_DIR}/../examples/requests)
    if(DOORMAN_SANITIZER_DLL_DIR)
        set_property(TEST test_integration PROPERTY ENVIRONMENT
            "${DOORMAN_TEST_ENV}")
    endif()
endif()

# Regression: replays the adversarial + benign corpus through the engine.
# Skipped with a message when the corpus is not present (e.g. a bare
# checkout of the library only).
add_executable(test_corpus test_corpus.c)
target_link_libraries(test_corpus PRIVATE doorman doorman_cjson)
target_include_directories(test_corpus PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_options(test_corpus PRIVATE ${DOORMAN_STRICT_FLAGS})
add_test(NAME test_corpus COMMAND test_corpus
    ${CMAKE_CURRENT_SOURCE_DIR}/../evaluation/corpus
    ${CMAKE_CURRENT_SOURCE_DIR}/../examples/policy/default.json)
if(DOORMAN_SANITIZER_DLL_DIR)
    set_property(TEST test_corpus PROPERTY ENVIRONMENT "${DOORMAN_TEST_ENV}")
endif()

# Randomized corpus: seeded adversarial generation replayed through the
# same harness, so the suite is not limited to the static regression set.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    foreach(seed 1 42 2026)
        add_test(NAME test_random_corpus_${seed}
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_random_corpus.py
                $<TARGET_FILE:test_corpus>
                ${CMAKE_CURRENT_SOURCE_DIR}/../examples/policy/default.json
                ${CMAKE_CURRENT_SOURCE_DIR}/../evaluation/randomized_corpus.py
                ${CMAKE_CURRENT_BINARY_DIR}/randomized
                ${seed})
        if(DOORMAN_SANITIZER_DLL_DIR)
            set_property(TEST test_random_corpus_${seed} PROPERTY ENVIRONMENT
                "${DOORMAN_TEST_ENV}")
        endif()
    endforeach()
endif()

# Fuzzing. The libFuzzer harness is built only when the toolchain supports
# -fsanitize=fuzzer (Clang). The standalone mutation fuzzer runs anywhere
# and is part of the default test suite.
add_executable(fuzz_standalone fuzz/fuzz_standalone.c)
target_link_libraries(fuzz_standalone PRIVATE doorman doorman_cjson)
target_include_directories(fuzz_standalone PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_options(fuzz_standalone PRIVATE ${DOORMAN_STRICT_FLAGS})
add_test(NAME fuzz_standalone COMMAND fuzz_standalone 20000)
if(DOORMAN_SANITIZER_DLL_DIR)
    set_property(TEST fuzz_standalone PROPERTY ENVIRONMENT
        "${DOORMAN_TEST_ENV}")
endif()

if(DOORMAN_ENABLE_FUZZ)
    add_executable(fuzz_libfuzzer fuzz/fuzz_libfuzzer.c)
    target_link_libraries(fuzz_libfuzzer PRIVATE doorman doorman_cjson)
    target_include_directories(fuzz_libfuzzer PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    target_compile_options(fuzz_libfuzzer PRIVATE ${DOORMAN_STRICT_FLAGS})
    if(DOORMAN_HAVE_LIBFUZZER)
        target_compile_options(fuzz_libfuzzer PRIVATE -fsanitize=fuzzer)
        target_link_options(fuzz_libfuzzer PRIVATE -fsanitize=fuzzer)
    else()
        # No libFuzzer runtime: the harness provides its own deterministic
        # mutation driver so the target and its test still build and run
        # everywhere, including llvm-mingw on Windows.
        target_compile_definitions(fuzz_libfuzzer PRIVATE
            DOORMAN_FUZZ_STANDALONE)
    endif()
    add_test(NAME fuzz_libfuzzer COMMAND fuzz_libfuzzer -runs=20000
        -max_len=4096)
    if(DOORMAN_SANITIZER_DLL_DIR)
        set_property(TEST fuzz_libfuzzer PROPERTY ENVIRONMENT
            "${DOORMAN_TEST_ENV}")
    endif()
endif()
