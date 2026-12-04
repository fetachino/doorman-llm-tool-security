# Doorman test suite.
#
# Unit tests per module, an integration test over the shipped policy, a
# regression test that replays the evaluation corpus, and fuzz harnesses.
# Everything is compiled with the same strict flags as the library.

function(dm_add_test name)
    add_executable(${name} ${name}.c)
    target_link_libraries(${name} PRIVATE doorman doorman_cjson)
    target_include_directories(${name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    target_compile_options(${name} PRIVATE ${DOORMAN_STRICT_FLAGS})
    add_test(NAME ${name} COMMAND ${name})
endfunction()

dm_add_test(smoke)
dm_add_test(test_util)
dm_add_test(test_parser)
dm_add_test(test_policy)
dm_add_test(test_schema)
dm_add_test(test_engine)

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

if(DOORMAN_ENABLE_FUZZ)
    add_executable(fuzz_libfuzzer fuzz/fuzz_libfuzzer.c)
    target_link_libraries(fuzz_libfuzzer PRIVATE doorman doorman_cjson)
    target_include_directories(fuzz_libfuzzer PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
        ${CMAKE_CURRENT_SOURCE_DIR}/../src)
    target_compile_options(fuzz_libfuzzer PRIVATE
        -fsanitize=fuzzer ${DOORMAN_STRICT_FLAGS})
    target_link_options(fuzz_libfuzzer PRIVATE -fsanitize=fuzzer)
endif()
