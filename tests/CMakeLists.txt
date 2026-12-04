# Filled in with the test suite; smoke target first.
add_executable(smoke_build smoke.c)
target_link_libraries(smoke_build PRIVATE doorman doorman_cjson)
target_include_directories(smoke_build PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_options(smoke_build PRIVATE ${DOORMAN_STRICT_FLAGS})
add_test(NAME smoke COMMAND smoke_build)
