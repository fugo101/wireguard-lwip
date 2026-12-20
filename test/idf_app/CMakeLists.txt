# Compile check for CI and local use: a minimal ESP-IDF project that pulls in
# this component through override_path (main/idf_component.yml) and calls its
# public API. Nothing here is meant to be flashed. override_path names the
# component after its directory, so the repository must be checked out (or
# git-archived) into a directory named wireguard_lwip.
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(wireguard_lwip_build_test)

# Any warning in this component's own sources fails the build.
idf_component_get_property(wg_lib wireguard_lwip COMPONENT_LIB)
target_compile_options(${wg_lib} PRIVATE -Werror)
