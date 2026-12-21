# Regression check for the consumer snippet in README.md ("Compile-time Log
# Level") and in the Kconfig help of WIREGUARD_LOG_LEVEL. A minimal project
# whose main component is a consumer of this component under its registry
# name, fugo101__wireguard_lwip, found through EXTRA_COMPONENT_DIRS. The
# repository must therefore be checked out (or git-archived) into a directory
# named fugo101__wireguard_lwip, as CI does. Only configuring is needed:
# nothing here is meant to be flashed.
cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../..")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(wireguard_lwip_consumer_test)
