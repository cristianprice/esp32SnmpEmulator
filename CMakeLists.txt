cmake_minimum_required(VERSION 3.16.0)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Firmware version label = `git describe`, refreshed before every build by tools/fw_version.py.
if(EXISTS "${CMAKE_SOURCE_DIR}/.pio/fw_version.txt")
    file(STRINGS "${CMAKE_SOURCE_DIR}/.pio/fw_version.txt" PROJECT_VER LIMIT_COUNT 1)
endif()
# lwIP SNMP MIB-II needs per-netif counters; this changes struct netif, so it must be build-wide.
idf_build_set_property(COMPILE_DEFINITIONS "MIB2_STATS=1" APPEND)
project(esp32SnmpEmulator)
