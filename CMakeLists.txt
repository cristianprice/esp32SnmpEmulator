cmake_minimum_required(VERSION 3.16.0)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# lwIP SNMP MIB-II needs per-netif counters; this changes struct netif, so it must be build-wide.
idf_build_set_property(COMPILE_DEFINITIONS "MIB2_STATS=1" APPEND)
project(esp32SnmpEmulator)
