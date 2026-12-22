FILE(GLOB_RECURSE app_sources ${CMAKE_SOURCE_DIR}/src/*.c)

# lwIP ships an SNMP agent (v1/v2c/v3) that ESP-IDF does not build; compile it here.
set(LWIP_SNMP_DIR "${IDF_PATH}/components/lwip/lwip/src/apps/snmp")
set(lwip_snmp_sources
    ${LWIP_SNMP_DIR}/snmp_asn1.c
    ${LWIP_SNMP_DIR}/snmp_core.c
    ${LWIP_SNMP_DIR}/snmp_mib2.c
    ${LWIP_SNMP_DIR}/snmp_mib2_icmp.c
    ${LWIP_SNMP_DIR}/snmp_mib2_interfaces.c
    ${LWIP_SNMP_DIR}/snmp_mib2_ip.c
    ${LWIP_SNMP_DIR}/snmp_mib2_snmp.c
    ${LWIP_SNMP_DIR}/snmp_mib2_system.c
    ${LWIP_SNMP_DIR}/snmp_mib2_tcp.c
    ${LWIP_SNMP_DIR}/snmp_mib2_udp.c
    # security-patched copy of lwIP snmp_msg.c (review C1; the file header lists every change)
    ${CMAKE_SOURCE_DIR}/lwip_patched/snmp_msg.c
    ${LWIP_SNMP_DIR}/snmp_pbuf_stream.c
    ${LWIP_SNMP_DIR}/snmp_scalar.c
    ${LWIP_SNMP_DIR}/snmp_snmpv2_framework.c
    ${LWIP_SNMP_DIR}/snmp_snmpv2_usm.c
    ${LWIP_SNMP_DIR}/snmp_table.c
    ${LWIP_SNMP_DIR}/snmp_threadsync.c
    ${LWIP_SNMP_DIR}/snmp_traps.c
    ${LWIP_SNMP_DIR}/snmpv3.c
    ${LWIP_SNMP_DIR}/snmpv3_mbedtls.c)

idf_component_register(SRCS ${app_sources} ${lwip_snmp_sources}
                       INCLUDE_DIRS "." "${CMAKE_SOURCE_DIR}/include"
                       PRIV_INCLUDE_DIRS "${LWIP_SNMP_DIR}"
                       REQUIRES lwip mbedtls esp_netif esp_wifi esp_event nvs_flash esp_http_server esp_https_server
                                esp_driver_usb_serial_jtag json esp_timer esp_app_format driver esp_lcd espressif__mdns
                       EMBED_TXTFILES "${CMAKE_SOURCE_DIR}/data/config.json")

# SNMP options for lwIP's agent (only this component includes the SNMP app headers)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    LWIP_SNMP=1
    SNMP_USE_NETCONN=1
    SNMP_USE_RAW=0
    LWIP_SNMP_V3=1
    LWIP_SNMP_CONFIGURE_VERSIONS=1
    SNMP_MAX_OCTET_STRING_LEN=255
    SNMP_MAX_COMMUNITY_STR_LEN=32
    SNMP_TRAP_DESTINATIONS=1
    # lwip_patched/snmp_msg.c: lwIP checks its own parse against the receive loop's pre-parse
    # (review H1, snmp_agent.c)
    SNMP_MSG_REQUEST_CHECK=snmp_agent_request_check)
# lwIP sources trip a few warnings under ESP-IDF's -Werror set
set_source_files_properties(${lwip_snmp_sources} PROPERTIES COMPILE_OPTIONS "-Wno-error;-Wno-unused-function;-Wno-format")

# Create the LittleFS image from ./data and flash it together with the app
littlefs_create_partition_image(littlefs ../data FLASH_IN_PROJECT)
