/* lwIP options for the host build of the SNMP message parser (test_lwip_parse.c).
 * Only what snmp_msg.c, snmp_asn1.c, snmp_pbuf_stream.c and pbuf.c need. The SNMP limits are
 * the device's (src/CMakeLists.txt; SNMP_MAX_OBJ_ID_LEN keeps lwIP's default 50). No crypto:
 * the overflow tested here happens before authentication. */
#pragma once

#define NO_SYS                       1
#define LWIP_NETCONN                 0
#define LWIP_SOCKET                  0
#define LWIP_TCP                     0
#define LWIP_UDP                     1
#define LWIP_IPV4                    1
#define LWIP_IPV6                    0
#define MEM_LIBC_MALLOC              1
#define MEMP_MEM_MALLOC              1
#define LWIP_STATS                   0
#define LWIP_NOASSERT                1
#define SYS_LIGHTWEIGHT_PROT         0

#define LWIP_SNMP                    1
#define SNMP_USE_NETCONN             0
#define SNMP_USE_RAW                 1   /* snmp_raw.c is not built */
#define LWIP_SNMP_V3                 1
#define LWIP_SNMP_V3_MBEDTLS         0
#define LWIP_SNMP_V3_CRYPTO          0
#define LWIP_SNMP_CONFIGURE_VERSIONS 1
#define SNMP_MAX_OCTET_STRING_LEN    255
#define SNMP_MAX_COMMUNITY_STR_LEN   32
#define SNMP_TRAP_DESTINATIONS       1
