#pragma once
/* lwIP socket budget (lesson 17), checked at compile time against CONFIG_LWIP_MAX_SOCKETS.
 *
 * Every esp_http_server instance uses 3 sockets of its own (listen, control, and a short-lived
 * one each time work is queued to it) plus max_open_sockets clients. During an http_sim port
 * change the new HTTP and HTTPS listeners start before the old ones are retired, so both
 * generations exist at once.
 *
 *   user                          C3 (no PSRAM)   S3 (PSRAM)
 *   MCP server       3 + 4             7              7
 *   HTTP simulator   3 + clients       4              5
 *   HTTPS simulator  3 + 1             4              4
 *   staged HTTP + HTTPS                8              9
 *   send_trap UDP socket               1              1
 *   SNMP agent netconn                 1              1
 *   worst case                        25             27   (CONFIG_LWIP_MAX_SOCKETS 26 / 28)
 *
 * mDNS, DNS and DHCP use raw lwIP PCBs, not sockets. A retired listener whose stop is still
 * waiting for a stalled request keeps its sockets; the next httpd_start then fails cleanly
 * ("could not start ..."), it does not crash. */
#include "sdkconfig.h"

#define SOCK_HTTPD_INTERNAL 3
#define SOCK_MCP_CLIENTS    4
#ifdef CONFIG_SPIRAM
#define SOCK_HTTP_SIM_CLIENTS 2
#else
#define SOCK_HTTP_SIM_CLIENTS 1
#endif
#define SOCK_HTTPS_SIM_CLIENTS 1
#define SOCK_TRAP 1
#define SOCK_SNMP 1

#define SOCK_WORST_CASE                                                   \
    ((SOCK_HTTPD_INTERNAL + SOCK_MCP_CLIENTS) +                           \
     2 * (SOCK_HTTPD_INTERNAL + SOCK_HTTP_SIM_CLIENTS) +                  \
     2 * (SOCK_HTTPD_INTERNAL + SOCK_HTTPS_SIM_CLIENTS) + SOCK_TRAP + SOCK_SNMP)

_Static_assert(SOCK_WORST_CASE <= CONFIG_LWIP_MAX_SOCKETS,
               "socket budget exceeds CONFIG_LWIP_MAX_SOCKETS (see socket_budget.h)");
