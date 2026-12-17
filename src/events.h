#pragma once
/* Internal event bus: every event is logged on serial and shown as an OLED toast. Nothing is stored. */
typedef enum {
    EV_NET_STA_CONNECTING, EV_NET_STA_GOT_IP, EV_NET_STA_FAIL, EV_NET_STA_LOST,
    EV_NET_AP_START, EV_NET_AP_CLIENT_JOIN, EV_NET_AP_CLIENT_LEAVE, EV_NET_WIFI_SAVED,
    EV_CFG_LOADED, EV_CFG_SAVED, EV_CFG_ERROR,
    EV_TRAP_SENT, EV_TRAP_FAIL, EV_SNMP_SET, EV_MCP, EV_INFO,
} ev_type_t;

typedef void (*ev_sink_t)(ev_type_t type, const char *text);

void events_post(ev_type_t type, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void events_set_sink(ev_sink_t sink);
