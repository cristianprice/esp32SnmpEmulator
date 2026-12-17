#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "cJSON.h"

void     snmp_agent_start(void);                   /* after cfg_init(); applies config, starts UDP task */
bool     snmp_agent_request_can_write(void);       /* in MIB set_test: false for read-only v3 users */
void     snmp_agent_engine_id(uint8_t *buf, uint8_t *len);   /* our (authoritative) engine id, max 32 bytes */
uint32_t snmp_agent_engine_boots(void);
uint32_t snmp_agent_engine_time(void);
void     snmp_agent_count_trap(void);              /* snmpOutTraps */
cJSON   *snmp_agent_stats_json(void);
/* Set lwIP ifTable type/speed on all netifs (call after the WiFi netifs exist). */
void     snmp_agent_netif_init(void);
