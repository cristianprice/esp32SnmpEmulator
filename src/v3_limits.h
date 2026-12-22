#pragma once
/* SNMPv3 user name limits (review H6, lesson 30). Portable C + cJSON, host-tested.
 *
 * lwIP's usmUserTable walk (snmp_snmpv2_usm.c usmusertable_get_next_instance) builds each row
 * index in a 32-entry stack array: 1 + engine ID length + 1 + user name length entries, so
 * engine ID + name must stay <= 30 bytes or a walk overflows the stack. lwIP also keeps a
 * 32-byte msgUserName without a NUL, so names are capped at 31.
 *
 * Users that do not fit are never handed to lwIP (snmp_agent.c leaves them out: disabled).
 * New or changed users and engine ID changes must fit (cfg_replace); a stored config with a
 * user that does not fit still loads, that user just stays disabled. */
#include <stdbool.h>
#include <stddef.h>
#include "cJSON.h"

#define V3_NAME_MAX           31
#define V3_ENGINE_ID_NAME_MAX 30
#define V3_DEFAULT_ENGINE_LEN 11   /* RFC 3411 format 3 (MAC) engine ID built by snmp_agent.c */

/* Engine ID length the agent uses for this agent.v3 object (configured hex or the MAC default). */
size_t v3_engine_id_len(const cJSON *v3);
bool   v3_user_fits(size_t engine_id_len, const char *name);
/* Checks every user of `candidate` against the limits. A user that does not fit is accepted
 * only when `current` has the identical user and the same engine ID length (it was stored
 * before the limit existed and stays disabled). */
bool   v3_check_user_limits(const cJSON *candidate, const cJSON *current, char *err, size_t n);
