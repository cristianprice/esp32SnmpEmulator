#pragma once
/* Strict pre-parse of an incoming SNMP request (review H1). Portable C: no lwIP or IDF
 * headers, host-tested in test/host. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SNMP_PEEK_NAME_MAX       32   /* community (lwIP SNMP_MAX_COMMUNITY_STR_LEN) */
#define SNMP_PEEK_USER_MAX       31   /* msgUserName: lwIP's 32-byte field keeps no NUL at 32 */
#define SNMP_PEEK_ENGINE_ID_MAX  32
#define SNMP_PEEK_AUTH_PARAM_MAX 12
#define SNMP_PEEK_PRIV_PARAM_MAX 8
#define SNMP_PEEK_CTX_MAX        32   /* contextEngineID, contextName */

enum {
    SNMP_PEEK_V1 = 0,
    SNMP_PEEK_V2C = 1,
    SNMP_PEEK_V3 = 3,
    SNMP_PEEK_MALFORMED = -1,
    SNMP_PEEK_BAD_VERSION = -2,   /* parsed, but not a version this agent knows */
};

typedef struct {
    int ver;                              /* SNMP_PEEK_* */
    char name[SNMP_PEEK_NAME_MAX + 1];    /* community (v1/v2c) or msgUserName (v3, may be "") */
} snmp_peek_t;

/* Reads version and community/msgUserName the way lwIP's snmp_msg.c reads them (element by
 * element, lwIP's length rules) and is stricter wherever the two could differ. Returns false
 * for anything it does not accept; the caller drops those frames (fail closed). */
bool snmp_peek(const uint8_t *buf, size_t len, snmp_peek_t *out);
