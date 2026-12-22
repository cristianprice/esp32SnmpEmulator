#pragma once
/* Config-driven enterprise MIB (scalars + conceptual tables) exposed through lwIP's SNMP agent
 * as a single leaf node rooted at agent.enterprise_oid. All functions require the config lock. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "cJSON.h"
#include "snmp_types.h"

struct snmp_mib;
typedef struct mib_view mib_view_t;

/* Validate the mib section of `root` and build its instance view (out may be NULL for a dry run). */
bool  mib_build(const cJSON *root, mib_view_t **out, char *err, size_t n);
void  mib_view_free(mib_view_t *v);
/* Make `v` (built from the config tree that is installed at the same time) the active view and
 * return the previous one, which the caller frees together with the old tree (review H5). */
mib_view_t *mib_install(mib_view_t *v);
const struct snmp_mib *mib_enterprise(void);
const struct snmp_mib *mib_mib2(void);        /* lwIP MIB-II with config overrides */
int   mib_instance_count(void);

/* "temperature", "portTable.portStatus[2]", "portTable.portDescr[\"a\",3]" or a dotted OID */
bool  mib_resolve_ref(const char *ref, snmp_oid_t *oid, char *err, size_t n);
/* Read any instance (built-in MIB-II or enterprise) through lwIP. lwIP's get_value callbacks
 * write up to SNMP_MAX_VALUE_SIZE bytes without a size argument, so cap must be at least
 * MIBV_MAX_LEN (static assert in mib.c); a smaller buffer is refused (review H4). */
bool  mib_read(const snmp_oid_t *oid, uint8_t *type, uint8_t *buf, size_t cap, uint16_t *len);
/* Next instance after `oid` in the full agent view (what GETNEXT returns). */
bool  mib_read_next(const snmp_oid_t *oid, snmp_oid_t *next, uint8_t *type, uint8_t *buf, size_t cap, uint16_t *len);
/* Set an enterprise instance value from JSON (MCP set_value); ignores SNMP access flags. */
bool  mib_set_json(const snmp_oid_t *oid, const cJSON *value, char *err, size_t n);
