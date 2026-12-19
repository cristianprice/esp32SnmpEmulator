#pragma once
/* RAM configuration (cJSON tree) backed by /littlefs/config.json.
 * The file is written ONLY by cfg_save() (MCP save_config). Everything else changes RAM only. */
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"
#include "cJSON.h"

#define CFG_MAX_COMMUNITIES 16

enum {
    CFG_CH_DEVICE  = 1 << 0,
    CFG_CH_AGENT   = 1 << 1,   /* ports, communities, versions, enterprise oid */
    CFG_CH_V3      = 1 << 2,   /* engine id / users */
    CFG_CH_MIB     = 1 << 3,   /* scalars/tables structure or values */
    CFG_CH_DISPLAY = 1 << 4,
    CFG_CH_LOG     = 1 << 5,
    CFG_CH_MCP     = 1 << 6,
    CFG_CH_VALUES  = 1 << 7,   /* only instance values changed (no structural change) */
    CFG_CH_HTTP    = 1 << 8,
    CFG_CH_ALL     = 0x17F,
};

typedef void (*cfg_listener_t)(unsigned changes);

esp_err_t   cfg_init(void);                 /* mount LittleFS, load file or embedded defaults */
void        cfg_lock(void);                 /* recursive; also serializes SNMP request processing */
void        cfg_unlock(void);
cJSON      *cfg_root(void);                 /* live tree; caller must hold the lock */
const char *cfg_source(void);               /* "flash" or "defaults" */
bool        cfg_storage_ok(void);
bool        cfg_dirty(void);
void        cfg_add_listener(cfg_listener_t fn);
/* Mark RAM config changed (sets dirty) and notify listeners (called with the lock held). */
void        cfg_changed(unsigned changes);

bool        cfg_validate(const cJSON *root, char *err, size_t n);
/* Validate `candidate` and, if valid, replace the live config (takes ownership on success). */
bool        cfg_replace(cJSON *candidate, unsigned changes, char *err, size_t n);
/* RFC 7396 merge patch applied to a copy of the live tree (optionally to one top-level section). */
bool        cfg_merge_patch(const char *section, const cJSON *patch, char *err, size_t n);

/* RFC 7396 merge of patch into target (no validation). */
void        cfg_json_merge(cJSON *target, const cJSON *patch);

esp_err_t   cfg_save(char *err, size_t n);      /* the only writer of config.json */
bool        cfg_reload(char *err, size_t n);    /* discard RAM changes, re-read file */
bool        cfg_factory_reset(char *err, size_t n); /* embedded defaults into RAM (not saved) */
bool        cfg_payload_can_remove(const char *id, char *err, size_t n); /* lock held */

/* helpers (lock held) */
const cJSON *cfg_get(const char *path);         /* "agent.communities.read" */
const char  *cfg_str_of(const cJSON *obj, const char *key, const char *def);
const char  *cfg_str(const char *path, const char *def);
int          cfg_int(const char *path, int def);
bool         cfg_bool(const char *path, bool def);
