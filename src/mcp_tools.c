#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include "mcp_tools.h"
#include "config_store.h"
#include "mib.h"
#include "mib_value.h"
#include "snmp_agent.h"
#include "trap_sender.h"
#include "net.h"
#include "events.h"
#include "http_payload.h"
#include "http_sim.h"
#include "http_tls.h"
#include "mcp_limits.h"
#include "sys_health.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_idf_version.h"
#include "esp_app_desc.h"

static const char *TAG = "mcp";

#define MASK        "********"
#define WALK_MAX    200
#define SNAP_MAX    1600   /* instances read when snapshotting a live MIB-II object */

typedef cJSON *(*tool_fn)(const cJSON *a, char *err, size_t n);

/* ---------- helpers ---------- */

static const char *astr(const cJSON *a, const char *k)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(a, k);
    return cJSON_IsString(j) ? j->valuestring : NULL;
}

static cJSON *msg(const char *fmt, ...)
{
    char b[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddStringToObject(o, "message", b);
    return o;
}

static cJSON *copy_root(void)
{
    cfg_lock();
    cJSON *c = cJSON_Duplicate(cfg_root(), true);
    cfg_unlock();
    return c;
}

/* root.sec.key as array (created when missing) */
static cJSON *arr_of(cJSON *root, const char *sec, const char *key)
{
    cJSON *s = cJSON_GetObjectItemCaseSensitive(root, sec);
    if (!cJSON_IsObject(s)) {
        cJSON_DeleteItemFromObjectCaseSensitive(root, sec);
        s = cJSON_AddObjectToObject(root, sec);
    }
    cJSON *a = cJSON_GetObjectItemCaseSensitive(s, key);
    if (!cJSON_IsArray(a)) {
        cJSON_DeleteItemFromObjectCaseSensitive(s, key);
        a = cJSON_AddArrayToObject(s, key);
    }
    return a;
}

static cJSON *v3_users(cJSON *root)
{
    cJSON *agent = cJSON_GetObjectItemCaseSensitive(root, "agent");
    if (!cJSON_IsObject(agent)) agent = cJSON_AddObjectToObject(root, "agent");
    return arr_of(agent, "v3", "users");
}

/* agent.communities as an array; a legacy {read, write} object is converted in place. */
static cJSON *communities(cJSON *root)
{
    cJSON *agent = cJSON_GetObjectItemCaseSensitive(root, "agent");
    if (!cJSON_IsObject(agent)) agent = cJSON_AddObjectToObject(root, "agent");
    cJSON *c = cJSON_GetObjectItemCaseSensitive(agent, "communities");
    if (cJSON_IsArray(c)) return c;
    cJSON *arr = cJSON_CreateArray();
    const char *def[2][2] = {{"read", "public"}, {"write", "private"}};
    for (int i = 0; i < 2; i++) {
        const char *v = c ? cfg_str_of(c, def[i][0], "") : def[i][1];
        if (!*v) continue;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "name", v);
        cJSON_AddStringToObject(o, "access", i ? "rw" : "ro");
        cJSON_AddItemToArray(arr, o);
    }
    if (c) cJSON_ReplaceItemInObjectCaseSensitive(agent, "communities", arr);
    else cJSON_AddItemToObject(agent, "communities", arr);
    return arr;
}

static cJSON *find_by_name(const cJSON *arr, const char *name, int *idx)
{
    int i = 0;
    cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        const char *s = astr(o, "name");
        if (s && name && !strcmp(s, name)) {
            if (idx) *idx = i;
            return o;
        }
        i++;
    }
    return NULL;
}

/* Validate + install the edited copy; on failure the copy and result are freed. */
static cJSON *commit(cJSON *copy, unsigned changes, cJSON *result, char *err, size_t n)
{
    if (!cfg_replace(copy, changes, err, n)) {
        cJSON_Delete(copy);
        cJSON_Delete(result);
        return NULL;
    }
    if (!result) result = msg("applied (RAM only; call save_config to persist)");
    return result;
}

static void mask_users(cJSON *users)
{
    cJSON *u;
    cJSON_ArrayForEach(u, users) {
        const char *keys[] = {"auth_pass", "priv_pass"};
        for (int k = 0; k < 2; k++) {
            const char *v = astr(u, keys[k]);
            if (v && *v) cJSON_ReplaceItemInObjectCaseSensitive(u, keys[k], cJSON_CreateString(MASK));
        }
    }
}

/* Replace masked passwords in an incoming users array with the current ones. */
static bool unmask_users(cJSON *users, char *err, size_t n)
{
    if (!cJSON_IsArray(users)) return true;
    bool ok = true;
    cfg_lock();
    const cJSON *cur = cfg_get("agent.v3.users");
    cJSON *u;
    cJSON_ArrayForEach(u, users) {
        const char *keys[] = {"auth_pass", "priv_pass"};
        for (int k = 0; k < 2; k++) {
            const char *v = astr(u, keys[k]);
            if (!v || strcmp(v, MASK)) continue;
            const cJSON *old = find_by_name((cJSON *)cur, astr(u, "name"), NULL);
            const char *ov = old ? astr(old, keys[k]) : NULL;
            if (!ov) {
                snprintf(err, n, "user '%s': masked %s given but no existing password", astr(u, "name") ? astr(u, "name") : "?", keys[k]);
                ok = false;
            } else {
                cJSON_ReplaceItemInObjectCaseSensitive(u, keys[k], cJSON_CreateString(ov));
            }
        }
    }
    cfg_unlock();
    return ok;
}

static cJSON *value_json(const snmp_oid_t *oid, uint8_t type, const uint8_t *buf, uint16_t len)
{
    char os[256];
    oid_format(oid, os, sizeof(os));
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "oid", os);
    cJSON_AddStringToObject(o, "type", mibv_type_name(type));
    cJSON *v = mibv_to_json(type, buf, len);
    cJSON_AddItemToObject(o, "value", v ? v : cJSON_CreateNull());
    return o;
}

/* ---------- MIB-II dictionary (names for snapshots / lookups) ---------- */

typedef struct { const char *name, *oid, *cols; } m2_t;

static const m2_t s_m2[] = {
    {"sysDescr", "1.3.6.1.2.1.1.1", NULL}, {"sysObjectID", "1.3.6.1.2.1.1.2", NULL},
    {"sysUpTime", "1.3.6.1.2.1.1.3", NULL}, {"sysContact", "1.3.6.1.2.1.1.4", NULL},
    {"sysName", "1.3.6.1.2.1.1.5", NULL}, {"sysLocation", "1.3.6.1.2.1.1.6", NULL},
    {"sysServices", "1.3.6.1.2.1.1.7", NULL},
    {"ifNumber", "1.3.6.1.2.1.2.1", NULL},
    {"ifTable", "1.3.6.1.2.1.2.2",
     "ifIndex:integer,ifDescr:octet_string,ifType:integer,ifMtu:integer,ifSpeed:gauge32,ifPhysAddress:octet_string,"
     "ifAdminStatus:integer,ifOperStatus:integer,ifLastChange:timeticks,ifInOctets:counter32,ifInUcastPkts:counter32,"
     "ifInNUcastPkts:counter32,ifInDiscards:counter32,ifInErrors:counter32,ifInUnknownProtos:counter32,"
     "ifOutOctets:counter32,ifOutUcastPkts:counter32,ifOutNUcastPkts:counter32,ifOutDiscards:counter32,"
     "ifOutErrors:counter32,ifOutQLen:gauge32,ifSpecific:oid"},
    {"atTable", "1.3.6.1.2.1.3.1", "atIfIndex:integer,atPhysAddress:octet_string,atNetAddress:ipaddress"},
    {"ipForwarding", "1.3.6.1.2.1.4.1", NULL}, {"ipDefaultTTL", "1.3.6.1.2.1.4.2", NULL},
    {"ipAddrTable", "1.3.6.1.2.1.4.20",
     "ipAdEntAddr:ipaddress,ipAdEntIfIndex:integer,ipAdEntNetMask:ipaddress,ipAdEntBcastAddr:integer,ipAdEntReasmMaxSize:integer"},
    {"ipRouteTable", "1.3.6.1.2.1.4.21",
     "ipRouteDest:ipaddress,ipRouteIfIndex:integer,ipRouteMetric1:integer,ipRouteMetric2:integer,ipRouteMetric3:integer,"
     "ipRouteMetric4:integer,ipRouteNextHop:ipaddress,ipRouteType:integer,ipRouteProto:integer,ipRouteAge:integer,"
     "ipRouteMask:ipaddress,ipRouteMetric5:integer,ipRouteInfo:oid"},
    {"ipNetToMediaTable", "1.3.6.1.2.1.4.22",
     "ipNetToMediaIfIndex:integer,ipNetToMediaPhysAddress:octet_string,ipNetToMediaNetAddress:ipaddress,ipNetToMediaType:integer"},
    {"tcpConnTable", "1.3.6.1.2.1.6.13",
     "tcpConnState:integer,tcpConnLocalAddress:ipaddress,tcpConnLocalPort:integer,tcpConnRemAddress:ipaddress,tcpConnRemPort:integer"},
    {"udpTable", "1.3.6.1.2.1.7.5", "udpLocalAddress:ipaddress,udpLocalPort:integer"},
};
#define M2_N (sizeof(s_m2) / sizeof(s_m2[0]))

static const uint32_t MIB2[] = {1, 3, 6, 1, 2, 1};

static bool is_mib2(const snmp_oid_t *o)
{
    return o->len >= 8 && !memcmp(o->v, MIB2, sizeof(MIB2));
}

static const m2_t *m2_by_oid(const snmp_oid_t *o)
{
    for (size_t i = 0; i < M2_N; i++) {
        snmp_oid_t d;
        if (oid_parse(s_m2[i].oid, &d) && !oid_cmp(&d, o)) return &s_m2[i];
    }
    return NULL;
}

static const m2_t *m2_by_name(const char *s, size_t len)
{
    for (size_t i = 0; i < M2_N; i++) {
        if (strlen(s_m2[i].name) == len && !strncmp(s_m2[i].name, s, len)) return &s_m2[i];
    }
    return NULL;
}

/* "ifTable" or "1.3.6.1.2.1.2.2" -> object OID (8 arcs under MIB-II) */
static bool m2_object(const char *arg, snmp_oid_t *o, char *err, size_t n)
{
    const m2_t *d = arg ? m2_by_name(arg, strlen(arg)) : NULL;
    if (!arg || !oid_parse(d ? d->oid : arg, o)) {
        snprintf(err, n, "'object' must be a MIB-II name (e.g. ifTable, sysDescr) or OID like 1.3.6.1.2.1.2.2");
        return false;
    }
    if (!is_mib2(o)) { snprintf(err, n, "%s is not under MIB-II (1.3.6.1.2.1)", arg); return false; }
    if (o->len != 8) {
        snprintf(err, n, "give the object OID 1.3.6.1.2.1.<group>.<object> (8 arcs, e.g. 1.3.6.1.2.1.2.2 for ifTable), not an instance/column");
        return false;
    }
    return true;
}

/* Config entry (scalar or table) whose oid equals o: returns the array and index. */
static cJSON *find_override(cJSON *root, const snmp_oid_t *o, int *idx)
{
    const char *kinds[] = {"scalars", "tables"};
    for (int k = 0; k < 2; k++) {
        cJSON *arr = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "mib"), kinds[k]);
        int i = 0;
        cJSON *e;
        cJSON_ArrayForEach(e, arr) {
            snmp_oid_t eo;
            const char *s = astr(e, "oid");
            if (s && oid_parse(s, &eo) && !oid_cmp(&eo, o)) {
                *idx = i;
                return arr;
            }
            i++;
        }
    }
    return NULL;
}

static bool col_def(const m2_t *d, int id, char *name, size_t nl, char *type, size_t tl)
{
    snprintf(name, nl, "c%d", id);
    if (type) *type = 0;
    if (!d || !d->cols) return false;
    const char *p = d->cols;
    for (int i = 1; i < id && p; i++) {
        p = strchr(p, ',');
        if (p) p++;
    }
    if (!p) return false;
    const char *colon = strchr(p, ':');
    const char *end = strchr(p, ',');
    if (!end) end = p + strlen(p);
    if (!colon || colon > end) return false;
    snprintf(name, nl, "%.*s", (int)(colon - p), p);
    if (type) snprintf(type, tl, "%.*s", (int)(end - colon - 1), colon + 1);
    return true;
}

#define SNAP_COLS 32

/* Copy the live MIB-II object into the config as an override (applied immediately). */
static cJSON *snapshot(const snmp_oid_t *obj, char *err, size_t n)
{
    const m2_t *d = m2_by_oid(obj);
    char name[48];
    if (d) snprintf(name, sizeof(name), "%s", d->name);
    else snprintf(name, sizeof(name), "mib2_%u_%u", (unsigned)obj->v[6], (unsigned)obj->v[7]);
    char oidstr[64];
    oid_format(obj, oidstr, sizeof(oidstr));

    cJSON *copy = copy_root();
    int idx;
    if (find_override(copy, obj, &idx)) {
        snprintf(err, n, "%s is already overridden (edit it with set_value/update_*, or restore_mib2 first)", oidstr);
        cJSON_Delete(copy);
        return NULL;
    }

    uint8_t *buf = malloc(MIBV_MAX_LEN);
    cJSON *rows = cJSON_CreateArray();
    cJSON *scalar = NULL;
    uint8_t ctype[SNAP_COLS] = {0};
    bool bad = false;
    int count = 0;
    snmp_oid_t cur = *obj, next;
    uint8_t type;
    uint16_t len;
    while (buf && count < SNAP_MAX && mib_read_next(&cur, &next, &type, buf, MIBV_MAX_LEN, &len)) {
        if (!oid_is_prefix(obj, &next)) break;
        cur = next;
        count++;
        if (next.len == obj->len + 1 && next.v[obj->len] == 0 && !scalar && !cJSON_GetArraySize(rows)) {
            scalar = cJSON_CreateObject();
            cJSON_AddStringToObject(scalar, "name", name);
            cJSON_AddStringToObject(scalar, "oid", oidstr);
            cJSON_AddStringToObject(scalar, "type", mibv_type_name(type));
            cJSON_AddStringToObject(scalar, "access", "ro");
            cJSON_AddItemToObject(scalar, "value", mibv_to_json(type, buf, len));
            continue;
        }
        if (scalar || next.len < obj->len + 3 || next.v[obj->len] != 1 || next.v[obj->len + 1] >= SNAP_COLS) {
            bad = true;
            break;
        }
        int col = (int)next.v[obj->len + 1];
        snmp_oid_t sfx = {0};
        for (int i = obj->len + 2; i < next.len; i++) oid_append(&sfx, next.v[i]);
        char ix[160];
        oid_format(&sfx, ix, sizeof(ix));
        if (!ctype[col]) ctype[col] = type;
        cJSON *row = NULL, *r;
        cJSON_ArrayForEach(r, rows) {
            if (!strcmp(astr(r, "_index"), ix)) { row = r; break; }
        }
        if (!row) {
            row = cJSON_CreateObject();
            cJSON_AddStringToObject(row, "_index", ix);
            cJSON_AddItemToArray(rows, row);
        }
        char cname[48];
        col_def(d, col, cname, sizeof(cname), NULL, 0);
        cJSON_AddItemToObject(row, cname, mibv_to_json(type, buf, len));
    }
    free(buf);

    if (bad) {
        snprintf(err, n, "%s does not look like a scalar or conceptual table", oidstr);
    } else if (!scalar && !cJSON_GetArraySize(rows) && !(d && d->cols)) {
        snprintf(err, n, "%s has no live instances to copy", oidstr);
        bad = true;
    } else if (cJSON_GetArraySize(rows) > 64) {
        snprintf(err, n, "%s has %d rows; at most 64 can be overridden", oidstr, cJSON_GetArraySize(rows));
        bad = true;
    }
    if (bad) {
        cJSON_Delete(rows);
        cJSON_Delete(scalar);
        cJSON_Delete(copy);
        return NULL;
    }

    cJSON *res = cJSON_CreateObject();
    cJSON_AddStringToObject(res, "overridden", name);
    cJSON_AddStringToObject(res, "oid", oidstr);
    if (scalar) {
        cJSON_Delete(rows);
        cJSON_AddItemToArray(arr_of(copy, "mib", "scalars"), scalar);
        cJSON_AddStringToObject(res, "kind", "scalar");
    } else {
        cJSON *t = cJSON_CreateObject();
        cJSON_AddStringToObject(t, "name", name);
        cJSON_AddStringToObject(t, "oid", oidstr);
        cJSON_AddBoolToObject(t, "raw_index", true);
        cJSON *cols = cJSON_AddArrayToObject(t, "columns");
        int ncols = 0;
        for (int c = 1; c < SNAP_COLS; c++) {
            char cname[48], tname[24];
            bool known = col_def(d, c, cname, sizeof(cname), tname, sizeof(tname));
            if (!ctype[c] && !(known && !cJSON_GetArraySize(rows))) continue;   /* empty table: use dictionary */
            cJSON *col = cJSON_CreateObject();
            cJSON_AddNumberToObject(col, "id", c);
            cJSON_AddStringToObject(col, "name", cname);
            cJSON_AddStringToObject(col, "type", ctype[c] ? mibv_type_name(ctype[c]) : tname);
            cJSON_AddStringToObject(col, "access", "ro");
            cJSON_AddItemToArray(cols, col);
            ncols++;
        }
        cJSON_AddItemToObject(t, "rows", rows);
        cJSON_AddItemToArray(arr_of(copy, "mib", "tables"), t);
        cJSON_AddStringToObject(res, "kind", "table");
        cJSON_AddNumberToObject(res, "columns", ncols);
        cJSON_AddNumberToObject(res, "rows", cJSON_GetArraySize(rows));
    }
    cJSON_AddStringToObject(res, "note", "live values copied into the config; the object is now static and editable "
                                         "(RAM only until save_config). restore_mib2 returns it to live data.");
    return commit(copy, CFG_CH_MIB, res, err, n);
}

/* ---------- tools: status / config ---------- */

static cJSON *t_get_status(const cJSON *a, char *err, size_t n)
{
    cJSON *o = cJSON_CreateObject();
    char fw[64];
    snprintf(fw, sizeof(fw), "esp32SnmpEmulator %s", esp_app_get_description()->version);
    cJSON_AddStringToObject(o, "firmware", fw);
    cJSON_AddStringToObject(o, "idf", esp_get_idf_version());
    cJSON_AddNumberToObject(o, "uptime_s", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddNumberToObject(o, "heap_free", esp_get_free_heap_size());
    cJSON_AddNumberToObject(o, "heap_min", esp_get_minimum_free_heap_size());
    cJSON_AddItemToObject(o, "heap_internal", sys_health_heap_json());
    cJSON_AddItemToObject(o, "tasks", sys_health_tasks_json());
    cJSON_AddItemToObject(o, "network", net_status_json());
    cJSON_AddItemToObject(o, "snmp", snmp_agent_stats_json());
    cJSON_AddItemToObject(o, "traps", trap_stats_json());
    cfg_lock();
    cJSON *c = cJSON_AddObjectToObject(o, "config");
    cJSON_AddStringToObject(c, "source", cfg_source());
    cJSON_AddBoolToObject(c, "unsaved_changes", cfg_dirty());
    cJSON_AddBoolToObject(c, "storage_ok", cfg_storage_ok());
    cJSON_AddNumberToObject(c, "mib_instances", mib_instance_count());
    cfg_unlock();
    return o;
}

static cJSON *t_get_config(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    mask_users(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(c, "agent"), "v3"), "users"));
    const char *sec = astr(a, "section");
    if (sec && *sec) {
        cJSON *s = cJSON_DetachItemFromObjectCaseSensitive(c, sec);
        cJSON_Delete(c);
        if (!s) { snprintf(err, n, "no section '%s' (device, agent, mib, display, logging, mcp, http_sim)", sec); return NULL; }
        return s;
    }
    return c;
}

static cJSON *t_update_config(const cJSON *a, char *err, size_t n)
{
    const char *sec = astr(a, "section");
    const cJSON *patch = cJSON_GetObjectItemCaseSensitive(a, "patch");
    if (!cJSON_IsObject(patch)) { snprintf(err, n, "'patch' (JSON merge patch object) required"); return NULL; }
    cJSON *p = cJSON_Duplicate(patch, true);
    cJSON *agent = (sec && !strcmp(sec, "agent")) ? p : (!sec || !*sec) ? cJSON_GetObjectItemCaseSensitive(p, "agent") : NULL;
    cJSON *users = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(agent, "v3"), "users");
    bool ok = unmask_users(users, err, n) && cfg_merge_patch(sec && *sec ? sec : NULL, p, err, n);
    cJSON_Delete(p);
    return ok ? msg("config updated (RAM only; call save_config to persist)") : NULL;
}

static cJSON *t_save_config(const cJSON *a, char *err, size_t n)
{
    /* Nothing to write when RAM already equals the file it was loaded from or saved to. A
     * device running on built-in defaults (source "defaults") always writes, so a bad file
     * can be replaced (M3). */
    cfg_lock();
    bool same = !cfg_dirty() && !strcmp(cfg_source(), "flash");
    cfg_unlock();
    if (same) return msg("no unsaved changes; flash not rewritten");
    return cfg_save(err, n) == ESP_OK ? msg("config written to flash") : NULL;
}

static cJSON *t_reload_config(const cJSON *a, char *err, size_t n)
{
    return cfg_reload(err, n) ? msg("RAM changes discarded; config re-read from flash") : NULL;
}

static cJSON *t_factory_reset(const cJSON *a, char *err, size_t n)
{
    return cfg_factory_reset(err, n) ? msg("built-in defaults loaded into RAM (flash unchanged until save_config)") : NULL;
}

/* ---------- tools: HTTP simulator ---------- */

static cJSON *t_list_http_routes(const cJSON *a, char *err, size_t n)
{
    cJSON *out = cJSON_CreateObject();
    cfg_lock();
    const cJSON *routes = cfg_get("http_sim.routes");
    cJSON_AddItemToObject(out, "routes", routes ? cJSON_Duplicate(routes, true) : cJSON_CreateArray());
    cfg_unlock();
    return out;
}

static cJSON *t_get_http_route(const cJSON *a, char *err, size_t n)
{
    cfg_lock();
    const cJSON *routes = cfg_get("http_sim.routes");
    cJSON *route = cJSON_Duplicate(find_by_name(routes, astr(a, "name"), NULL), true);
    cfg_unlock();
    if (!route) snprintf(err, n, "HTTP route not found");
    return route;
}

typedef enum { HTTP_ROUTE_ADD, HTTP_ROUTE_UPDATE, HTTP_ROUTE_REMOVE } http_edit_t;

static cJSON *edit_http_route(const cJSON *a, http_edit_t action, char *err, size_t n)
{
    cfg_lock();
    cJSON *copy = cJSON_Duplicate(cfg_root(), true);
    cJSON *out = NULL;
    if (!copy) {
        snprintf(err, n, "out of memory");
        goto done;
    }
    cJSON *routes = arr_of(copy, "http_sim", "routes");
    if (!routes) {
        snprintf(err, n, "out of memory");
        goto done;
    }
    if (action == HTTP_ROUTE_ADD) {
        const cJSON *in = cJSON_GetObjectItemCaseSensitive(a, "route");
        cJSON *new_route = cJSON_IsObject(in) ? cJSON_Duplicate(in, true) : NULL;
        if (!new_route || !cJSON_AddItemToArray(routes, new_route)) {
            cJSON_Delete(new_route);
            snprintf(err, n, "could not add route; a route object is required");
            goto done;
        }
    } else {
        int index;
        cJSON *route = find_by_name(routes, astr(a, "name"), &index);
        if (!route) {
            snprintf(err, n, "HTTP route not found");
            goto done;
        }
        if (action == HTTP_ROUTE_REMOVE) cJSON_DeleteItemFromArray(routes, index);
        else {
            const cJSON *changes = cJSON_GetObjectItemCaseSensitive(a, "changes");
            if (!cJSON_IsObject(changes)) {
                snprintf(err, n, "changes must be a JSON merge patch");
                goto done;
            }
            cfg_json_merge(route, changes);
        }
    }
    out = commit(copy, CFG_CH_HTTP, NULL, err, n);
    copy = NULL;
done:
    cJSON_Delete(copy);
    cfg_unlock();
    return out;
}

static cJSON *t_add_http_route(const cJSON *a, char *err, size_t n)
{
    return edit_http_route(a, HTTP_ROUTE_ADD, err, n);
}

static cJSON *t_update_http_route(const cJSON *a, char *err, size_t n)
{
    return edit_http_route(a, HTTP_ROUTE_UPDATE, err, n);
}

static cJSON *t_remove_http_route(const cJSON *a, char *err, size_t n)
{
    return edit_http_route(a, HTTP_ROUTE_REMOVE, err, n);
}

/* ---------- tools: scalars / tables / rows ---------- */

static bool want_kind(const cJSON *a, const cJSON *obj)
{
    const char *k = astr(a, "kind");
    if (!k || !strcmp(k, "all")) return true;
    snmp_oid_t o;
    bool m2 = astr(obj, "oid") && oid_parse(astr(obj, "oid"), &o) && is_mib2(&o);
    return !strcmp(k, "mib2") ? m2 : !m2;
}

static cJSON *t_list_scalars(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *out = cJSON_CreateArray();
    cJSON *s;
    cJSON_ArrayForEach(s, arr_of(c, "mib", "scalars")) {
        if (want_kind(a, s)) cJSON_AddItemToArray(out, cJSON_Duplicate(s, true));
    }
    cJSON_Delete(c);
    return out;
}

static cJSON *named_obj_arg(const cJSON *a, const char *key, char *err, size_t n)
{
    const cJSON *o = cJSON_GetObjectItemCaseSensitive(a, key);
    if (!cJSON_IsObject(o)) { snprintf(err, n, "'%s' object required", key); return NULL; }
    return cJSON_Duplicate(o, true);
}

static cJSON *add_named(const char *kind, cJSON *obj, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *arr = arr_of(c, "mib", kind);
    if (find_by_name(arr, astr(obj, "name"), NULL)) {
        snprintf(err, n, "%s '%s' already exists", kind, astr(obj, "name"));
        cJSON_Delete(obj);
        cJSON_Delete(c);
        return NULL;
    }
    cJSON_AddItemToArray(arr, obj);
    return commit(c, CFG_CH_MIB, NULL, err, n);
}

static cJSON *t_add_scalar(const cJSON *a, char *err, size_t n)
{
    cJSON *s = cJSON_CreateObject();
    const char *keys[] = {"name", "oid", "type", "access", "value"};
    for (int i = 0; i < 5; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(a, keys[i]);
        if (v) cJSON_AddItemToObject(s, keys[i], cJSON_Duplicate(v, true));
    }
    if (!cJSON_HasObjectItem(s, "access")) cJSON_AddStringToObject(s, "access", "ro");
    return add_named("scalars", s, err, n);
}

static cJSON *named_arr(cJSON *c, const char *sec, const char *kind)
{
    if (!strcmp(kind, "users")) return v3_users(c);
    if (!strcmp(kind, "communities")) return communities(c);
    return arr_of(c, sec, kind);
}

static cJSON *update_named(const char *sec, const char *kind, const cJSON *a, unsigned ch, char *err, size_t n)
{
    const char *name = astr(a, "name");
    const cJSON *changes = cJSON_GetObjectItemCaseSensitive(a, "changes");
    if (!name || !cJSON_IsObject(changes)) { snprintf(err, n, "'name' and 'changes' (merge patch) required"); return NULL; }
    cJSON *c = copy_root();
    cJSON *arr = named_arr(c, sec, kind);
    cJSON *o = find_by_name(arr, name, NULL);
    if (!o) { snprintf(err, n, "no %s named '%s'", kind, name); cJSON_Delete(c); return NULL; }
    cfg_json_merge(o, changes);
    return commit(c, ch, NULL, err, n);
}

static cJSON *remove_named(const char *sec, const char *kind, const cJSON *a, unsigned ch, char *err, size_t n)
{
    const char *name = astr(a, "name");
    cJSON *c = copy_root();
    cJSON *arr = named_arr(c, sec, kind);
    int idx;
    if (!name || !find_by_name(arr, name, &idx)) { snprintf(err, n, "no %s named '%s'", kind, name ? name : ""); cJSON_Delete(c); return NULL; }
    cJSON_DeleteItemFromArray(arr, idx);
    return commit(c, ch, NULL, err, n);
}

static cJSON *t_update_scalar(const cJSON *a, char *err, size_t n) { return update_named("mib", "scalars", a, CFG_CH_MIB, err, n); }
static cJSON *t_remove_scalar(const cJSON *a, char *err, size_t n) { return remove_named("mib", "scalars", a, CFG_CH_MIB, err, n); }

static cJSON *t_list_tables(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *out = cJSON_CreateArray();
    cJSON *t;
    cJSON_ArrayForEach(t, arr_of(c, "mib", "tables")) {
        if (!want_kind(a, t)) continue;
        cJSON *s = cJSON_CreateObject();
        cJSON_AddStringToObject(s, "name", astr(t, "name") ? astr(t, "name") : "");
        cJSON_AddStringToObject(s, "oid", astr(t, "oid") ? astr(t, "oid") : "");
        const cJSON *idx = cJSON_GetObjectItemCaseSensitive(t, "index");
        if (idx) cJSON_AddItemToObject(s, "index", cJSON_Duplicate(idx, true));
        else cJSON_AddBoolToObject(s, "raw_index", true);
        cJSON *cols = cJSON_AddArrayToObject(s, "columns");
        const cJSON *col;
        cJSON_ArrayForEach(col, cJSON_GetObjectItemCaseSensitive(t, "columns")) {
            if (astr(col, "name")) cJSON_AddItemToArray(cols, cJSON_CreateString(astr(col, "name")));
        }
        cJSON_AddNumberToObject(s, "rows", cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(t, "rows")));
        cJSON_AddItemToArray(out, s);
    }
    cJSON_Delete(c);
    return out;
}

static cJSON *t_get_table(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *t = find_by_name(arr_of(c, "mib", "tables"), astr(a, "name"), NULL);
    cJSON *r = t ? cJSON_Duplicate(t, true) : NULL;
    cJSON_Delete(c);
    if (!r) snprintf(err, n, "no table named '%s' (live MIB-II tables: use walk, or override_mib2 to copy one)", astr(a, "name") ? astr(a, "name") : "");
    return r;
}

static cJSON *t_add_table(const cJSON *a, char *err, size_t n)
{
    cJSON *t = named_obj_arg(a, "table", err, n);
    if (!t) return NULL;
    if (!cJSON_HasObjectItem(t, "rows")) cJSON_AddArrayToObject(t, "rows");
    return add_named("tables", t, err, n);
}

static cJSON *t_update_table(const cJSON *a, char *err, size_t n) { return update_named("mib", "tables", a, CFG_CH_MIB, err, n); }
static cJSON *t_remove_table(const cJSON *a, char *err, size_t n) { return remove_named("mib", "tables", a, CFG_CH_MIB, err, n); }

/* rows of table (copy) matching every member of `match` */
static cJSON *table_rows(cJSON *c, const cJSON *a, char *err, size_t n)
{
    cJSON *t = find_by_name(arr_of(c, "mib", "tables"), astr(a, "table"), NULL);
    if (!t) { snprintf(err, n, "no table named '%s'", astr(a, "table") ? astr(a, "table") : ""); return NULL; }
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(t, "rows");
    if (!cJSON_IsArray(rows)) {
        cJSON_DeleteItemFromObjectCaseSensitive(t, "rows");
        rows = cJSON_AddArrayToObject(t, "rows");
    }
    return rows;
}

static int match_row(cJSON *rows, const cJSON *match, char *err, size_t n)
{
    if (!cJSON_IsObject(match) || !match->child) { snprintf(err, n, "'match' object required, e.g. {\"portIndex\": 2} or {\"_index\": \"2\"}"); return -1; }
    int found = -1, i = 0, hits = 0;
    cJSON *r;
    cJSON_ArrayForEach(r, rows) {
        bool ok = true;
        const cJSON *m;
        cJSON_ArrayForEach(m, match) {
            const cJSON *v = cJSON_GetObjectItemCaseSensitive(r, m->string);
            if (!v || !cJSON_Compare(v, m, true)) { ok = false; break; }
        }
        if (ok) { found = i; hits++; }
        i++;
    }
    if (hits != 1) {
        snprintf(err, n, hits ? "'match' selects %d rows; be more specific" : "no row matches 'match'", hits);
        return -1;
    }
    return found;
}

static cJSON *t_add_row(const cJSON *a, char *err, size_t n)
{
    const cJSON *row = cJSON_GetObjectItemCaseSensitive(a, "row");
    if (!cJSON_IsObject(row)) { snprintf(err, n, "'row' object required"); return NULL; }
    cJSON *c = copy_root();
    cJSON *rows = table_rows(c, a, err, n);
    if (!rows) { cJSON_Delete(c); return NULL; }
    cJSON_AddItemToArray(rows, cJSON_Duplicate(row, true));
    return commit(c, CFG_CH_MIB, NULL, err, n);
}

static cJSON *t_update_row(const cJSON *a, char *err, size_t n)
{
    const cJSON *vals = cJSON_GetObjectItemCaseSensitive(a, "values");
    if (!cJSON_IsObject(vals)) { snprintf(err, n, "'values' object required"); return NULL; }
    cJSON *c = copy_root();
    cJSON *rows = table_rows(c, a, err, n);
    int i = rows ? match_row(rows, cJSON_GetObjectItemCaseSensitive(a, "match"), err, n) : -1;
    if (i < 0) { cJSON_Delete(c); return NULL; }
    cfg_json_merge(cJSON_GetArrayItem(rows, i), vals);
    return commit(c, CFG_CH_MIB, NULL, err, n);
}

static cJSON *t_remove_row(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *rows = table_rows(c, a, err, n);
    int i = rows ? match_row(rows, cJSON_GetObjectItemCaseSensitive(a, "match"), err, n) : -1;
    if (i < 0) { cJSON_Delete(c); return NULL; }
    cJSON_DeleteItemFromArray(rows, i);
    return commit(c, CFG_CH_MIB, NULL, err, n);
}

/* ---------- tools: values ---------- */

static bool resolve(const char *ref, snmp_oid_t *oid, char *err, size_t n)
{
    if (!ref) { snprintf(err, n, "'ref' required"); return false; }
    cfg_lock();
    bool ok = mib_resolve_ref(ref, oid, err, n);
    cfg_unlock();
    return ok;
}

static cJSON *t_get_value(const cJSON *a, char *err, size_t n)
{
    snmp_oid_t oid;
    if (!resolve(astr(a, "ref"), &oid, err, n)) return NULL;
    uint8_t *buf = malloc(MIBV_MAX_LEN), type;
    uint16_t len;
    cJSON *r = NULL;
    if (buf && mib_read(&oid, &type, buf, MIBV_MAX_LEN, &len)) r = value_json(&oid, type, buf, len);
    else snprintf(err, n, "no such instance");
    free(buf);
    return r;
}

static cJSON *t_set_value(const cJSON *a, char *err, size_t n)
{
    const char *ref = astr(a, "ref");
    const cJSON *val = cJSON_GetObjectItemCaseSensitive(a, "value");
    if (!ref || !val) { snprintf(err, n, "'ref' and 'value' required"); return NULL; }
    cJSON *snap = NULL;
    snmp_oid_t oid;
    char e1[160];
    if (!resolve(ref, &oid, e1, sizeof(e1))) {
        /* "ifTable.ifDescr[2]" / "sysContact" for a live MIB-II object: copy it into the config first */
        size_t l = strcspn(ref, ".[");
        const m2_t *d = m2_by_name(ref, l);
        snmp_oid_t obj;
        if (!d || !oid_parse(d->oid, &obj)) { snprintf(err, n, "%s", e1); return NULL; }
        snap = snapshot(&obj, err, n);
        if (!snap) return NULL;
        if (!resolve(ref, &oid, err, n)) { cJSON_Delete(snap); return NULL; }
    }
    if (!mib_set_json(&oid, val, e1, sizeof(e1))) {
        snmp_oid_t obj = oid;
        obj.len = 8;
        if (snap || !is_mib2(&oid)) { snprintf(err, n, "%s", e1); cJSON_Delete(snap); return NULL; }
        snap = snapshot(&obj, err, n);
        if (!snap) return NULL;
        if (!mib_set_json(&oid, val, err, n)) { cJSON_Delete(snap); return NULL; }
    }
    uint8_t *buf = malloc(MIBV_MAX_LEN), type;
    uint16_t len;
    cJSON *r = (buf && mib_read(&oid, &type, buf, MIBV_MAX_LEN, &len)) ? value_json(&oid, type, buf, len) : cJSON_CreateObject();
    free(buf);
    if (snap) cJSON_AddItemToObject(r, "auto_override", snap);
    cJSON_AddStringToObject(r, "note", "RAM only; call save_config to persist");
    return r;
}

static cJSON *t_walk(const cJSON *a, char *err, size_t n)
{
    const char *start = astr(a, "oid");
    snmp_oid_t root;
    if (!start) start = "1.3.6.1";
    if (!oid_parse(start, &root)) {
        cfg_lock();
        bool ok = mib_resolve_ref(start, &root, err, n);
        cfg_unlock();
        if (!ok) return NULL;
    }
    int max = cJSON_IsNumber(cJSON_GetObjectItemCaseSensitive(a, "max")) ? cJSON_GetObjectItemCaseSensitive(a, "max")->valueint : 50;
    if (max < 1) max = 1;
    if (max > WALK_MAX) max = WALK_MAX;
    uint8_t *buf = malloc(MIBV_MAX_LEN), type;
    uint16_t len;
    cJSON *out = cJSON_CreateObject();
    cJSON *items = cJSON_AddArrayToObject(out, "items");
    snmp_oid_t cur = root, next;
    int cnt = 0;
    bool more = false;
    while (buf && mib_read_next(&cur, &next, &type, buf, MIBV_MAX_LEN, &len) && oid_is_prefix(&root, &next)) {
        if (cnt == max) { more = true; break; }
        cJSON_AddItemToArray(items, value_json(&next, type, buf, len));
        cur = next;
        cnt++;
    }
    free(buf);
    if (more) {
        char os[256];
        oid_format(&cur, os, sizeof(os));
        cJSON_AddStringToObject(out, "continue_from", os);
    }
    return out;
}

/* ---------- tools: MIB-II ---------- */

static cJSON *t_list_mib2(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *out = cJSON_CreateArray();
    for (size_t i = 0; i < M2_N; i++) {
        snmp_oid_t o;
        oid_parse(s_m2[i].oid, &o);
        int idx;
        cJSON *e = cJSON_CreateObject();
        cJSON_AddStringToObject(e, "name", s_m2[i].name);
        cJSON_AddStringToObject(e, "oid", s_m2[i].oid);
        cJSON_AddStringToObject(e, "kind", s_m2[i].cols ? "table" : "scalar");
        cJSON_AddStringToObject(e, "state", find_override(c, &o, &idx) ? "overridden" : "live");
        cJSON_AddItemToArray(out, e);
    }
    /* overrides of objects not in the list above */
    const char *kinds[] = {"scalars", "tables"};
    for (int k = 0; k < 2; k++) {
        cJSON *x;
        cJSON_ArrayForEach(x, arr_of(c, "mib", kinds[k])) {
            snmp_oid_t o;
            if (!astr(x, "oid") || !oid_parse(astr(x, "oid"), &o) || !is_mib2(&o) || m2_by_oid(&o)) continue;
            cJSON *e = cJSON_CreateObject();
            cJSON_AddStringToObject(e, "name", astr(x, "name") ? astr(x, "name") : "");
            cJSON_AddStringToObject(e, "oid", astr(x, "oid"));
            cJSON_AddStringToObject(e, "kind", k ? "table" : "scalar");
            cJSON_AddStringToObject(e, "state", "overridden");
            cJSON_AddItemToArray(out, e);
        }
    }
    cJSON_Delete(c);
    return out;
}

static cJSON *t_override_mib2(const cJSON *a, char *err, size_t n)
{
    snmp_oid_t o;
    if (!m2_object(astr(a, "object"), &o, err, n)) return NULL;
    return snapshot(&o, err, n);
}

static cJSON *t_restore_mib2(const cJSON *a, char *err, size_t n)
{
    const char *obj = astr(a, "object");
    cJSON *c = copy_root();
    snmp_oid_t o;
    int idx = -1;
    cJSON *arr = NULL;
    if (obj && oid_parse(obj, &o)) arr = find_override(c, &o, &idx);
    if (!arr && obj) {
        /* by config name */
        const char *kinds[] = {"scalars", "tables"};
        for (int k = 0; k < 2 && !arr; k++) {
            cJSON *x = arr_of(c, "mib", kinds[k]);
            cJSON *e = find_by_name(x, obj, &idx);
            if (e && astr(e, "oid") && oid_parse(astr(e, "oid"), &o) && is_mib2(&o)) arr = x;
        }
    }
    if (!arr) { snprintf(err, n, "no MIB-II override for '%s'", obj ? obj : ""); cJSON_Delete(c); return NULL; }
    cJSON_DeleteItemFromArray(arr, idx);
    return commit(c, CFG_CH_MIB, msg("override removed; live MIB-II data is served again (RAM only until save_config)"), err, n);
}

/* ---------- tools: traps ---------- */

static cJSON *t_send_trap(const cJSON *a, char *err, size_t n)
{
    /* send_trap runs on the only MCP task; refuse calls whose worst case (every inform timing
     * out) would block MCP for longer than the budget (M1). */
    int64_t worst = mcp_trap_budget_ms(a);
    if (worst > MCP_TOOL_BUDGET_MS) {
        snprintf(err, n, "worst case %lld s (receivers x attempts x timeout_ms, plus name lookups) exceeds the %d s "
                 "per-call limit; use fewer receivers or retries, a smaller timeout_ms, or IP addresses",
                 (long long)((worst + 999) / 1000), MCP_TOOL_BUDGET_MS / 1000);
        return NULL;
    }
    return trap_send(a, err, n);
}

/* ---------- tools: logging ---------- */

static const char *const s_levels[] = {"none", "error", "warn", "info", "debug", "verbose"};

static int level_of(const char *s)
{
    for (int i = 0; i < 6; i++) {
        if (s && !strcmp(s, s_levels[i])) return i;
    }
    return -1;
}

static cJSON *t_set_log_level(const cJSON *a, char *err, size_t n)
{
    const char *lvl = astr(a, "level"), *tag = astr(a, "tag");
    if (level_of(lvl) < 0) { snprintf(err, n, "level must be none|error|warn|info|debug|verbose"); return NULL; }
    cJSON *p = cJSON_CreateObject();
    if (tag && *tag) cJSON_AddStringToObject(cJSON_AddObjectToObject(p, "levels"), tag, lvl);
    else cJSON_AddStringToObject(p, "level", lvl);
    bool ok = cfg_merge_patch("logging", p, err, n);
    cJSON_Delete(p);
    return ok ? msg("log level %s%s%s applied (RAM only until save_config)", lvl, tag ? " for " : "", tag ? tag : "") : NULL;
}

static void log_apply(unsigned changes)
{
    if (!(changes & CFG_CH_LOG)) return;
    int g = level_of(cfg_str("logging.level", "info"));
    esp_log_level_set("*", (esp_log_level_t)(g < 0 ? ESP_LOG_INFO : g));
    const cJSON *t;
    cJSON_ArrayForEach(t, cfg_get("logging.levels")) {
        int l = cJSON_IsString(t) ? level_of(t->valuestring) : -1;
        if (l >= 0) esp_log_level_set(t->string, (esp_log_level_t)l);
    }
}

/* ---------- tools: v3 users ---------- */

static cJSON *t_list_v3_users(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *u = cJSON_Duplicate(v3_users(c), true);
    cJSON_Delete(c);
    mask_users(u);
    return u;
}

static cJSON *t_add_v3_user(const cJSON *a, char *err, size_t n)
{
    cJSON *u = cJSON_CreateObject();
    const char *keys[] = {"name", "auth", "auth_pass", "priv", "priv_pass", "access"};
    for (int i = 0; i < 6; i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(a, keys[i]);
        if (v) cJSON_AddItemToObject(u, keys[i], cJSON_Duplicate(v, true));
    }
    cJSON *c = copy_root();
    cJSON *arr = v3_users(c);
    if (find_by_name(arr, astr(u, "name"), NULL)) {
        snprintf(err, n, "v3 user '%s' already exists", astr(u, "name"));
        cJSON_Delete(u);
        cJSON_Delete(c);
        return NULL;
    }
    cJSON_AddItemToArray(arr, u);
    return commit(c, CFG_CH_V3, NULL, err, n);
}

static cJSON *t_update_v3_user(const cJSON *a, char *err, size_t n) { return update_named(NULL, "users", a, CFG_CH_V3, err, n); }
static cJSON *t_remove_v3_user(const cJSON *a, char *err, size_t n) { return remove_named(NULL, "users", a, CFG_CH_V3, err, n); }

/* ---------- tools: communities ---------- */

static cJSON *t_list_communities(const cJSON *a, char *err, size_t n)
{
    cJSON *c = copy_root();
    cJSON *r = cJSON_Duplicate(communities(c), true);
    cJSON_Delete(c);
    return r;
}

static cJSON *t_add_community(const cJSON *a, char *err, size_t n)
{
    const char *name = astr(a, "name");
    if (!name) { snprintf(err, n, "'name' required"); return NULL; }
    cJSON *c = copy_root();
    cJSON *arr = communities(c);
    if (find_by_name(arr, name, NULL)) {
        snprintf(err, n, "community '%s' already exists", name);
        cJSON_Delete(c);
        return NULL;
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "name", name);
    cJSON_AddStringToObject(o, "access", astr(a, "access") ? astr(a, "access") : "ro");
    cJSON_AddItemToArray(arr, o);
    return commit(c, CFG_CH_AGENT, NULL, err, n);
}

static cJSON *t_update_community(const cJSON *a, char *err, size_t n) { return update_named(NULL, "communities", a, CFG_CH_AGENT, err, n); }
static cJSON *t_remove_community(const cJSON *a, char *err, size_t n) { return remove_named(NULL, "communities", a, CFG_CH_AGENT, err, n); }

static cJSON *t_get_v3_engine(const cJSON *a, char *err, size_t n)
{
    uint8_t id[32], len;
    snmp_agent_engine_id(id, &len);
    char hex[65];
    for (int i = 0; i < len; i++) sprintf(hex + 2 * i, "%02x", id[i]);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "engine_id", hex);
    cJSON_AddNumberToObject(o, "engine_boots", snmp_agent_engine_boots());
    cJSON_AddNumberToObject(o, "engine_time", snmp_agent_engine_time());
    cJSON_AddStringToObject(o, "note", "v3 trap receivers must know users localized with this engine ID "
                                       "(net-snmp: createUser -e 0x<engine_id> ...)");
    return o;
}

/* ---------- tools: wifi / system ---------- */

static cJSON *t_get_wifi(const cJSON *a, char *err, size_t n) { return net_status_json(); }

static cJSON *t_set_wifi(const cJSON *a, char *err, size_t n)
{
    const char *ssid = astr(a, "ssid");
    if (!ssid || !*ssid) { snprintf(err, n, "'ssid' required"); return NULL; }
    const cJSON *w = cJSON_GetObjectItemCaseSensitive(a, "wait_s");
    int wait = cJSON_IsNumber(w) ? w->valueint : 0;
    if (wait < 0) wait = 0;
    if (wait > MCP_WIFI_WAIT_MAX_S) wait = MCP_WIFI_WAIT_MAX_S;   /* blocks the MCP task (M1) */
    if (!net_set_wifi(ssid, astr(a, "password") ? astr(a, "password") : "", astr(a, "hostname"), wait, err, n)) return NULL;
    return wait ? msg("connected to '%s'", ssid)
                : msg("credentials stored; connecting to '%s' (falls back to hotspot if it fails). "
                      "The device IP may change; reconnect via its mDNS name.", ssid);
}

static void restart_cb(void *arg) { esp_restart(); }

static cJSON *t_reboot(const cJSON *a, char *err, size_t n)
{
    static esp_timer_handle_t t;
    if (!t) {
        const esp_timer_create_args_t args = { .callback = restart_cb, .name = "reboot" };
        esp_timer_create(&args, &t);
    }
    esp_timer_start_once(t, 1000000);
    cfg_lock();
    bool dirty = cfg_dirty();
    cfg_unlock();
    return msg("rebooting in 1 s%s", dirty ? " (WARNING: unsaved RAM config changes will be lost)" : "");
}

/* ---------- registry ---------- */

#define S_EMPTY "{\"type\":\"object\",\"properties\":{}}"
#define S_NAME  "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"}},\"required\":[\"name\"]}"
#define S_ID    "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}},\"required\":[\"id\"]}"
#define S_REPLACE "{\"type\":\"object\",\"properties\":{\"replace\":{\"type\":\"boolean\"}}}"
#define S_KIND  "{\"type\":\"object\",\"properties\":{\"kind\":{\"type\":\"string\",\"enum\":[\"all\",\"enterprise\",\"mib2\"],\"description\":\"filter: enterprise objects or MIB-II overrides\"}}}"
#define S_CHANGES "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"changes\":{\"type\":\"object\",\"description\":\"JSON merge patch applied to the object (null deletes a member, arrays are replaced)\"}},\"required\":[\"name\",\"changes\"]}"
#define S_MATCH "\"match\":{\"type\":\"object\",\"description\":\"column values identifying exactly one row, e.g. {\\\"portIndex\\\":2}; for raw_index tables {\\\"_index\\\":\\\"2\\\"}\"}"
#define S_TYPES "integer|octet_string|oid|ipaddress|counter32|gauge32|timeticks|counter64"

typedef struct {
    const char *name;
    const char *desc;
    const char *schema;
    tool_fn fn;
    bool mutating;
    bool flash;      /* writes flash: at most one such call per HTTP request (M3) */
    bool cfg_tx;     /* copy -> edit -> commit of the config tree, run under cfg_lock (L3) */
} tool_t;

static const tool_t s_tools[] = {
    {"get_status", "Device status: uptime, heap (internal RAM free/minimum/largest block), task stack high-water marks (stack_free_min in bytes; low = under 1 KB), network, SNMP counters, trap counters, config source and unsaved-changes flag.", S_EMPTY, t_get_status, false},
    {"get_config", "Return the RAM configuration (or one section). v3 passwords are masked as ********.",
     "{\"type\":\"object\",\"properties\":{\"section\":{\"type\":\"string\",\"enum\":[\"device\",\"agent\",\"mib\",\"display\",\"logging\",\"mcp\",\"http_sim\"]}}}", t_get_config, false},
    {"update_config", "Apply an RFC 7396 JSON merge patch to the config (whole config or one section). Validated before it is applied; RAM only until save_config. Masked passwords (********) keep their current value.",
     "{\"type\":\"object\",\"properties\":{\"section\":{\"type\":\"string\"},\"patch\":{\"type\":\"object\"}},\"required\":[\"patch\"]}", t_update_config, true, false, true},
    {"save_config", "Persist the RAM configuration to flash. This is the ONLY operation that writes the config file.", S_EMPTY, t_save_config, true, true},
    {"reload_config", "Discard unsaved RAM changes and reload the config from flash.", S_EMPTY, t_reload_config, true},
    {"factory_reset", "Load the built-in default config into RAM (flash is unchanged until save_config).", S_EMPTY, t_factory_reset, true},

    {"get_http_status", "HTTP/HTTPS listener ports (0 when off), route and request counters, available flash and heap.", S_EMPTY, http_sim_status, false},
    {"list_http_routes", "List simulated HTTP(S) route metadata, including flash payload IDs.", S_EMPTY, t_list_http_routes, false},
    {"get_http_route", "Get the simulator route with the given name.", S_NAME, t_get_http_route, false},
    {"add_http_route", "Add an HTTP(S) route with name, method, path, optional status, headers and published payload ID. RAM only until save_config.",
     "{\"type\":\"object\",\"properties\":{\"route\":{\"type\":\"object\",\"properties\":{"
     "\"name\":{\"type\":\"string\"},\"method\":{\"type\":\"string\",\"enum\":[\"GET\",\"HEAD\",\"POST\",\"PUT\",\"PATCH\",\"DELETE\",\"OPTIONS\"]},"
     "\"path\":{\"type\":\"string\"},\"status\":{\"type\":\"integer\"},\"headers\":{\"type\":\"object\"},\"payload\":{\"type\":\"string\"}},"
     "\"required\":[\"name\",\"method\",\"path\"]}},\"required\":[\"route\"]}", t_add_http_route, true},
    {"update_http_route", "Merge changes into a named route. RAM only until save_config.", S_CHANGES, t_update_http_route, true},
    {"remove_http_route", "Remove a named route, not its payload file. RAM only until save_config.", S_NAME, t_remove_http_route, true},
    {"begin_http_payload", "Begin a LittleFS response upload and return its ID. Only one upload at a time.",
     "{\"type\":\"object\",\"properties\":{\"size\":{\"type\":\"integer\",\"minimum\":0}},\"required\":[\"size\"]}", http_payload_begin, true},
    {"append_http_payload", "Write up to 4096 base64-encoded bytes at the returned offset.",
     "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\",\"minimum\":0},"
     "\"base64\":{\"type\":\"string\"}},\"required\":[\"id\",\"offset\",\"base64\"]}", http_payload_append, true},
    {"finish_http_payload", "Publish the complete upload. Its ID can now be assigned to a route.", S_ID, http_payload_finish, true, true},
    {"abort_http_payload", "Discard the active unfinished upload.", S_ID, http_payload_abort, true},
    {"list_http_payloads", "List published LittleFS payload IDs, sizes and remaining payload capacity.", S_EMPTY, http_payload_list, false},
    {"remove_http_payload", "Delete a payload not used by a live or saved route.", S_ID, http_payload_remove, true, true},
    {"get_http_tls", "Read the HTTPS identity fingerprint, expiry and optional public certificate (never the private key).",
     "{\"type\":\"object\",\"properties\":{\"include_pem\":{\"type\":\"boolean\"}}}", http_tls_get, false},
    {"generate_http_tls", "Generate and save a self-signed ECDSA identity while HTTPS is disabled; supply Unix time if the device clock is unset.",
     "{\"type\":\"object\",\"properties\":{\"hostname\":{\"type\":\"string\"},\"unix_time\":{\"type\":\"integer\"},"
     "\"replace\":{\"type\":\"boolean\"}}}", http_tls_generate, true, true},
    {"arm_http_tls_usb", "Accept a certificate and private key via local USB for 60 seconds; HTTPS must be disabled.",
     S_REPLACE, http_tls_arm_usb, true},

    {"list_scalars", "List configured scalars (enterprise objects and MIB-II overrides) with their current values.", S_KIND, t_list_scalars, false},
    {"add_scalar", "Add a scalar. OID without the trailing .0, under the enterprise OID (or MIB-II to override a live object). Types: " S_TYPES ". access ro|rw (rw = SNMP-writable; MIB-II overrides are always ro).",
     "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"oid\":{\"type\":\"string\"},\"type\":{\"type\":\"string\"},\"access\":{\"type\":\"string\",\"enum\":[\"ro\",\"rw\"]},\"value\":{}},\"required\":[\"name\",\"oid\",\"type\",\"value\"]}", t_add_scalar, true, false, true},
    {"update_scalar", "Change a scalar definition (merge patch on the scalar object). To change only the value prefer set_value.", S_CHANGES, t_update_scalar, true, false, true},
    {"remove_scalar", "Remove a scalar.", S_NAME, t_remove_scalar, true, false, true},

    {"list_tables", "List configured tables (name, oid, index, columns, row count).", S_KIND, t_list_tables, false},
    {"get_table", "Full definition and rows (current values) of a configured table.", S_NAME, t_get_table, false},
    {"add_table", "Add a conceptual table: {name, oid (table OID; entry is oid.1), columns:[{id,name,type,access:na|ro|rw}], index:[column names] or raw_index:true (rows carry \"_index\":\"<dotted suffix>\"), rows:[{column:value}]}. Index columns use access na.",
     "{\"type\":\"object\",\"properties\":{\"table\":{\"type\":\"object\"}},\"required\":[\"table\"]}", t_add_table, true, false, true},
    {"update_table", "Change a table definition (merge patch; arrays like columns/rows are replaced as a whole).", S_CHANGES, t_update_table, true, false, true},
    {"remove_table", "Remove a table (removing a MIB-II override restores the live table).", S_NAME, t_remove_table, true, false, true},
    {"add_row", "Append a row {column: value} to a table (index columns or _index required).",
     "{\"type\":\"object\",\"properties\":{\"table\":{\"type\":\"string\"},\"row\":{\"type\":\"object\"}},\"required\":[\"table\",\"row\"]}", t_add_row, true, false, true},
    {"update_row", "Merge new column values into the row selected by match.",
     "{\"type\":\"object\",\"properties\":{\"table\":{\"type\":\"string\"}," S_MATCH ",\"values\":{\"type\":\"object\"}},\"required\":[\"table\",\"match\",\"values\"]}", t_update_row, true, false, true},
    {"remove_row", "Remove the row selected by match.",
     "{\"type\":\"object\",\"properties\":{\"table\":{\"type\":\"string\"}," S_MATCH "},\"required\":[\"table\",\"match\"]}", t_remove_row, true, false, true},

    {"get_value", "Read any instance as a manager would see it. ref: scalar name, table.column[index] (e.g. portTable.portDescr[2], ifTable.ifDescr[1]) or dotted instance OID.",
     "{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\"}},\"required\":[\"ref\"]}", t_get_value, false},
    {"set_value", "Set any scalar or table cell (ignores SNMP access). Works for enterprise objects and MIB-II: setting a live MIB-II object (e.g. sysContact, ifTable.ifDescr[2] or 1.3.6.1.2.1.2.2.1.2.2) first copies the whole object into the config (auto override). RAM only until save_config.",
     "{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\"},\"value\":{\"description\":\"number, string, {\\\"hex\\\":\\\"..\\\"} for binary strings, dotted string for oid/ipaddress\"}},\"required\":[\"ref\",\"value\"]}", t_set_value, true},
    {"walk", "GETNEXT walk of the agent view below oid (default 1.3.6.1), exactly what an SNMP manager sees. Use continue_from to page.",
     "{\"type\":\"object\",\"properties\":{\"oid\":{\"type\":\"string\"},\"max\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":200}}}", t_walk, false},

    {"list_mib2", "Known MIB-II objects and whether each is live (lwIP data) or overridden by the config.", S_EMPTY, t_list_mib2, false},
    {"override_mib2", "Copy a live MIB-II scalar or table (e.g. ifTable, ipAddrTable, sysServices, or its OID) into the config so it can be edited with set_value/add_row/update_row/remove_row.",
     "{\"type\":\"object\",\"properties\":{\"object\":{\"type\":\"string\"}},\"required\":[\"object\"]}", t_override_mib2, true},
    {"restore_mib2", "Remove a MIB-II override so the live lwIP data is served again.",
     "{\"type\":\"object\",\"properties\":{\"object\":{\"type\":\"string\",\"description\":\"name or OID of the override\"}},\"required\":[\"object\"]}", t_restore_mib2, true, false, true},

    {"send_trap", "Send an SNMP trap/inform NOW to the given receivers (the device never sends traps on its own). v2c/v3 include sysUpTime.0 and snmpTrapOID.0 automatically; v1 fields are derived per RFC 3584. Varbinds: {ref} reads the current value, {ref|oid, type?, value} sends a literal. v3: user = configured agent user, or give auth/auth_pass/priv/priv_pass inline. Max 50 receivers per call, paced at 10/s. The call is refused when its worst case (every inform timing out on every retry, plus host-name lookups) exceeds 20 s.",
     "{\"type\":\"object\",\"properties\":{"
     "\"oid\":{\"type\":\"string\",\"description\":\"trap OID or coldStart|warmStart|linkDown|linkUp|authenticationFailure\"},"
     "\"varbinds\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\"},\"oid\":{\"type\":\"string\"},\"type\":{\"type\":\"string\"},\"value\":{}}}},"
     "\"receivers\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{"
     "\"host\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\",\"default\":162},\"version\":{\"type\":\"string\",\"enum\":[\"v1\",\"v2c\",\"v3\"],\"default\":\"v2c\"},"
     "\"inform\":{\"type\":\"boolean\"},\"community\":{\"type\":\"string\",\"default\":\"public\"},\"user\":{\"type\":\"string\"},"
     "\"security_level\":{\"type\":\"string\",\"enum\":[\"noAuthNoPriv\",\"authNoPriv\",\"authPriv\"]},"
     "\"auth\":{\"type\":\"string\",\"enum\":[\"md5\",\"sha\"]},\"auth_pass\":{\"type\":\"string\"},\"priv\":{\"type\":\"string\",\"enum\":[\"des\",\"aes\"]},\"priv_pass\":{\"type\":\"string\"}},"
     "\"required\":[\"host\"]}},"
     "\"v1\":{\"type\":\"object\",\"properties\":{\"enterprise\":{\"type\":\"string\"},\"generic\":{\"type\":\"integer\"},\"specific\":{\"type\":\"integer\"}}},"
     "\"timeout_ms\":{\"type\":\"integer\",\"default\":1500},\"retries\":{\"type\":\"integer\",\"default\":2}},"
     "\"required\":[\"oid\",\"receivers\"]}", t_send_trap, true},

    {"set_log_level", "Set the serial log level globally or for one tag (main, cfg, net, snmp, trap, mcp, mib, ui). RAM only until save_config.",
     "{\"type\":\"object\",\"properties\":{\"level\":{\"type\":\"string\",\"enum\":[\"none\",\"error\",\"warn\",\"info\",\"debug\",\"verbose\"]},\"tag\":{\"type\":\"string\"}},\"required\":[\"level\"]}", t_set_log_level, true},

    {"list_communities", "List SNMP v1/v2c communities with their access (ro: GET/GETNEXT/GETBULK, rw: also SET).", S_EMPTY, t_list_communities, false},
    {"add_community", "Create a v1/v2c community. Takes effect immediately (RAM); call save_config to persist.",
     "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"1..32 printable chars\"},\"access\":{\"type\":\"string\",\"enum\":[\"ro\",\"rw\"],\"default\":\"ro\"}},\"required\":[\"name\"]}", t_add_community, true, false, true},
    {"update_community", "Change a community (merge patch, e.g. {\"access\":\"rw\"} or {\"name\":\"newname\"}).", S_CHANGES, t_update_community, true, false, true},
    {"remove_community", "Delete a v1/v2c community.", S_NAME, t_remove_community, true, false, true},
    {"list_v3_users", "List SNMPv3 USM users (passwords masked).", S_EMPTY, t_list_v3_users, false},
    {"add_v3_user", "Create an SNMPv3 user (takes effect immediately; call save_config to persist). auth md5|sha|none, priv des|aes128|none, passwords >= 8 chars, access ro|rw.",
     "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"auth\":{\"type\":\"string\"},\"auth_pass\":{\"type\":\"string\"},\"priv\":{\"type\":\"string\"},\"priv_pass\":{\"type\":\"string\"},\"access\":{\"type\":\"string\",\"enum\":[\"ro\",\"rw\"]}},\"required\":[\"name\"]}", t_add_v3_user, true, false, true},
    {"update_v3_user", "Change an SNMPv3 user (merge patch).", S_CHANGES, t_update_v3_user, true, false, true},
    {"remove_v3_user", "Delete an SNMPv3 user.", S_NAME, t_remove_v3_user, true, false, true},
    {"get_v3_engine", "The agent's SNMPv3 engine ID, boots and time.", S_EMPTY, t_get_v3_engine, false},

    {"get_wifi", "WiFi state: mode (STA/hotspot), SSID, IP, RSSI, hostname.", S_EMPTY, t_get_wifi, false},
    {"set_wifi", "Store new WiFi credentials (NVS) and connect. Falls back to the hotspot on failure. wait_s>0 blocks until connected/failed (at most 15 s; larger values are capped).",
     "{\"type\":\"object\",\"properties\":{\"ssid\":{\"type\":\"string\"},\"password\":{\"type\":\"string\"},\"hostname\":{\"type\":\"string\"},\"wait_s\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":15}},\"required\":[\"ssid\"]}", t_set_wifi, true, true},
    {"reboot", "Restart the device in 1 s (unsaved RAM config is lost).", S_EMPTY, t_reboot, true},
};
#define TOOLS_N (sizeof(s_tools) / sizeof(s_tools[0]))

void mcp_tools_init(void)
{
    cfg_lock();
    cfg_add_listener(log_apply);
    log_apply(CFG_CH_LOG);
    cfg_unlock();
}

cJSON *mcp_tools_list(void)
{
    cJSON *arr = cJSON_CreateArray();
    for (size_t i = 0; i < TOOLS_N; i++) {
        cJSON *t = cJSON_CreateObject();
        cJSON_AddStringToObject(t, "name", s_tools[i].name);
        cJSON_AddStringToObject(t, "description", s_tools[i].desc);
        cJSON *s = cJSON_Parse(s_tools[i].schema);
        if (!s) ESP_LOGE(TAG, "bad schema for %s", s_tools[i].name);
        cJSON_AddItemToObject(t, "inputSchema", s ? s : cJSON_Parse(S_EMPTY));
        if (!s_tools[i].mutating) {
            cJSON *an = cJSON_AddObjectToObject(t, "annotations");
            cJSON_AddBoolToObject(an, "readOnlyHint", true);
        }
        cJSON_AddItemToArray(arr, t);
    }
    return arr;
}

/* Flash-writing tool calls in the current HTTP request (MCP runs on one httpd task). */
static int s_flash_calls;

void mcp_tools_request_begin(void) { s_flash_calls = 0; }

cJSON *mcp_tools_call(const char *name, const cJSON *args, bool *is_error)
{
    static cJSON *empty;
    if (!empty) empty = cJSON_CreateObject();
    if (!cJSON_IsObject(args)) args = empty;
    char err[256] = "";
    cJSON *r = NULL;
    const tool_t *t = NULL;
    for (size_t i = 0; i < TOOLS_N; i++) {
        if (name && !strcmp(s_tools[i].name, name)) t = &s_tools[i];
    }
    int64_t t0 = esp_timer_get_time();
    if (!t) snprintf(err, sizeof(err), "unknown tool '%s'", name ? name : "");
    else if (t->flash && s_flash_calls++ > 0)
        snprintf(err, sizeof(err), "%s writes flash and another flash-writing tool already ran in this request "
                 "(save_config, set_wifi, generate_http_tls, finish/remove_http_payload); send it in a separate request", name);
    else if (t->cfg_tx) {
        /* Hold the (recursive) config lock from the copy to the commit, so an SNMP SET that
         * lands in between is not silently reverted by the edited copy (L3). */
        cfg_lock();
        r = t->fn(args, err, sizeof(err));
        cfg_unlock();
    } else r = t->fn(args, err, sizeof(err));
    int ms = (int)((esp_timer_get_time() - t0) / 1000);
    *is_error = (r == NULL);
    if (!r) {
        if (!err[0]) snprintf(err, sizeof(err), "failed");
        r = cJSON_CreateObject();
        cJSON_AddStringToObject(r, "error", err);
        ESP_LOGW(TAG, "tool %s failed (%d ms): %s", name ? name : "?", ms, err);
    } else {
        if (t->fn == http_payload_append) {
            ESP_LOGD(TAG, "tool %s ok (%d ms)", name, ms);
        } else {
            ESP_LOGI(TAG, "tool %s ok (%d ms)", name, ms);
            if (t->mutating && strcmp(name, "send_trap")) events_post(EV_MCP, "MCP %s", name);
        }
    }
    return r;
}
