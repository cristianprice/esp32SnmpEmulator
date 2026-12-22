#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include "esp_log.h"
#include "lwip/apps/snmp.h"
#include "lwip/apps/snmp_core.h"
#include "snmp_core_priv.h"
#include "lwip/apps/snmp_mib2.h"
#include "mib.h"
#include "mib_value.h"
#include "config_store.h"
#include "snmp_agent.h"
#include "events.h"

static const char *TAG = "mib";

/* every value buffer handed to lwIP's get_value (ent_get_value, mib_read) must hold its largest
 * value (review H4); raise MIBV_MAX_LEN together with SNMP_MAX_OCTET_STRING_LEN/OBJ_ID_LEN */
_Static_assert(MIBV_MAX_LEN >= SNMP_MAX_VALUE_SIZE, "MIBV_MAX_LEN must be >= lwIP SNMP_MAX_VALUE_SIZE");

#define MAX_SCALARS   128
#define MAX_TABLES    16
#define MAX_COLUMNS   24
#define MAX_ROWS      64
#define MAX_INDEXES   4
#define MAX_INSTANCES 2048
#define DEFAULT_ENTERPRISE "1.3.6.1.4.1.99999"

typedef struct {
    uint32_t off;          /* into pool */
    uint8_t len;
    uint8_t type;
    bool rw;
    bool is_index;
    cJSON *holder;         /* object holding the value (scalar object or table row) */
    const char *key;       /* member name of the value in holder */
} inst_t;

struct mib_view {
    snmp_oid_t base;
    inst_t *inst;
    int n, cap;
    uint32_t *pool;
    size_t pool_used, pool_cap;
    snmp_oid_t *ovr;       /* MIB-II objects overridden by config (scalar or table OIDs) */
    int novr;
};

static const snmp_oid_t MIB2_PREFIX = { .len = 6, .v = {1, 3, 6, 1, 2, 1} };
static bool in_mib2(const snmp_oid_t *o) { return oid_is_prefix(&MIB2_PREFIX, o); }

static mib_view_t *s_view;
/* enterprise MIB base; the default until the first view is installed, never empty (an empty
 * base would make the MIB match every OID) */
static u32_t s_base[SNMP_MAX_OID_LEN] = {1, 3, 6, 1, 4, 1, 99999};

/* ---------- view building ---------- */

void mib_view_free(mib_view_t *v)
{
    if (!v) return;
    free(v->inst);
    free(v->pool);
    free(v->ovr);
    free(v);
}

static bool view_add(mib_view_t *v, const snmp_oid_t *oid, uint8_t type, bool rw, bool is_index, cJSON *holder, const char *key)
{
    if (v->n >= MAX_INSTANCES) return false;
    if (v->n == v->cap) {
        int cap = v->cap ? v->cap * 2 : 64;
        inst_t *ni = realloc(v->inst, cap * sizeof(inst_t));
        if (!ni) return false;
        v->inst = ni; v->cap = cap;
    }
    if (v->pool_used + oid->len > v->pool_cap) {
        size_t cap = v->pool_cap ? v->pool_cap * 2 : 1024;
        while (cap < v->pool_used + oid->len) cap *= 2;
        uint32_t *np = realloc(v->pool, cap * sizeof(uint32_t));
        if (!np) return false;
        v->pool = np; v->pool_cap = cap;
    }
    memcpy(v->pool + v->pool_used, oid->v, oid->len * sizeof(uint32_t));
    v->inst[v->n++] = (inst_t){ .off = (uint32_t)v->pool_used, .len = oid->len, .type = type, .rw = rw && !is_index, .is_index = is_index,
                                .holder = holder, .key = key };
    v->pool_used += oid->len;
    return true;
}

static int cmp_raw(const uint32_t *a, int alen, const uint32_t *b, int blen)
{
    int n = alen < blen ? alen : blen;
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return alen == blen ? 0 : (alen < blen ? -1 : 1);
}

static const mib_view_t *s_sort_view;
static int cmp_inst(const void *a, const void *b)
{
    const inst_t *x = a, *y = b;
    return cmp_raw(s_sort_view->pool + x->off, x->len, s_sort_view->pool + y->off, y->len);
}

static const char *str_of(const cJSON *o, const char *k, const char *def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(j) ? j->valuestring : def;
}

static bool encode_index(uint8_t type, const cJSON *val, bool implied, snmp_oid_t *out, char *err, size_t n)
{
    uint8_t raw[MIBV_MAX_LEN];
    uint16_t len;
    if (!mibv_from_json(type, val, raw, sizeof(raw), &len, err, n)) return false;
    bool ok = true;
    switch (type) {
    case ASN_INTEGER: {
        int32_t v; memcpy(&v, raw, 4);
        if (v < 0) { snprintf(err, n, "integer index values must be >= 0"); return false; }
        ok = oid_append(out, (uint32_t)v);
        break;
    }
    case ASN_COUNTER32: case ASN_GAUGE32: case ASN_TIMETICKS: {
        uint32_t v; memcpy(&v, raw, 4);
        ok = oid_append(out, v);
        break;
    }
    case ASN_OCTET_STR:
        if (!implied) ok = oid_append(out, len);
        for (uint16_t i = 0; ok && i < len; i++) ok = oid_append(out, raw[i]);
        break;
    case ASN_IPADDR:
        for (int i = 0; ok && i < 4; i++) ok = oid_append(out, raw[i]);
        break;
    case ASN_OID: {
        uint16_t cnt = len / 4;
        if (!implied) ok = oid_append(out, cnt);
        for (uint16_t i = 0; ok && i < cnt; i++) {
            uint32_t s; memcpy(&s, raw + 4 * i, 4);
            ok = oid_append(out, s);
        }
        break;
    }
    default:
        snprintf(err, n, "type %s cannot be used as an index", mibv_type_name(type));
        return false;
    }
    if (!ok) snprintf(err, n, "instance OID longer than %d sub-identifiers", SNMP_MAX_OID_LEN);
    return ok;
}

#define ERR(...) do { snprintf(err, n, __VA_ARGS__); goto fail; } while (0)

static bool parse_obj_oid(const cJSON *o, const snmp_oid_t *base, snmp_oid_t *oid, const char *ctx, char *err, size_t n)
{
    const char *s = str_of(o, "oid", NULL);
    if (!s || !oid_parse(s, oid)) { snprintf(err, n, "%s.oid: must be a dotted OID", ctx); return false; }
    bool ent = oid->len > base->len && oid_is_prefix(base, oid);
    bool m2 = oid->len >= MIB2_PREFIX.len + 2 && in_mib2(oid);
    if (!ent && !m2) {
        char b[160]; oid_format(base, b, sizeof(b));
        snprintf(err, n, "%s.oid: must be below enterprise_oid %s or override a MIB-II object (1.3.6.1.2.1.<group>.<object>)", ctx, b);
        return false;
    }
    if (oid->len > SNMP_MAX_OID_LEN - 4) { snprintf(err, n, "%s.oid: too long", ctx); return false; }
    return true;
}

static bool check_name(const char *name, const char *ctx, char *err, size_t n)
{
    if (!name || !*name || strlen(name) > 64) { snprintf(err, n, "%s.name: 1..64 chars required", ctx); return false; }
    for (const char *p = name; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') {
            snprintf(err, n, "%s.name: only letters, digits, '_' and '-' allowed", ctx);
            return false;
        }
    }
    return true;
}

static bool reserved_overlap(const snmp_oid_t *base)
{
    static const char *const reserved[] = {"1.3.6.1.2.1", "1.3.6.1.6.3"};
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        snmp_oid_t r; oid_parse(reserved[i], &r);
        if (oid_is_prefix(&r, base) || oid_is_prefix(base, &r)) return true;
    }
    return false;
}

bool mib_build(const cJSON *root, mib_view_t **out, char *err, size_t n)
{
    mib_view_t *v = calloc(1, sizeof(*v));
    /* object OIDs for overlap checks (heap: ~28 KB) */
    snmp_oid_t *objs = malloc(sizeof(snmp_oid_t) * (MAX_SCALARS + MAX_TABLES));
    if (!v || !objs) { free(v); free(objs); snprintf(err, n, "out of memory"); return false; }
    const cJSON *agent = cJSON_GetObjectItemCaseSensitive(root, "agent");
    if (!oid_parse(str_of(agent, "enterprise_oid", DEFAULT_ENTERPRISE), &v->base) || v->base.len < 5)
        ERR("agent.enterprise_oid: invalid OID");
    if (v->base.len > 24) ERR("agent.enterprise_oid: too long");
    if (reserved_overlap(&v->base)) ERR("agent.enterprise_oid: must not overlap MIB-II (1.3.6.1.2.1) or SNMPv3 MIBs (1.3.6.1.6.3)");

    const cJSON *mib = cJSON_GetObjectItemCaseSensitive(root, "mib");
    if (mib && !cJSON_IsObject(mib)) ERR("mib: must be an object");
    const cJSON *scalars = cJSON_GetObjectItemCaseSensitive(mib, "scalars");
    const cJSON *tables = cJSON_GetObjectItemCaseSensitive(mib, "tables");
    if (scalars && !cJSON_IsArray(scalars)) ERR("mib.scalars: must be an array");
    if (tables && !cJSON_IsArray(tables)) ERR("mib.tables: must be an array");
    if (cJSON_GetArraySize(scalars) > MAX_SCALARS) ERR("mib.scalars: at most %d", MAX_SCALARS);
    if (cJSON_GetArraySize(tables) > MAX_TABLES) ERR("mib.tables: at most %d", MAX_TABLES);

    const char *names[MAX_SCALARS + MAX_TABLES];
    int nobj = 0;
    char ctx[48];

    int i = 0;
    const cJSON *s;
    cJSON_ArrayForEach(s, scalars) {
        snprintf(ctx, sizeof(ctx), "mib.scalars[%d]", i);
        if (!cJSON_IsObject(s)) ERR("%s: must be an object", ctx);
        const char *name = str_of(s, "name", NULL);
        if (!check_name(name, ctx, err, n)) goto fail;
        snmp_oid_t oid;
        if (!parse_obj_oid(s, &v->base, &oid, ctx, err, n)) goto fail;
        uint8_t type = mibv_type_from_name(str_of(s, "type", NULL));
        if (!type) ERR("%s.type: integer|gauge32|counter32|counter64|timeticks|octet_string|oid|ipaddress", ctx);
        const char *acc = str_of(s, "access", "ro");
        if (strcmp(acc, "ro") && strcmp(acc, "rw")) ERR("%s.access: ro|rw", ctx);
        if (in_mib2(&oid) && !strcmp(acc, "rw")) ERR("%s.access: MIB-II objects are read-only over SNMP (edit them via MCP)", ctx);
        cJSON *val = cJSON_GetObjectItemCaseSensitive(s, "value");
        uint8_t raw[MIBV_MAX_LEN]; uint16_t len; char verr[96];
        if (!val) ERR("%s.value: required", ctx);
        if (!mibv_from_json(type, val, raw, sizeof(raw), &len, verr, sizeof(verr))) ERR("%s.value: %s", ctx, verr);
        objs[nobj] = oid; names[nobj++] = name;
        oid_append(&oid, 0);
        if (!view_add(v, &oid, type, !strcmp(acc, "rw") && !in_mib2(&oid), false, (cJSON *)s, "value")) ERR("too many MIB instances (max %d)", MAX_INSTANCES);
        i++;
    }

    i = 0;
    const cJSON *t;
    cJSON_ArrayForEach(t, tables) {
        snprintf(ctx, sizeof(ctx), "mib.tables[%d]", i);
        if (!cJSON_IsObject(t)) ERR("%s: must be an object", ctx);
        const char *tname = str_of(t, "name", NULL);
        if (!check_name(tname, ctx, err, n)) goto fail;
        snmp_oid_t toid;
        if (!parse_obj_oid(t, &v->base, &toid, ctx, err, n)) goto fail;
        objs[nobj] = toid; names[nobj++] = tname;

        const cJSON *cols = cJSON_GetObjectItemCaseSensitive(t, "columns");
        int ncols = cJSON_GetArraySize(cols);
        if (!cJSON_IsArray(cols) || ncols < 1 || ncols > MAX_COLUMNS) ERR("%s.columns: 1..%d columns required", ctx, MAX_COLUMNS);
        const cJSON *colv[MAX_COLUMNS];
        uint8_t ctype[MAX_COLUMNS];
        int c = 0;
        const cJSON *col;
        cJSON_ArrayForEach(col, cols) {
            char cctx[64];
            snprintf(cctx, sizeof(cctx), "%s.columns[%d]", ctx, c);
            const cJSON *id = cJSON_GetObjectItemCaseSensitive(col, "id");
            if (!cJSON_IsNumber(id) || id->valueint < 1 || id->valuedouble != id->valueint) ERR("%s.id: integer >= 1 required", cctx);
            if (!check_name(str_of(col, "name", NULL), cctx, err, n)) goto fail;
            ctype[c] = mibv_type_from_name(str_of(col, "type", NULL));
            if (!ctype[c]) ERR("%s.type: invalid type", cctx);
            const char *acc = str_of(col, "access", "ro");
            if (strcmp(acc, "na") && strcmp(acc, "ro") && strcmp(acc, "rw")) ERR("%s.access: na|ro|rw", cctx);
            if (in_mib2(&toid) && !strcmp(acc, "rw")) ERR("%s.access: MIB-II objects are read-only over SNMP (edit them via MCP)", cctx);
            for (int k = 0; k < c; k++) {
                if (cJSON_GetObjectItemCaseSensitive(colv[k], "id")->valueint == id->valueint) ERR("%s.id: duplicate column id", cctx);
                if (!strcmp(str_of(colv[k], "name", ""), str_of(col, "name", ""))) ERR("%s.name: duplicate column name", cctx);
            }
            colv[c++] = col;
        }

        const cJSON *idx = cJSON_GetObjectItemCaseSensitive(t, "index");
        bool raw_index = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(t, "raw_index"));
        int nidx = raw_index ? 0 : cJSON_GetArraySize(idx);
        if (raw_index && idx) ERR("%s: use either index or raw_index", ctx);
        if (!raw_index && (!cJSON_IsArray(idx) || nidx < 1 || nidx > MAX_INDEXES))
            ERR("%s.index: 1..%d column names required (or raw_index: true)", ctx, MAX_INDEXES);
        int idxcol[MAX_INDEXES];
        int k = 0;
        const cJSON *ix;
        cJSON_ArrayForEach(ix, idx) {
            idxcol[k] = -1;
            for (int m = 0; m < ncols && cJSON_IsString(ix); m++) {
                if (!strcmp(str_of(colv[m], "name", ""), ix->valuestring)) idxcol[k] = m;
            }
            if (idxcol[k] < 0) ERR("%s.index[%d]: must name a column", ctx, k);
            uint8_t it = ctype[idxcol[k]];
            if (it == ASN_COUNTER64) ERR("%s.index[%d]: counter64 cannot be an index", ctx, k);
            k++;
        }
        const cJSON *impl = cJSON_GetObjectItemCaseSensitive(t, "implied");
        bool implied = cJSON_IsTrue(impl);
        if (implied && raw_index) ERR("%s.implied: not used with raw_index", ctx);
        if (implied && ctype[idxcol[nidx - 1]] != ASN_OCTET_STR && ctype[idxcol[nidx - 1]] != ASN_OID)
            ERR("%s.implied: last index must be octet_string or oid", ctx);

        const cJSON *rows = cJSON_GetObjectItemCaseSensitive(t, "rows");
        if (rows && !cJSON_IsArray(rows)) ERR("%s.rows: must be an array", ctx);
        if (cJSON_GetArraySize(rows) > MAX_ROWS) ERR("%s.rows: at most %d rows", ctx, MAX_ROWS);
        int r = 0;
        const cJSON *row;
        cJSON_ArrayForEach(row, rows) {
            char rctx[64], verr[96];
            snprintf(rctx, sizeof(rctx), "%s.rows[%d]", ctx, r);
            if (!cJSON_IsObject(row)) ERR("%s: must be an object", rctx);
            snmp_oid_t index = { .len = 0 };
            if (raw_index) {
                const char *ri = str_of(row, "_index", NULL);
                if (!ri || !oid_parse_suffix(ri, &index) || index.len < 1) ERR("%s._index: dotted instance suffix required (e.g. \"192.168.1.10\" or \"1\")", rctx);
            }
            for (k = 0; k < nidx; k++) {
                const cJSON *col_ = colv[idxcol[k]];
                const char *cname = str_of(col_, "name", "");
                const cJSON *iv = cJSON_GetObjectItemCaseSensitive(row, cname);
                if (!iv) ERR("%s.%s: index value required", rctx, cname);
                if (!encode_index(ctype[idxcol[k]], iv, implied && k == nidx - 1, &index, verr, sizeof(verr)))
                    ERR("%s.%s: %s", rctx, cname, verr);
            }
            /* every member must be a known column with a valid value */
            const cJSON *cell;
            cJSON_ArrayForEach(cell, row) {
                if (raw_index && !strcmp(cell->string, "_index")) continue;
                int m;
                for (m = 0; m < ncols; m++) if (!strcmp(str_of(colv[m], "name", ""), cell->string)) break;
                if (m == ncols) ERR("%s.%s: unknown column", rctx, cell->string);
                uint8_t raw[MIBV_MAX_LEN]; uint16_t len;
                if (!mibv_from_json(ctype[m], cell, raw, sizeof(raw), &len, verr, sizeof(verr)))
                    ERR("%s.%s: %s", rctx, cell->string, verr);
            }
            for (int m = 0; m < ncols; m++) {
                const char *acc = str_of(colv[m], "access", "ro");
                const char *cname = str_of(colv[m], "name", "");
                if (!strcmp(acc, "na") || !cJSON_HasObjectItem(row, cname)) continue;
                snmp_oid_t inst = toid;
                bool ok = oid_append(&inst, 1) && oid_append(&inst, (uint32_t)cJSON_GetObjectItemCaseSensitive(colv[m], "id")->valueint);
                for (int q = 0; ok && q < index.len; q++) ok = oid_append(&inst, index.v[q]);
                if (!ok) ERR("%s: instance OID too long", rctx);
                const cJSON *cn = cJSON_GetObjectItemCaseSensitive(colv[m], "name");
                bool is_index = false;
                for (int q = 0; q < nidx; q++) is_index |= (idxcol[q] == m);
                if (!view_add(v, &inst, ctype[m], !strcmp(acc, "rw") && !in_mib2(&toid), is_index, (cJSON *)row, cn->valuestring))
                    ERR("too many MIB instances (max %d)", MAX_INSTANCES);
            }
            r++;
        }
        i++;
    }

    /* unique names and non-overlapping object OIDs */
    for (int a = 0; a < nobj; a++) {
        for (int b = a + 1; b < nobj; b++) {
            if (!strcmp(names[a], names[b])) ERR("mib: duplicate object name '%s'", names[a]);
            if (oid_is_prefix(&objs[a], &objs[b]) || oid_is_prefix(&objs[b], &objs[a]))
                ERR("mib: OIDs of '%s' and '%s' overlap", names[a], names[b]);
        }
    }

    for (int a = 0; a < nobj; a++) {
        if (!in_mib2(&objs[a])) continue;
        if (!v->ovr && !(v->ovr = malloc(sizeof(snmp_oid_t) * nobj))) ERR("out of memory");
        v->ovr[v->novr++] = objs[a];
    }

    s_sort_view = v;
    if (v->n) qsort(v->inst, v->n, sizeof(inst_t), cmp_inst);
    for (int a = 1; a < v->n; a++) {
        if (cmp_inst(&v->inst[a - 1], &v->inst[a]) == 0) {
            snmp_oid_t d = { .len = v->inst[a].len };
            memcpy(d.v, v->pool + v->inst[a].off, d.len * 4u);
            char b[200]; oid_format(&d, b, sizeof(b));
            ERR("mib: duplicate instance %s (duplicate table index?)", b);
        }
    }

    free(objs);
    if (out) *out = v;
    else mib_view_free(v);
    return true;
fail:
    free(objs);
    mib_view_free(v);
    return false;
}

/* ---------- lwIP leaf node ---------- */

static int find_exact(const uint32_t *oid, int len)
{
    int lo = 0, hi = s_view ? s_view->n - 1 : -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        const inst_t *in = &s_view->inst[mid];
        int c = cmp_raw(s_view->pool + in->off, in->len, oid, len);
        if (c == 0) return mid;
        if (c < 0) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

static int find_next(const uint32_t *oid, int len)
{
    int lo = 0, hi = s_view ? s_view->n : 0;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        const inst_t *in = &s_view->inst[mid];
        if (cmp_raw(s_view->pool + in->off, in->len, oid, len) <= 0) lo = mid + 1; else hi = mid;
    }
    return (s_view && lo < s_view->n) ? lo : -1;
}

static s16_t ent_get_value(struct snmp_node_instance *ni, void *value)
{
    const inst_t *in = &s_view->inst[ni->reference.u32];
    uint16_t len;
    if (!mibv_from_json(in->type, cJSON_GetObjectItemCaseSensitive(in->holder, in->key), value, SNMP_MAX_VALUE_SIZE, &len, NULL, 0))
        return -1;
    return (s16_t)len;
}

static snmp_err_t ent_set_test(struct snmp_node_instance *ni, u16_t len, void *value)
{
    const inst_t *in = &s_view->inst[ni->reference.u32];
    if (!snmp_agent_request_can_write()) return SNMP_ERR_NOACCESS;
    if (in->type == ASN_OID && (len % 4)) return SNMP_ERR_WRONGLENGTH;
    if (in->type == ASN_INTEGER || in->type == ASN_COUNTER32 || in->type == ASN_GAUGE32 || in->type == ASN_TIMETICKS)
        return len == 4 ? SNMP_ERR_NOERROR : SNMP_ERR_WRONGLENGTH;
    return SNMP_ERR_NOERROR;
}

static snmp_err_t ent_set_value(struct snmp_node_instance *ni, u16_t len, void *value)
{
    const inst_t *in = &s_view->inst[ni->reference.u32];
    cJSON *j = mibv_to_json(in->type, value, len);
    if (!j || !cJSON_ReplaceItemInObjectCaseSensitive(in->holder, in->key, j)) {
        cJSON_Delete(j);
        return SNMP_ERR_COMMITFAILED;
    }
    snmp_oid_t o = { .len = in->len };
    memcpy(o.v, s_view->pool + in->off, o.len * 4u);
    char b[200]; oid_format(&o, b, sizeof(b));
    ESP_LOGI(TAG, "SNMP SET %s", b);
    events_post(EV_SNMP_SET, "SNMP SET");
    cfg_changed(CFG_CH_VALUES);
    return SNMP_ERR_NOERROR;
}

static void fill_instance(struct snmp_node_instance *ni, int idx)
{
    const inst_t *in = &s_view->inst[idx];
    ni->release_instance = NULL;
    ni->reference_len = 0;
    ni->asn1_type = in->type;
    ni->access = in->rw ? SNMP_NODE_INSTANCE_READ_WRITE : SNMP_NODE_INSTANCE_READ_ONLY;
    ni->get_value = ent_get_value;
    ni->set_test = in->rw ? ent_set_test : NULL;
    ni->set_value = in->rw ? ent_set_value : NULL;
    ni->reference.u32 = (u32_t)idx;
}

static snmp_err_t ent_get_instance(const u32_t *root_oid, u8_t root_oid_len, struct snmp_node_instance *ni)
{
    uint32_t full[SNMP_MAX_OBJ_ID_LEN];
    int len = root_oid_len + ni->instance_oid.len;
    if (len > SNMP_MAX_OBJ_ID_LEN) return SNMP_ERR_NOSUCHINSTANCE;
    memcpy(full, root_oid, root_oid_len * 4u);
    memcpy(full + root_oid_len, ni->instance_oid.id, ni->instance_oid.len * 4u);
    int idx = find_exact(full, len);
    if (idx < 0) return SNMP_ERR_NOSUCHINSTANCE;
    fill_instance(ni, idx);
    return SNMP_ERR_NOERROR;
}

static snmp_err_t ent_get_next_instance(const u32_t *root_oid, u8_t root_oid_len, struct snmp_node_instance *ni)
{
    uint32_t full[SNMP_MAX_OBJ_ID_LEN];
    int len = root_oid_len + ni->instance_oid.len;
    if (len > SNMP_MAX_OBJ_ID_LEN) len = SNMP_MAX_OBJ_ID_LEN;
    memcpy(full, root_oid, root_oid_len * 4u);
    memcpy(full + root_oid_len, ni->instance_oid.id, (len - root_oid_len) * 4u);
    int idx = find_next(full, len);
    if (idx < 0) return SNMP_ERR_NOSUCHINSTANCE;
    const inst_t *in = &s_view->inst[idx];
    if (in->len <= root_oid_len || cmp_raw(s_view->pool + in->off, root_oid_len, root_oid, root_oid_len) != 0)
        return SNMP_ERR_NOSUCHINSTANCE;   /* next instance belongs to another root */
    snmp_oid_assign(&ni->instance_oid, s_view->pool + in->off + root_oid_len, (u8_t)(in->len - root_oid_len));
    fill_instance(ni, idx);
    return SNMP_ERR_NOERROR;
}

static const struct snmp_leaf_node s_ent_node = {
    .node = { .node_type = 0x20, .oid = 0 },
    .get_instance = ent_get_instance,
    .get_next_instance = ent_get_next_instance,
};

static struct snmp_mib s_ent_mib = { .base_oid = s_base, .base_oid_len = 7, .root_node = &s_ent_node.node };

const struct snmp_mib *mib_enterprise(void) { return &s_ent_mib; }

/* ---------- MIB-II proxy ----------
 * Registered at 1.3.6.1.2.1 instead of lwIP's mib2. Objects overridden in config (mib.scalars /
 * mib.tables with MIB-II OIDs) are served from the view; everything else is forwarded to lwIP's
 * real MIB-II tree (live netif/IP/TCP/UDP data), with real instances inside overridden objects hidden. */

static bool overridden(const uint32_t *oid, int len)
{
    for (int i = 0; s_view && i < s_view->novr; i++) {
        const snmp_oid_t *o = &s_view->ovr[i];
        if (len >= o->len && cmp_raw(o->v, o->len, oid, o->len) == 0) return true;
    }
    return false;
}

static void clear_instance(struct snmp_node_instance *ni)
{
    ni->asn1_type = 0;
    ni->access = SNMP_NODE_INSTANCE_NOT_ACCESSIBLE;
    ni->get_value = NULL;
    ni->set_test = NULL;
    ni->set_value = NULL;
    ni->release_instance = NULL;
    ni->reference.ptr = NULL;
    ni->reference_len = 0;
}

static void release(struct snmp_node_instance *ni)
{
    if (ni->release_instance) ni->release_instance(ni);
    ni->release_instance = NULL;
}

/* Next real (lwIP) instance after oid that is not hidden by an override; ni is left filled. */
static bool real_next(const u32_t *oid, u8_t oid_len, struct snmp_node_instance *ni, struct snmp_obj_id *res)
{
    struct snmp_obj_id node_oid;
    u8_t inst_len;
    const struct snmp_node *mn = snmp_mib_tree_resolve_exact(&mib2, oid, oid_len, &inst_len);
    if (mn) {
        snmp_oid_assign(&node_oid, oid, oid_len - inst_len);
        snmp_oid_assign(&ni->instance_oid, oid + (oid_len - inst_len), inst_len);
    } else {
        mn = snmp_mib_tree_resolve_next(&mib2, oid, oid_len, &node_oid);
        ni->instance_oid.len = 0;
    }
    while (mn) {
        clear_instance(ni);
        ni->node = mn;
        if (((const struct snmp_leaf_node *)(const void *)mn)->get_next_instance(node_oid.id, node_oid.len, ni) == SNMP_ERR_NOERROR) {
            struct snmp_obj_id full;
            snmp_oid_assign(&full, node_oid.id, node_oid.len);
            snmp_oid_append(&full, ni->instance_oid.id, ni->instance_oid.len);
            if (!overridden(full.id, full.len)) {
                *res = full;
                return true;
            }
            release(ni);   /* hidden: ask the same node for its next instance */
            continue;
        }
        release(ni);
        struct snmp_obj_id tmp;
        mn = snmp_mib_tree_resolve_next(&mib2, node_oid.id, node_oid.len, &tmp);
        if (mn) {
            node_oid = tmp;
            ni->instance_oid.len = 0;
        }
    }
    return false;
}

static const struct snmp_leaf_node s_mib2_node;

static snmp_err_t mib2_get_instance(const u32_t *root_oid, u8_t root_oid_len, struct snmp_node_instance *ni)
{
    uint32_t full[SNMP_MAX_OBJ_ID_LEN];
    int len = root_oid_len + ni->instance_oid.len;
    if (len > SNMP_MAX_OBJ_ID_LEN) return SNMP_ERR_NOSUCHINSTANCE;
    memcpy(full, root_oid, root_oid_len * 4u);
    memcpy(full + root_oid_len, ni->instance_oid.id, ni->instance_oid.len * 4u);
    if (overridden(full, len)) {
        int idx = find_exact(full, len);
        if (idx < 0) return SNMP_ERR_NOSUCHINSTANCE;
        fill_instance(ni, idx);
        return SNMP_ERR_NOERROR;
    }
    u8_t inst_len;
    const struct snmp_node *mn = snmp_mib_tree_resolve_exact(&mib2, full, (u8_t)len, &inst_len);
    if (!mn || mn->node_type == SNMP_NODE_TREE) return SNMP_ERR_NOSUCHOBJECT;
    ni->node = mn;
    snmp_oid_assign(&ni->instance_oid, full + (len - inst_len), inst_len);
    snmp_err_t r = ((const struct snmp_leaf_node *)(const void *)mn)->get_instance(full, (u8_t)(len - inst_len), ni);
    /* ro communities / v3 users: lwIP's own writable MIB-II objects must refuse SETs too */
    if (r == SNMP_ERR_NOERROR && !snmp_agent_request_can_write()) ni->access &= ~SNMP_NODE_INSTANCE_ACCESS_WRITE;
    /* lwIP expects instance_oid relative to our root */
    snmp_oid_assign(&ni->instance_oid, full + root_oid_len, (u8_t)(len - root_oid_len));
    return r;
}

static snmp_err_t mib2_get_next_instance(const u32_t *root_oid, u8_t root_oid_len, struct snmp_node_instance *ni)
{
    uint32_t cur[SNMP_MAX_OBJ_ID_LEN];
    int len = root_oid_len + ni->instance_oid.len;
    if (len > SNMP_MAX_OBJ_ID_LEN) len = SNMP_MAX_OBJ_ID_LEN;
    memcpy(cur, root_oid, root_oid_len * 4u);
    memcpy(cur + root_oid_len, ni->instance_oid.id, (len - root_oid_len) * 4u);

    struct snmp_obj_id real;
    bool have_real = real_next(cur, (u8_t)len, ni, &real);

    int idx = find_next(cur, len);
    if (idx >= 0) {
        const inst_t *in = &s_view->inst[idx];
        if (in->len <= root_oid_len || cmp_raw(s_view->pool + in->off, root_oid_len, root_oid, root_oid_len) != 0) idx = -1;
    }
    if (idx >= 0 && have_real) {
        const inst_t *in = &s_view->inst[idx];
        if (cmp_raw(real.id, real.len, s_view->pool + in->off, in->len) < 0) idx = -1;
    }
    if (idx >= 0) {
        if (have_real) release(ni);
        const inst_t *in = &s_view->inst[idx];
        ni->node = &s_mib2_node.node;
        snmp_oid_assign(&ni->instance_oid, s_view->pool + in->off + root_oid_len, (u8_t)(in->len - root_oid_len));
        fill_instance(ni, idx);
        return SNMP_ERR_NOERROR;
    }
    if (!have_real) return SNMP_ERR_NOSUCHINSTANCE;
    snmp_oid_assign(&ni->instance_oid, real.id + root_oid_len, (u8_t)(real.len - root_oid_len));
    return SNMP_ERR_NOERROR;
}

static const struct snmp_leaf_node s_mib2_node = {
    .node = { .node_type = 0x20, .oid = 0 },
    .get_instance = mib2_get_instance,
    .get_next_instance = mib2_get_next_instance,
};

static const u32_t s_mib2_base[] = {1, 3, 6, 1, 2, 1};
static const struct snmp_mib s_mib2_mib = { .base_oid = s_mib2_base, .base_oid_len = 6, .root_node = &s_mib2_node.node };

const struct snmp_mib *mib_mib2(void) { return &s_mib2_mib; }

int mib_instance_count(void) { return s_view ? s_view->n : 0; }

/* Review H5: the view holds pointers into the config tree, so it is built from the candidate
 * tree before that tree is installed (config_store.c) and swapped together with it. A failed
 * build rejects the change and leaves the old tree and view untouched. Lock held. */
mib_view_t *mib_install(mib_view_t *v)
{
    mib_view_t *old = s_view;
    s_view = v;
    if (v) {
        memcpy(s_base, v->base.v, v->base.len * 4u);
        s_ent_mib.base_oid_len = v->base.len;
        ESP_LOGI(TAG, "enterprise MIB: %d instances", v->n);
    }
    return old;
}

/* ---------- refs / access for MCP + traps ---------- */

static const cJSON *find_named(const cJSON *arr, const char *name, size_t nlen)
{
    const cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        const char *s = str_of(o, "name", "");
        if (strlen(s) == nlen && !strncmp(s, name, nlen)) return o;
    }
    return NULL;
}

bool mib_resolve_ref(const char *ref, snmp_oid_t *oid, char *err, size_t n)
{
    if (!ref || !*ref) { snprintf(err, n, "empty reference"); return false; }
    if (isdigit((unsigned char)ref[0]) || ref[0] == '.') {
        if (!oid_parse(ref, oid)) { snprintf(err, n, "invalid OID '%s'", ref); return false; }
        return true;
    }
    const cJSON *mib = cJSON_GetObjectItemCaseSensitive(cfg_root(), "mib");
    const char *br = strchr(ref, '[');
    if (!br) {
        const cJSON *s = find_named(cJSON_GetObjectItemCaseSensitive(mib, "scalars"), ref, strlen(ref));
        if (!s || !oid_parse(str_of(s, "oid", ""), oid) || !oid_append(oid, 0)) {
            snprintf(err, n, "unknown scalar '%s'", ref);
            return false;
        }
        return true;
    }
    const char *dot = memchr(ref, '.', (size_t)(br - ref));
    const char *close = strrchr(ref, ']');
    if (!dot || !close || close < br || close[1]) {
        snprintf(err, n, "table refs look like table.column[index,...]");
        return false;
    }
    const cJSON *t = find_named(cJSON_GetObjectItemCaseSensitive(mib, "tables"), ref, (size_t)(dot - ref));
    if (!t) { snprintf(err, n, "unknown table in '%s'", ref); return false; }
    const cJSON *cols = cJSON_GetObjectItemCaseSensitive(t, "columns");
    const cJSON *col = find_named(cols, dot + 1, (size_t)(br - dot - 1));
    if (!col) { snprintf(err, n, "unknown column in '%s'", ref); return false; }
    if (!oid_parse(str_of(t, "oid", ""), oid)) { snprintf(err, n, "table has invalid OID"); return false; }
    oid_append(oid, 1);
    oid_append(oid, (uint32_t)cJSON_GetObjectItemCaseSensitive(col, "id")->valueint);

    /* split index list on commas outside quotes */
    char args[160];
    size_t alen = (size_t)(close - br - 1);
    if (alen >= sizeof(args)) { snprintf(err, n, "index too long"); return false; }
    memcpy(args, br + 1, alen); args[alen] = 0;
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(t, "raw_index"))) {
        snmp_oid_t sfx;
        if (!oid_parse_suffix(args, &sfx)) { snprintf(err, n, "raw index must be a dotted suffix like [192.168.1.10]"); return false; }
        for (int q = 0; q < sfx.len; q++) {
            if (!oid_append(oid, sfx.v[q])) { snprintf(err, n, "instance OID too long"); return false; }
        }
        return true;
    }
    const cJSON *idx = cJSON_GetObjectItemCaseSensitive(t, "index");
    int nidx = cJSON_GetArraySize(idx), k = 0;
    bool implied = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(t, "implied"));
    char *p = args;
    while (k < nidx) {
        while (*p == ' ') p++;
        char item[128]; size_t il = 0;
        bool quoted = (*p == '"');
        if (quoted) p++;
        while (*p && (quoted ? *p != '"' : *p != ',') && il < sizeof(item) - 1) item[il++] = *p++;
        if (quoted && *p == '"') p++;
        while (*p == ' ') p++;
        if (*p == ',') p++;
        item[il] = 0;
        if (!quoted) while (il && item[il - 1] == ' ') item[--il] = 0;
        const cJSON *ic = find_named(cols, cJSON_GetArrayItem(idx, k)->valuestring, strlen(cJSON_GetArrayItem(idx, k)->valuestring));
        uint8_t type = mibv_type_from_name(str_of(ic, "type", ""));
        cJSON *val;
        if (type == ASN_INTEGER || type == ASN_COUNTER32 || type == ASN_GAUGE32 || type == ASN_TIMETICKS) {
            char *end;
            double d = strtod(item, &end);
            if (!il || *end) { snprintf(err, n, "index %d: expected a number", k); return false; }
            val = cJSON_CreateNumber(d);
        } else {
            val = cJSON_CreateString(item);
        }
        bool ok = encode_index(type, val, implied && k == nidx - 1, oid, err, n);
        cJSON_Delete(val);
        if (!ok) return false;
        k++;
    }
    if (*p) { snprintf(err, n, "table %.*s has %d index column(s)", (int)(dot - ref), ref, nidx); return false; }
    return true;
}

static bool read_instance(struct snmp_node_instance *ni, uint8_t *type, uint8_t *buf, size_t cap, uint16_t *len)
{
    bool ok = false;
    /* get_value has no size argument and may write SNMP_MAX_VALUE_SIZE bytes (review H4) */
    if ((ni->access & SNMP_NODE_INSTANCE_ACCESS_READ) && ni->get_value && cap >= SNMP_MAX_VALUE_SIZE) {
        s16_t l = ni->get_value(ni, buf);
        if (l >= 0 && (size_t)(l & ~SNMP_GET_VALUE_RAW_DATA) <= cap) {
            *len = (uint16_t)(l & ~SNMP_GET_VALUE_RAW_DATA);
            *type = ni->asn1_type;
            ok = true;
        }
    }
    if (ni->release_instance) ni->release_instance(ni);
    return ok;
}

bool mib_read(const snmp_oid_t *oid, uint8_t *type, uint8_t *buf, size_t cap, uint16_t *len)
{
    struct snmp_node_instance ni;
    memset(&ni, 0, sizeof(ni));
    cfg_lock();
    bool ok = snmp_get_node_instance_from_oid(oid->v, oid->len, &ni) == SNMP_ERR_NOERROR &&
              read_instance(&ni, type, buf, cap, len);
    cfg_unlock();
    return ok;
}

bool mib_read_next(const snmp_oid_t *oid, snmp_oid_t *next, uint8_t *type, uint8_t *buf, size_t cap, uint16_t *len)
{
    struct snmp_obj_id cur;
    snmp_oid_assign(&cur, oid->v, oid->len);
    bool ok = false;
    cfg_lock();
    for (int guard = 0; guard < 64 && !ok; guard++) {
        struct snmp_node_instance ni;
        struct snmp_obj_id found;
        memset(&ni, 0, sizeof(ni));
        if (snmp_get_next_node_instance_from_oid(cur.id, cur.len, NULL, NULL, &found, &ni) != SNMP_ERR_NOERROR) break;
        ok = read_instance(&ni, type, buf, cap, len);
        next->len = found.len > SNMP_MAX_OID_LEN ? SNMP_MAX_OID_LEN : found.len;
        memcpy(next->v, found.id, next->len * 4u);
        cur = found;
    }
    cfg_unlock();
    return ok;
}

bool mib_set_json(const snmp_oid_t *oid, const cJSON *value, char *err, size_t n)
{
    cfg_lock();
    int idx = find_exact(oid->v, oid->len);
    if (idx < 0) {
        cfg_unlock();
        snprintf(err, n, "not a configured instance; live MIB-II objects must be overridden first (copy them into the config)");
        return false;
    }
    const inst_t *in = &s_view->inst[idx];
    if (in->is_index) {
        cfg_unlock();
        snprintf(err, n, "index columns cannot be changed with set_value; use update_row/remove_row");
        return false;
    }
    uint8_t raw[MIBV_MAX_LEN]; uint16_t len;
    bool ok = mibv_from_json(in->type, value, raw, sizeof(raw), &len, err, n);
    if (ok) {
        cJSON *j = mibv_to_json(in->type, raw, len);   /* normalized copy */
        ok = j && cJSON_ReplaceItemInObjectCaseSensitive(in->holder, in->key, j);
        if (!ok) { cJSON_Delete(j); snprintf(err, n, "update failed"); }
    }
    if (ok) cfg_changed(CFG_CH_VALUES);
    cfg_unlock();
    return ok;
}
