/* Review H5: config tree + MIB view swap under allocation failure (ASan/UBSan).
 *
 * src/config_store.c, src/mib.c (allocations failure-injected), mib_value.c, ber.c and lwIP's
 * snmp_core.c run on the host with IDF stubs. For every allocation N inside mib.c, a config
 * change is made with allocation N failing; afterwards the enterprise scalar is read and SET
 * through the active view (what an SNMP GET/SET does). The fixed code rejects the change and
 * keeps tree and view together; the unfixed code (make cfg-unfixed, sources from main) swapped
 * the tree, failed the rebuild in the listener and left the view pointing into the freed tree:
 * ASan reports a heap-use-after-free there. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
#include "lwip/apps/snmp.h"
#include "lwip/apps/snmp_core.h"
#include "lwip/ip_addr.h"
#include "config_store.h"
#include "mib.h"
#include "mib_value.h"

static int s_fail, s_checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        s_checks++;                                                                  \
        if (!(c)) {                                                                  \
            s_fail++;                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

/* the embedded data/config.json of the firmware */
const char s_test_defaults[] __asm__("_binary_config_json_start") =
    "{\"agent\":{\"enterprise_oid\":\"1.3.6.1.4.1.99999\"},"
    "\"mib\":{\"scalars\":[{\"name\":\"temp\",\"oid\":\"1.3.6.1.4.1.99999.1\",\"type\":\"integer\",\"value\":1,\"access\":\"rw\"}],"
    "\"tables\":[{\"name\":\"ports\",\"oid\":\"1.3.6.1.4.1.99999.2\",\"index\":[\"idx\"],"
    "\"columns\":[{\"id\":1,\"name\":\"idx\",\"type\":\"integer\"},{\"id\":2,\"name\":\"descr\",\"type\":\"octet_string\",\"access\":\"rw\"}],"
    "\"rows\":[{\"idx\":1,\"descr\":\"a\"},{\"idx\":2,\"descr\":\"b\"}]}]}}";

/* ---- allocation failure injection (mib.c is built with -include tfail.h) */
static int s_fail_at = -1, s_allocs;
static bool fail_now(void) { return s_fail_at > 0 && ++s_allocs == s_fail_at; }
void *t_malloc(size_t n) { return fail_now() ? NULL : malloc(n); }
void *t_calloc(size_t n, size_t m) { return fail_now() ? NULL : calloc(n, m); }
void *t_realloc(void *p, size_t n) { return fail_now() ? NULL : realloc(p, n); }

/* ---- stubs for the rest of the firmware */
#include "events.h"
#include "http_sim.h"
#include "snmp_agent.h"
void events_post(ev_type_t type, const char *fmt, ...) { (void)type; (void)fmt; }
bool http_sim_validate(const cJSON *root, char *err, size_t n) { (void)root; (void)err; (void)n; return true; }
bool http_sim_apply(const cJSON *root, char *err, size_t n) { (void)root; (void)err; (void)n; return true; }
bool snmp_agent_request_can_write(void) { return true; }
/* lwIP's MIB-II is not linked: an empty tree */
static const struct snmp_tree_node s_empty = SNMP_CREATE_EMPTY_TREE_NODE(1);
static const u32_t s_mib2_oid[] = { 1, 3, 6, 1, 2, 1 };
const struct snmp_mib mib2 = SNMP_MIB_CREATE(s_mib2_oid, &s_empty.node);
/* referenced by snmp_core.c's default MIB list and IP helpers only */
static const u32_t s_dummy_oid[] = { 1, 3, 6, 1, 6, 3, 99 };
const struct snmp_mib snmpframeworkmib = SNMP_MIB_CREATE(s_dummy_oid, &s_empty.node);
const struct snmp_mib snmpusmmib = SNMP_MIB_CREATE(s_dummy_oid, &s_empty.node);
const ip_addr_t ip_addr_any = IPADDR4_INIT(0);

#ifdef UNFIXED
/* main: snmp_agent.c rebuilt the view in its config listener (mib_apply) */
static void listener(unsigned changes)
{
    if (changes & (CFG_CH_MIB | CFG_CH_AGENT)) mib_apply();
}
#endif

static int64_t read_temp(void)
{
    snmp_oid_t oid;
    char err[96];
    uint8_t buf[MIBV_MAX_LEN], type = 0;
    uint16_t len = 0;
    int32_t v = -1;
    if (!mib_resolve_ref("temp", &oid, err, sizeof(err))) return -2;
#ifdef UNFIXED
    bool ok = mib_read(&oid, &type, buf, &len);
#else
    bool ok = mib_read(&oid, &type, buf, sizeof(buf), &len);
#endif
    if (!ok || type != ASN_INTEGER || len != 4) return -3;
    memcpy(&v, buf, 4);
    return v;
}

static bool set_temp(int v)
{
    snmp_oid_t oid;
    char err[96];
    cJSON *j = cJSON_CreateNumber(v);
    bool ok = mib_resolve_ref("temp", &oid, err, sizeof(err)) && mib_set_json(&oid, j, err, sizeof(err));
    cJSON_Delete(j);
    return ok;
}

int main(void)
{
    cfg_init();
    static const struct snmp_mib *mibs[2];
    mibs[0] = mib_mib2();
    mibs[1] = mib_enterprise();
    snmp_set_mibs(mibs, 2);
#ifdef UNFIXED
    cfg_add_listener(listener);
    mib_apply();
#endif
    CHECK(read_temp() == 1);
    CHECK(mib_instance_count() == 5);

    int64_t expect = 1;
    int rejected = 0, accepted = 0;
    for (int n = 1; n < 200; n++) {
        /* a structural change (one more table row) with the temp value changed too */
        cJSON *cand = cJSON_Duplicate(cfg_root(), true);
        cJSON *mib = cJSON_GetObjectItem(cand, "mib");
        cJSON_SetNumberValue(cJSON_GetObjectItem(cJSON_GetArrayItem(cJSON_GetObjectItem(mib, "scalars"), 0), "value"), 1000 + n);
        cJSON *rows = cJSON_GetObjectItem(cJSON_GetArrayItem(cJSON_GetObjectItem(mib, "tables"), 0), "rows");
        cJSON *row = cJSON_CreateObject();
        cJSON_AddNumberToObject(row, "idx", 100 + n);
        cJSON_AddStringToObject(row, "descr", "x");
        cJSON_AddItemToArray(rows, row);
        char err[160] = "";
        s_allocs = 0;
        s_fail_at = n;
        bool ok = cfg_replace(cand, CFG_CH_MIB, err, sizeof(err));
        bool hit = s_allocs >= n;   /* allocation n happened (and failed) */
        s_fail_at = -1;
        if (ok) {
            accepted++;
            expect = 1000 + n;
        } else {
            rejected++;
            cJSON_Delete(cand);
        }
        /* GET and SET through the active view, as snmp_receive() would do next */
        CHECK(read_temp() == expect);
        CHECK(set_temp(7 * n));
        expect = 7 * n;
        CHECK(read_temp() == expect);
        if (!hit) break;   /* every allocation position of a change has been failed once */
        CHECK(!ok);        /* a failed MIB build must reject the change (review H5) */
    }
    printf("test_cfg_swap: %d changes rejected under allocation failure, %d accepted\n", rejected, accepted);
    CHECK(rejected >= 3 && accepted == 1);
    CHECK(mib_instance_count() == 7);
#ifndef UNFIXED
    /* fix/all merge: robustness H2's depth check runs first in validate_root(), before the
     * MIB view is built (H5). A candidate nested 20 levels deep is refused, and the live tree
     * and view stay as they are. */
    {
        cJSON *cand = cJSON_Duplicate(cfg_root(), true);
        cJSON *node = cand;
        for (int i = 0; i < 20; i++) {
            cJSON *child = cJSON_CreateObject();
            cJSON_AddItemToObject(node, "x", child);
            node = child;
        }
        char err[160] = "";
        bool ok = cfg_replace(cand, CFG_CH_MIB, err, sizeof(err));
        CHECK(!ok);
        CHECK(strstr(err, "nested deeper") != NULL);
        if (!ok) cJSON_Delete(cand);
        CHECK(read_temp() == expect);
        CHECK(mib_instance_count() == 7);
    }
#endif
    printf("test_cfg_swap: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail ? 1 : 0;
}
