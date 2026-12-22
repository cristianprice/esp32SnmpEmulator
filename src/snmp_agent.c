/* Glue between lwIP's SNMP agent (compiled from the IDF lwIP tree) and our config. */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/api.h"
#include "lwip/udp.h"
#include "lwip/tcpip.h"
#include "lwip/netif.h"
#include "lwip/snmp.h"
#include "lwip/apps/snmp.h"
#include "lwip/apps/snmp_core.h"
#include "lwip/apps/snmpv3.h"
#include "lwip/apps/snmp_mib2.h"
#include "lwip/apps/snmp_threadsync.h"
#include "lwip/apps/snmp_snmpv2_framework.h"
#include "lwip/apps/snmp_snmpv2_usm.h"
#include "mbedtls/md.h"
#include "snmp_msg.h"
#include "snmp_agent.h"
#include "config_store.h"
#include "mib.h"
#include "ber.h"
#include "snmp_peek.h"
#include "v3_limits.h"

static const char *TAG = "snmp";

#define MAX_USERS 8

typedef struct {
    char name[V3_NAME_MAX + 1];   /* only users that fit the usmUserTable limits (review H6) */
    snmpv3_auth_algo_t auth;
    snmpv3_priv_algo_t priv;
    uint8_t auth_key[20];
    uint8_t priv_key[20];
    uint8_t fp[8];                /* SHA-1 prefix of (algorithms, passwords, engine ID) of the keys */
    bool rw;
    bool ready;                   /* keys localized; only ready users are visible to lwIP (review M2) */
} v3_user_t;

/* Users from the config (cfg lock). Localizing a key costs ~0.5 s on the C3 (1 MB of hashing),
 * so apply_users() (config listener, lock held) only keeps the keys whose fingerprint is
 * unchanged; the others are computed by the snmp task outside the lock (rekey_pending) and
 * swapped in. A user is invisible to lwIP until its keys are ready. */
static v3_user_t s_users[MAX_USERS];
static int s_nusers;
static uint32_t s_users_gen;      /* bumped by apply_users(): keys computed for an older table are dropped */
static volatile bool s_rekey;
static char s_engine_id[32];
static uint8_t s_engine_len;

typedef struct {
    char name[33];
    bool rw;
} community_t;

static community_t s_comms[CFG_MAX_COMMUNITIES];
static int s_ncomms;
/* lwIP knows one read and one write community. While a request is processed, the receive loop
 * points both at the community the pre-parse matched (v1/v2c) or at s_v3_comm (v3: lwIP only
 * copies it into the request). Outside a request both are "", which lwIP never accepts (it
 * rejects an empty community), and the request check hook refuses any frame that was not
 * bound by the receive loop, so no internal value can be matched by bytes on the wire. */
static char s_req_comm[33];
static const char s_v3_comm[] = "v3";
static u8_t s_sysdescr[129], s_sysname[65], s_syscontact[129], s_syslocation[129];
static u16_t s_sysdescr_len, s_sysname_len, s_syscontact_len, s_syslocation_len;
static u32_t s_ent_oid_buf[SNMP_MAX_OBJ_ID_LEN];
static struct snmp_obj_id s_ent_oid;
static volatile int s_port = 161;
static volatile bool s_rebind;
static bool s_req_rw;          /* set per request by the receive loop; false outside a request */
/* Security (review H1): the request lwIP may process, as chosen by the pre-parse. lwIP's parser
 * calls snmp_agent_request_check() (SNMP_MSG_REQUEST_CHECK in lwip_patched/snmp_msg.c) with the
 * version and community/user it decoded itself; anything else is dropped there.
 * Disarmed (version -1) outside snmp_receive(). */
static int s_bind_ver = -1;
static char s_bind_name[SNMP_PEEK_NAME_MAX + 1];
static uint8_t s_rx[1500];     /* pre-parse copy of the datagram (was a static in peek_request) */

static const struct snmp_mib *s_mibs[4];

/* ---------- lwIP SNMPv3 callbacks ---------- */

void snmpv3_get_engine_id(const char **id, u8_t *len) { *id = s_engine_id; *len = s_engine_len; }
err_t snmpv3_set_engine_id(const char *id, u8_t len) { return ERR_VAL; }   /* read-only via SNMP */
/* snmpEngineBoots: persisted in NVS and incremented once per boot (lesson 16, review M7), so
 * the engine time window of an authenticated v3 message never repeats after a reboot */
static u32_t s_boots = 1;
u32_t snmpv3_get_engine_boots(void) { return s_boots; }
void snmpv3_set_engine_boots(u32_t boots) { s_boots = boots; }   /* lwIP: engine time wrapped */
u32_t snmpv3_get_engine_time(void) { return (u32_t)(esp_timer_get_time() / 1000000); }
void snmpv3_reset_engine_time(void) { }

static v3_user_t *find_user(const char *name)
{
    for (int i = 0; i < s_nusers; i++) {
        if (s_users[i].ready && !strcmp(s_users[i].name, name)) return &s_users[i];
    }
    return NULL;
}

/* index-th ready user (lwIP enumerates users for usmUserTable) */
static const v3_user_t *ready_user(int index)
{
    for (int i = 0; i < s_nusers; i++) {
        if (s_users[i].ready && index-- == 0) return &s_users[i];
    }
    return NULL;
}

err_t snmpv3_get_user(const char *username, snmpv3_auth_algo_t *auth_algo, u8_t *auth_key,
                      snmpv3_priv_algo_t *priv_algo, u8_t *priv_key)
{
    const v3_user_t *u = find_user(username);
    if (!u) return ERR_VAL;
    if (auth_algo) *auth_algo = u->auth;
    if (auth_key) memcpy(auth_key, u->auth_key, sizeof(u->auth_key));
    if (priv_algo) *priv_algo = u->priv;
    if (priv_key) memcpy(priv_key, u->priv_key, sizeof(u->priv_key));
    return ERR_OK;
}

u8_t snmpv3_get_amount_of_users(void)
{
    u8_t n = 0;
    for (int i = 0; i < s_nusers; i++) n += s_users[i].ready;
    return n;
}

err_t snmpv3_get_user_storagetype(const char *username, snmpv3_user_storagetype_t *st)
{
    if (!find_user(username)) return ERR_VAL;
    *st = SNMP_V3_USER_STORAGETYPE_READONLY;
    return ERR_OK;
}

err_t snmpv3_get_username(char *username, u8_t index)
{
    const v3_user_t *u = ready_user(index);
    if (!u) return ERR_VAL;
    /* lwIP's buffer is char username[32] (snmp_snmpv2_usm.c); names are <= 31 (review H6) */
    strlcpy(username, u->name, 32);
    return ERR_OK;
}

/* ---------- lwIP transport hooks (replaces snmp_netconn.c) ---------- */

err_t snmp_sendto(void *handle, struct pbuf *p, const ip_addr_t *dst, u16_t port)
{
    struct netbuf buf;
    memset(&buf, 0, sizeof(buf));
    buf.p = p;
    return netconn_sendto((struct netconn *)handle, &buf, dst, port);
}

u8_t snmp_get_local_ip_for_dst(void *handle, const ip_addr_t *dst, ip_addr_t *result)
{
    struct netconn *conn = (struct netconn *)handle;
    struct netif *dst_if;
    const ip_addr_t *dst_ip;
    ip_route_get_local_ip(&conn->pcb.udp->local_ip, dst, dst_if, dst_ip);
    if (dst_if && dst_ip) {
        ip_addr_copy(*result, *dst_ip);
        return 1;
    }
    return 0;
}

/* ---------- config apply ---------- */

static void copy_str(u8_t *dst, u16_t *len, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n > cap - 1) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
    *len = (u16_t)n;
}

static void build_engine_id(void)
{
    const char *hex = cfg_str("agent.v3.engine_id", "");
    size_t l = strlen(hex);
    if (l >= 10) {
        for (size_t i = 0; i < l / 2; i++) {
            unsigned b;
            sscanf(hex + 2 * i, "%2x", &b);
            s_engine_id[i] = (char)b;
        }
        s_engine_len = (uint8_t)(l / 2);
        return;
    }
    /* RFC 3411 format 3 (MAC): 80 00 <enterprise> 03 <mac> */
    snmp_oid_t ent;
    uint32_t pen = 99999;
    if (oid_parse(cfg_str("agent.enterprise_oid", "1.3.6.1.4.1.99999"), &ent) && ent.len > 6) pen = ent.v[6];
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    s_engine_id[0] = (char)(0x80 | ((pen >> 24) & 0x7f));
    s_engine_id[1] = (char)(pen >> 16);
    s_engine_id[2] = (char)(pen >> 8);
    s_engine_id[3] = (char)pen;
    s_engine_id[4] = 3;
    memcpy(&s_engine_id[5], mac, 6);
    s_engine_len = 11;
}

static void localize(snmpv3_auth_algo_t algo, const char *pass, const uint8_t *eid, uint8_t elen, uint8_t *key)
{
    memset(key, 0, 20);
    if (algo == SNMP_V3_AUTH_ALGO_MD5) {
        snmpv3_password_to_key_md5((const u8_t *)pass, strlen(pass), eid, elen, key);
    } else if (algo == SNMP_V3_AUTH_ALGO_SHA) {
        snmpv3_password_to_key_sha((const u8_t *)pass, strlen(pass), eid, elen, key);
    }
}

static snmpv3_auth_algo_t auth_of(const cJSON *u)
{
    const char *a = cfg_str_of(u, "auth", "none");
    return !strcmp(a, "md5") ? SNMP_V3_AUTH_ALGO_MD5 : !strcmp(a, "sha") ? SNMP_V3_AUTH_ALGO_SHA : SNMP_V3_AUTH_ALGO_INVAL;
}

static snmpv3_priv_algo_t priv_of(const cJSON *u)
{
    const char *p = cfg_str_of(u, "priv", "none");
    return !strcmp(p, "des") ? SNMP_V3_PRIV_ALGO_DES : !strcmp(p, "aes128") ? SNMP_V3_PRIV_ALGO_AES : SNMP_V3_PRIV_ALGO_INVAL;
}

/* fingerprint of everything the localized keys depend on (SHA-1 through mbedtls_md, which
 * lwIP's USM already links, so no new code lands in IRAM) */
static void key_fp(snmpv3_auth_algo_t auth, const char *ap, snmpv3_priv_algo_t priv, const char *pp, const uint8_t *eid,
                   uint8_t elen, uint8_t fp[8])
{
    uint8_t h[20] = {0}, a = (uint8_t)auth, b = (uint8_t)priv;
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    if (mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 0) != 0 || mbedtls_md_starts(&c) != 0 ||
        mbedtls_md_update(&c, &a, 1) != 0 || mbedtls_md_update(&c, (const uint8_t *)ap, strlen(ap) + 1) != 0 ||
        mbedtls_md_update(&c, &b, 1) != 0 || mbedtls_md_update(&c, (const uint8_t *)pp, strlen(pp) + 1) != 0 ||
        mbedtls_md_update(&c, &elen, 1) != 0 || mbedtls_md_update(&c, eid, elen) != 0 || mbedtls_md_finish(&c, h) != 0) {
        memset(h, 0xff, sizeof(h));   /* matches no stored fingerprint of real keys: keys are recomputed */
        h[0] = (uint8_t)esp_timer_get_time();
    }
    mbedtls_md_free(&c);
    memcpy(fp, h, 8);
}

static const cJSON *cfg_user(const char *name)
{
    const cJSON *u;
    cJSON_ArrayForEach(u, cfg_get("agent.v3.users")) {
        if (!strcmp(cfg_str_of(u, "name", ""), name)) return u;
    }
    return NULL;
}

/* Config listener (lock held): rebuilds the user table. Keys are reused when algorithms,
 * passwords and engine ID are unchanged (review M2); everything else is left to the snmp task. */
static void apply_users(void)
{
    v3_user_t *old = malloc(sizeof(s_users));   /* previous table, to reuse its keys */
    int nold = old ? s_nusers : 0;
    if (old) memcpy(old, s_users, sizeof(s_users));
    const cJSON *u;
    int pending = 0;
    s_nusers = 0;
    s_users_gen++;
    cJSON_ArrayForEach(u, cfg_get("agent.v3.users")) {
        if (s_nusers >= MAX_USERS) break;
        const char *name = cfg_str_of(u, "name", "");
        if (!v3_user_fits(s_engine_len, name)) {
            /* never handed to lwIP: its usmUserTable walk would overflow the stack (review H6) */
            ESP_LOGW(TAG, "v3 user '%s' disabled: engine ID (%u bytes) + name must be <= %d bytes", name,
                     (unsigned)s_engine_len, V3_ENGINE_ID_NAME_MAX);
            continue;
        }
        v3_user_t *d = &s_users[s_nusers++];
        memset(d, 0, sizeof(*d));
        strlcpy(d->name, name, sizeof(d->name));
        d->auth = auth_of(u);
        d->priv = priv_of(u);
        d->rw = !strcmp(cfg_str_of(u, "access", "ro"), "rw");
        key_fp(d->auth, cfg_str_of(u, "auth_pass", ""), d->priv, cfg_str_of(u, "priv_pass", ""),
               (const uint8_t *)s_engine_id, s_engine_len, d->fp);
        d->ready = d->auth == SNMP_V3_AUTH_ALGO_INVAL;   /* noAuthNoPriv: no keys */
        for (int k = 0; k < nold && !d->ready; k++) {
            if (old[k].ready && !memcmp(old[k].fp, d->fp, sizeof(d->fp))) {
                memcpy(d->auth_key, old[k].auth_key, sizeof(d->auth_key));
                memcpy(d->priv_key, old[k].priv_key, sizeof(d->priv_key));
                d->ready = true;
            }
        }
        pending += !d->ready;
    }
    if (old) {
        memset(old, 0, sizeof(s_users));
        free(old);
    }
    memset(&s_users[s_nusers], 0, sizeof(s_users) - (size_t)s_nusers * sizeof(s_users[0]));
    if (pending) s_rekey = true;
    ESP_LOGI(TAG, "%d v3 user(s), %d to (re)localize", s_nusers, pending);
}

/* snmp task, outside the config lock (review M2): localizes the keys of users that are not
 * ready, one user at a time, and swaps them in if the user table has not been rebuilt
 * meanwhile. SNMP requests wait meanwhile; MCP, HTTP and the UI do not (no lock held). */
static void rekey_pending(void)
{
    s_rekey = false;
    int64_t t0 = esp_timer_get_time();
    int done = 0;
    for (;;) {
        cfg_lock();
        int i = 0;
        while (i < s_nusers && s_users[i].ready) i++;
        if (i == s_nusers) {
            cfg_unlock();
            break;
        }
        uint32_t gen = s_users_gen;
        char name[V3_NAME_MAX + 1];
        uint8_t eid[sizeof(s_engine_id)], elen = s_engine_len;
        snmpv3_auth_algo_t auth = s_users[i].auth;
        snmpv3_priv_algo_t priv = s_users[i].priv;
        strlcpy(name, s_users[i].name, sizeof(name));
        memcpy(eid, s_engine_id, elen);
        const cJSON *cu = cfg_user(name);
        char *ap = strdup(cu ? cfg_str_of(cu, "auth_pass", "") : "");
        char *pp = strdup(cu ? cfg_str_of(cu, "priv_pass", "") : "");
        cfg_unlock();
        if (!ap || !pp) {
            free(ap);
            free(pp);
            s_rekey = true;   /* out of memory: retry on the next loop */
            return;
        }
        uint8_t ak[20], pk[20] = {0}, fp[8];
        key_fp(auth, ap, priv, pp, eid, elen, fp);
        /* same priority as httpd: FreeRTOS time slicing keeps MCP and HTTP running meanwhile
         * (vTaskPrioritySet() would add ~0.5 KB of IRAM code on the C3) */
        localize(auth, ap, eid, elen, ak);
        if (priv != SNMP_V3_PRIV_ALGO_INVAL) localize(auth, pp, eid, elen, pk);
        memset(ap, 0, strlen(ap));
        memset(pp, 0, strlen(pp));
        free(ap);
        free(pp);
        cfg_lock();
        if (gen == s_users_gen && !s_users[i].ready && !strcmp(s_users[i].name, name)) {
            memcpy(s_users[i].auth_key, ak, sizeof(ak));
            memcpy(s_users[i].priv_key, pk, sizeof(pk));
            memcpy(s_users[i].fp, fp, sizeof(fp));
            s_users[i].ready = true;
            done++;
        }
        cfg_unlock();
        memset(ak, 0, sizeof(ak));
        memset(pk, 0, sizeof(pk));
        vTaskDelay(1);   /* let IDLE run between keys (task watchdog on the single-core C3) */
    }
    if (done) ESP_LOGI(TAG, "%d v3 user(s) keyed in %d ms (outside the config lock)", done,
                       (int)((esp_timer_get_time() - t0) / 1000));
}

static bool version_allowed(const char *v)
{
    const cJSON *vers = cfg_get("agent.allow_versions");
    if (!vers) return true;
    const cJSON *i;
    cJSON_ArrayForEach(i, vers) {
        if (cJSON_IsString(i) && !strcmp(i->valuestring, v)) return true;
    }
    return false;
}

static void add_community(const char *name, bool rw)
{
    if (!name || !*name || s_ncomms >= CFG_MAX_COMMUNITIES) return;
    strlcpy(s_comms[s_ncomms].name, name, sizeof(s_comms[0].name));
    s_comms[s_ncomms++].rw = rw;
}

static void load_communities(void)
{
    const cJSON *c = cfg_get("agent.communities");
    s_ncomms = 0;
    if (cJSON_IsArray(c)) {
        const cJSON *i;
        cJSON_ArrayForEach(i, c) add_community(cfg_str_of(i, "name", ""), !strcmp(cfg_str_of(i, "access", "ro"), "rw"));
    } else if (cJSON_IsObject(c)) {
        add_community(cfg_str_of(c, "read", "public"), false);
        add_community(cfg_str_of(c, "write", ""), true);
    } else {
        add_community("public", false);
        add_community("private", true);
    }
}

static const community_t *find_community(const uint8_t *s, size_t len)
{
    for (int i = 0; i < s_ncomms; i++) {
        if (strlen(s_comms[i].name) == len && !memcmp(s_comms[i].name, s, len)) return &s_comms[i];
    }
    return NULL;
}

static void apply_config(unsigned changes)
{
    if (changes == CFG_CH_VALUES) return;
    cfg_lock();
    if (changes & (CFG_CH_AGENT | CFG_CH_DEVICE)) {
        load_communities();
        snmp_v1_enable(version_allowed("v1"));
        snmp_v2c_enable(version_allowed("v2c"));
        snmp_v3_enable(version_allowed("v3"));
        int port = cfg_int("agent.port", 161);
        if (port != s_port) { s_port = port; s_rebind = true; }

        copy_str(s_sysdescr, &s_sysdescr_len, sizeof(s_sysdescr), cfg_str("device.descr", "ESP32-C3 SNMP simulator"));
        copy_str(s_sysname, &s_sysname_len, sizeof(s_sysname), cfg_str("device.name", "snmpsim"));
        copy_str(s_syscontact, &s_syscontact_len, sizeof(s_syscontact), cfg_str("device.contact", ""));
        copy_str(s_syslocation, &s_syslocation_len, sizeof(s_syslocation), cfg_str("device.location", ""));
        snmp_oid_t ent;
        if (!oid_parse(cfg_str("agent.enterprise_oid", "1.3.6.1.4.1.99999"), &ent)) oid_parse("1.3.6.1.4.1.99999", &ent);
        memcpy(s_ent_oid_buf, ent.v, ent.len * 4u);
        s_ent_oid.len = ent.len;
        memcpy(s_ent_oid.id, ent.v, ent.len * 4u);
        snmp_set_device_enterprise_oid(&s_ent_oid);
    }
    if (changes & (CFG_CH_AGENT | CFG_CH_V3)) {
        build_engine_id();
        apply_users();
    }
    cfg_unlock();
}

/* ---------- request loop ---------- */

u8_t snmp_agent_request_check(u8_t version, const char *name);   /* SNMP_MSG_REQUEST_CHECK */

u8_t snmp_agent_request_check(u8_t version, const char *name)
{
    if (s_bind_ver >= 0 && version == s_bind_ver && name && !strcmp(name, s_bind_name)) return 1;
    ESP_LOGD(TAG, "dropped a request that lwIP and the pre-parse read differently");
    return 0;
}

static bool version_enabled(int ver)
{
    return ver == SNMP_PEEK_V1 ? snmp_v1_enabled() : ver == SNMP_PEEK_V2C ? snmp_v2c_enabled() : snmp_v3_enabled();
}

/* Fail closed (review H1): a packet reaches lwIP only when the strict pre-parse accepts it and,
 * for v1/v2c, its community is configured. The write right comes from that community, or for
 * v3 from the user lwIP authenticates: the request check hook makes lwIP drop the frame unless
 * it decodes the same version and community/user name as the pre-parse. v3 frames with an
 * unknown or empty user still go to lwIP (discovery, unknownUserName reports), read-only. */
static void handle_request(struct netconn *conn, struct netbuf *nb)
{
    struct pbuf *p = nb->p;
    snmp_peek_t pk;
    bool fits = p && p->tot_len <= sizeof(s_rx);
    if (!fits || !snmp_peek(s_rx, pbuf_copy_partial(p, s_rx, sizeof(s_rx), 0), &pk)) {
        snmp_stats.inpkts++;
        if (fits && pk.ver == SNMP_PEEK_BAD_VERSION) snmp_stats.inbadversions++;
        else snmp_stats.inasnparseerrs++;
        return;
    }
    if (!version_enabled(pk.ver)) {
        snmp_stats.inpkts++;
        snmp_stats.inbadversions++;
        return;
    }
    if (pk.ver != SNMP_PEEK_V3) {
        const community_t *c = find_community((const uint8_t *)pk.name, strlen(pk.name));
        if (!c) {
            snmp_stats.inpkts++;
            snmp_stats.inbadcommunitynames++;
            return;
        }
        strlcpy(s_req_comm, c->name, sizeof(s_req_comm));
        /* lwIP drops SETs from a non-write community without a reply, so let every known
         * community through and refuse writes in the MIB set_test (s_req_rw) instead */
        snmp_set_community(s_req_comm);
        snmp_set_community_write(s_req_comm);
        s_req_rw = c->rw;
    } else {
        /* v3: lwIP copies the read community into the request and checks it against the write
         * community for SETs, so make both equal; per-user ro/rw is enforced in the MIB set_test
         * for the user lwIP authenticates (bound below) */
        snmp_set_community(s_v3_comm);
        snmp_set_community_write(s_v3_comm);
        const v3_user_t *u = pk.name[0] ? find_user(pk.name) : NULL;
        s_req_rw = u && u->rw;
    }
    s_bind_ver = pk.ver;
    strlcpy(s_bind_name, pk.name, sizeof(s_bind_name));
    snmp_receive(conn, p, &nb->addr, nb->port);
    s_bind_ver = -1;
    s_bind_name[0] = 0;
    s_req_rw = false;
    snmp_set_community("");
    snmp_set_community_write("");
}

bool snmp_agent_request_can_write(void) { return s_req_rw; }

static struct netconn *open_conn(int port)
{
    struct netconn *c = netconn_new(NETCONN_UDP);
    if (!c) return NULL;
    if (netconn_bind(c, IP4_ADDR_ANY, (u16_t)port) != ERR_OK) {
        netconn_delete(c);
        return NULL;
    }
    netconn_set_recvtimeout(c, 1000);
    return c;
}

static void snmp_task(void *arg)
{
    struct netconn *conn = NULL;
    for (;;) {
        if (!conn || s_rebind) {
            if (conn) netconn_delete(conn);
            s_rebind = false;
            conn = open_conn(s_port);
            if (!conn) {
                ESP_LOGE(TAG, "cannot bind UDP %d", s_port);
                vTaskDelay(pdMS_TO_TICKS(2000));
                continue;
            }
            snmp_traps_handle = conn;
            ESP_LOGI(TAG, "agent listening on UDP %d (snmpEngineBoots %u)", s_port, (unsigned)s_boots);
        }
        if (s_rekey) rekey_pending();
        struct netbuf *buf = NULL;
        if (netconn_recv(conn, &buf) == ERR_OK) {
            cfg_lock();
            handle_request(conn, buf);
            cfg_unlock();
            netbuf_delete(buf);
        }
    }
}

/* One NVS write per boot, from snmp_agent_start() on the app_main task (internal-RAM stack,
 * lesson 11). RFC 3414: the counter stops at 2147483647. If NVS fails, boots stays 1 as before. */
static void boots_init(void)
{
    nvs_handle_t h;
    uint32_t b = 0;
    esp_err_t e = nvs_open("snmp", NVS_READWRITE, &h);
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "snmpEngineBoots not persisted (nvs_open: %s)", esp_err_to_name(e));
        return;
    }
    e = nvs_get_u32(h, "boots", &b);
    if (e != ESP_OK && e != ESP_ERR_NVS_NOT_FOUND) b = 0;
    if (b < 0x7FFFFFFFu) b++;
    e = nvs_set_u32(h, "boots", b);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    if (e != ESP_OK) ESP_LOGW(TAG, "snmpEngineBoots %u not saved: %s", (unsigned)b, esp_err_to_name(e));
    s_boots = b;
}

void snmp_agent_start(void)
{
    boots_init();
    s_port = cfg_int("agent.port", 161);
    snmp_threadsync_init(&snmp_mib2_lwip_locks, snmp_mib2_lwip_synchronizer);
    snmp_mib2_set_sysdescr(s_sysdescr, &s_sysdescr_len);
    snmp_mib2_set_sysname_readonly(s_sysname, &s_sysname_len);
    snmp_mib2_set_syscontact_readonly(s_syscontact, &s_syscontact_len);
    snmp_mib2_set_syslocation_readonly(s_syslocation, &s_syslocation_len);
    snmp_set_community("");
    snmp_set_community_write("");
    snmp_set_auth_traps_enabled(0);                 /* traps only via MCP send_trap */
    s_ent_oid.len = 0;
    apply_config(CFG_CH_ALL);
    cfg_add_listener(apply_config);

    s_mibs[0] = mib_mib2();
    s_mibs[1] = &snmpframeworkmib;
    s_mibs[2] = &snmpusmmib;
    s_mibs[3] = mib_enterprise();
    snmp_set_mibs(s_mibs, 4);
    xTaskCreate(snmp_task, "snmp", 6144, NULL, 5, NULL);
}

void snmp_agent_engine_id(uint8_t *buf, uint8_t *len)
{
    cfg_lock();
    memcpy(buf, s_engine_id, s_engine_len);
    *len = s_engine_len;
    cfg_unlock();
}

uint32_t snmp_agent_engine_boots(void) { return snmpv3_get_engine_boots(); }
uint32_t snmp_agent_engine_time(void) { return snmpv3_get_engine_time(); }
void snmp_agent_count_trap(void) { snmp_stats.outtraps++; }

cJSON *snmp_agent_stats_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "in_pkts", snmp_stats.inpkts);
    cJSON_AddNumberToObject(o, "out_pkts", snmp_stats.outpkts);
    cJSON_AddNumberToObject(o, "in_get", snmp_stats.ingetrequests);
    cJSON_AddNumberToObject(o, "in_getnext", snmp_stats.ingetnexts);
    cJSON_AddNumberToObject(o, "in_set", snmp_stats.insetrequests);
    cJSON_AddNumberToObject(o, "bad_versions", snmp_stats.inbadversions);
    cJSON_AddNumberToObject(o, "bad_community", snmp_stats.inbadcommunitynames);
    cJSON_AddNumberToObject(o, "asn_parse_errs", snmp_stats.inasnparseerrs);
    cJSON_AddNumberToObject(o, "out_traps", snmp_stats.outtraps);
    cJSON_AddNumberToObject(o, "usm_unknown_users", snmp_stats.unknownusernames);
    cJSON_AddNumberToObject(o, "usm_wrong_digests", snmp_stats.wrongdigests);
    cJSON_AddNumberToObject(o, "usm_not_in_time", snmp_stats.notintimewindows);
    cJSON_AddNumberToObject(o, "usm_decrypt_errs", snmp_stats.decryptionerrors);
    return o;
}

static void netif_init_cb(void *arg)
{
    struct netif *n;
    NETIF_FOREACH(n) {
        if (n->name[0] == 'l' && n->name[1] == 'o') {
            n->link_type = snmp_ifType_softwareLoopback;
        } else {
            n->link_type = snmp_ifType_ethernet_csmacd;
            n->link_speed = 54000000;
        }
    }
}

void snmp_agent_netif_init(void)
{
    tcpip_callback(netif_init_cb, NULL);
}
