#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "trap_sender.h"
#include "ber.h"
#include "usm.h"
#include "mib.h"
#include "mib_value.h"
#include "config_store.h"
#include "snmp_agent.h"
#include "events.h"
#include "net.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mdns.h"
#include "mbedtls/platform_util.h"

static const char *TAG = "trap";

#define MAX_RECEIVERS    50
#define RATE_PER_SEC     10
#define MAX_EXTRA_VB     (SNMP_MAX_VB - 2)
#define ENGINE_CACHE_N   4
#define MSG_MAX_SIZE     1472

typedef struct {
    snmp_oid_t oid;
    uint8_t type;
    uint16_t len;
    uint8_t buf[MIBV_MAX_LEN];
} vb_t;

typedef struct {
    snmp_oid_t trap_oid;
    snmp_oid_t enterprise;      /* v1 */
    int generic, specific;      /* v1 */
    uint32_t uptime;            /* sysUpTime.0 at call time */
    vb_t *vb;
    int nvb;
} trap_t;

typedef struct {
    char user[33];
    int auth, priv;
    char auth_pass[65], priv_pass[65];
} v3cred_t;

/* cleanup handlers: wipe passwords and localized keys on every return from send_one() */
static void wipe_cred(v3cred_t *c) { mbedtls_platform_zeroize(c, sizeof(*c)); }
static void wipe_key(uint8_t (*k)[20]) { mbedtls_platform_zeroize(*k, sizeof(*k)); }

typedef struct {
    bool used;
    uint32_t ip;
    uint16_t port;
    uint8_t eid[32];
    uint8_t elen;
    uint32_t boots, etime;
    int64_t at_us;
} engine_t;

static engine_t s_engines[ENGINE_CACHE_N];
static SemaphoreHandle_t s_send_lock;     /* one send_trap call at a time; created by trap_sender_init() */
static uint32_t s_sent, s_acked, s_failed, s_paced;
static int64_t s_bucket_us;               /* token bucket: time at which the bucket is empty */

static const struct { const char *name; uint32_t last; } s_std[] = {
    {"coldStart", 1}, {"warmStart", 2}, {"linkDown", 3}, {"linkUp", 4}, {"authenticationFailure", 5},
};
static const uint32_t SNMP_TRAPS[] = {1, 3, 6, 1, 6, 3, 1, 1, 5};
static const uint32_t SYSUPTIME0[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};
static const uint32_t TRAPOID0[] = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};

/* ---------- helpers ---------- */

static void oid_set(snmp_oid_t *o, const uint32_t *v, int n)
{
    memcpy(o->v, v, n * 4u);
    o->len = (uint8_t)n;
}

static const char *jstr(const cJSON *o, const char *k, const char *def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(j) ? j->valuestring : def;
}

static int jint(const cJSON *o, const char *k, int def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsNumber(j) ? j->valueint : def;
}

static void put_raw_val(ber_w_t *w, uint8_t type, const uint8_t *buf, uint16_t len)
{
    switch (type) {
    case ASN_INTEGER: { int32_t v = 0; memcpy(&v, buf, len < 4 ? len : 4); ber_put_int(w, type, v); break; }
    case ASN_COUNTER32: case ASN_GAUGE32: case ASN_TIMETICKS: {
        uint32_t v = 0; memcpy(&v, buf, len < 4 ? len : 4); ber_put_uint(w, type, v); break;
    }
    case ASN_COUNTER64: { uint64_t v = 0; memcpy(&v, buf, len < 8 ? len : 8); ber_put_uint(w, type, v); break; }
    case ASN_OID: {
        snmp_oid_t o = {0};
        o.len = (uint8_t)(len / 4 > SNMP_MAX_OID_LEN ? SNMP_MAX_OID_LEN : len / 4);
        memcpy(o.v, buf, o.len * 4u);
        ber_put_oid(w, &o);
        break;
    }
    default: ber_put_str(w, type, buf, len); break;
    }
}

static void put_varbinds(ber_w_t *w, const trap_t *t, bool v2_header)
{
    size_t vbl = ber_seq_begin(w, ASN_SEQUENCE);
    if (v2_header) {
        snmp_oid_t o;
        size_t m = ber_seq_begin(w, ASN_SEQUENCE);
        oid_set(&o, SYSUPTIME0, 9);
        ber_put_oid(w, &o);
        ber_put_uint(w, ASN_TIMETICKS, t->uptime);
        ber_seq_end(w, m);
        m = ber_seq_begin(w, ASN_SEQUENCE);
        oid_set(&o, TRAPOID0, 11);
        ber_put_oid(w, &o);
        ber_put_oid(w, &t->trap_oid);
        ber_seq_end(w, m);
    }
    for (int i = 0; i < t->nvb; i++) {
        size_t m = ber_seq_begin(w, ASN_SEQUENCE);
        ber_put_oid(w, &t->vb[i].oid);
        put_raw_val(w, t->vb[i].type, t->vb[i].buf, t->vb[i].len);
        ber_seq_end(w, m);
    }
    ber_seq_end(w, vbl);
}

/* SNMPv2 Trap / Inform / Get (empty, for discovery) PDU */
static void put_v2_pdu(ber_w_t *w, uint8_t tag, int32_t reqid, const trap_t *t)
{
    size_t m = ber_seq_begin(w, tag);
    ber_put_int(w, ASN_INTEGER, reqid);
    ber_put_int(w, ASN_INTEGER, 0);
    ber_put_int(w, ASN_INTEGER, 0);
    if (t) {
        put_varbinds(w, t, true);
    } else {
        size_t e = ber_seq_begin(w, ASN_SEQUENCE);
        ber_seq_end(w, e);
    }
    ber_seq_end(w, m);
}

static void put_v1_pdu(ber_w_t *w, const trap_t *t, uint32_t agent_ip)
{
    size_t m = ber_seq_begin(w, PDU_TRAPV1);
    ber_put_oid(w, &t->enterprise);
    ber_put_str(w, ASN_IPADDR, &agent_ip, 4);
    ber_put_int(w, ASN_INTEGER, t->generic);
    ber_put_int(w, ASN_INTEGER, t->specific);
    ber_put_uint(w, ASN_TIMETICKS, t->uptime);
    put_varbinds(w, t, false);
    ber_seq_end(w, m);
}

static size_t build_community_msg(uint8_t *buf, size_t cap, int version, const char *community,
                                  const trap_t *t, uint8_t tag, int32_t reqid, uint32_t agent_ip)
{
    ber_w_t w;
    ber_w_init(&w, buf, cap);
    size_t m = ber_seq_begin(&w, ASN_SEQUENCE);
    ber_put_int(&w, ASN_INTEGER, version == SNMP_V1 ? 0 : 1);
    ber_put_str(&w, ASN_OCTET_STR, community, strlen(community));
    if (version == SNMP_V1) put_v1_pdu(&w, t, agent_ip);
    else put_v2_pdu(&w, tag, reqid, t);
    ber_seq_end(&w, m);
    return w.overflow ? 0 : w.pos;
}

/* SNMPv3 message around an encoded PDU. keys may be NULL for noAuthNoPriv. */
static size_t build_v3_msg(uint8_t *buf, size_t cap, int32_t msgid, bool reportable,
                           const uint8_t *eid, uint8_t elen, uint32_t boots, uint32_t etime,
                           const char *user, int auth, int priv, const uint8_t *akey, const uint8_t *pkey,
                           const uint8_t *pdu, size_t pdu_len)
{
    uint8_t *scoped = malloc(pdu_len + 64 + 8);
    uint8_t *enc = priv ? malloc(pdu_len + 64 + 8) : NULL;
    if (!scoped || (priv && !enc)) { free(scoped); free(enc); return 0; }

    ber_w_t s;
    ber_w_init(&s, scoped, pdu_len + 64);
    size_t sm = ber_seq_begin(&s, ASN_SEQUENCE);
    ber_put_str(&s, ASN_OCTET_STR, eid, elen);    /* contextEngineID */
    ber_put_str(&s, ASN_OCTET_STR, "", 0);        /* contextName */
    ber_put_raw(&s, pdu, pdu_len);
    ber_seq_end(&s, sm);

    uint8_t salt[USM_SALT_LEN];
    size_t enc_len = 0;
    if (priv && !usm_encrypt(priv, pkey, boots, etime, scoped, s.pos, enc, &enc_len, salt)) {
        free(scoped); free(enc); return 0;
    }

    uint8_t flags = (auth ? 1 : 0) | (priv ? 2 : 0) | (reportable ? 4 : 0);
    ber_w_t w;
    ber_w_init(&w, buf, cap);
    size_t m = ber_seq_begin(&w, ASN_SEQUENCE);
    ber_put_int(&w, ASN_INTEGER, 3);
    size_t g = ber_seq_begin(&w, ASN_SEQUENCE);
    ber_put_int(&w, ASN_INTEGER, msgid);
    ber_put_int(&w, ASN_INTEGER, MSG_MAX_SIZE);
    ber_put_str(&w, ASN_OCTET_STR, &flags, 1);
    ber_put_int(&w, ASN_INTEGER, 3);               /* USM */
    ber_seq_end(&w, g);
    size_t sp = ber_seq_begin(&w, ASN_OCTET_STR);
    size_t sps = ber_seq_begin(&w, ASN_SEQUENCE);
    ber_put_str(&w, ASN_OCTET_STR, eid, elen);
    ber_put_int(&w, ASN_INTEGER, boots);
    ber_put_int(&w, ASN_INTEGER, etime);
    ber_put_str(&w, ASN_OCTET_STR, user, strlen(user));
    static const uint8_t zeros[USM_AUTH_PARAM_LEN] = {0};
    ber_put_tl(&w, ASN_OCTET_STR, auth ? USM_AUTH_PARAM_LEN : 0);
    size_t auth_pos = w.pos;
    if (auth) ber_put_raw(&w, zeros, USM_AUTH_PARAM_LEN);
    ber_put_str(&w, ASN_OCTET_STR, salt, priv ? USM_SALT_LEN : 0);
    ber_seq_end(&w, sps);
    ber_seq_end(&w, sp);
    if (priv) ber_put_str(&w, ASN_OCTET_STR, enc, enc_len);
    else ber_put_raw(&w, scoped, s.pos);
    ber_seq_end(&w, m);
    free(scoped);
    free(enc);
    if (w.overflow || s.overflow) return 0;
    if (auth && !usm_hmac96(auth, akey, buf, w.pos, buf + auth_pos)) {
        memset(buf, 0, w.pos);   /* never send a frame without a valid digest */
        return 0;
    }
    return w.pos;
}

/* ---------- reply parsing ---------- */

typedef struct {
    int32_t msgid;              /* v3 */
    uint8_t flags;
    uint8_t eid[32];
    uint8_t elen;
    uint32_t boots, etime;
    uint8_t pdu_tag;            /* 0 if encrypted */
    int32_t reqid;
    snmp_oid_t first_oid;       /* first varbind (report counter) */
} reply_t;

static bool parse_pdu(ber_r_t *r, reply_t *out)
{
    uint8_t tag;
    size_t len;
    if (!ber_read_tl(r, &tag, &len)) return false;
    ber_r_t p = { r->p, r->p + len };
    int64_t reqid, es, ei;
    if (!ber_get_int(&p, &reqid) || !ber_get_int(&p, &es) || !ber_get_int(&p, &ei)) return false;
    out->pdu_tag = tag;
    out->reqid = (int32_t)reqid;
    ber_r_t vbl, vb;
    out->first_oid.len = 0;
    if (ber_enter(&p, ASN_SEQUENCE, &vbl) && ber_enter(&vbl, ASN_SEQUENCE, &vb)) ber_get_oid(&vb, &out->first_oid);
    return true;
}

static bool parse_reply(const uint8_t *buf, size_t len, int *version, reply_t *out)
{
    memset(out, 0, sizeof(*out));
    ber_r_t r, msg;
    ber_r_init(&r, buf, len);
    int64_t ver;
    if (!ber_enter(&r, ASN_SEQUENCE, &msg) || !ber_get_int(&msg, &ver)) return false;
    *version = (int)ver;
    if (ver != 3) {
        const uint8_t *c;
        size_t cl;
        return ber_get_str(&msg, ASN_OCTET_STR, &c, &cl) && parse_pdu(&msg, out);
    }
    ber_r_t g, spr, sp;
    int64_t msgid, maxsz, model;
    const uint8_t *s;
    size_t sl;
    if (!ber_enter(&msg, ASN_SEQUENCE, &g) || !ber_get_int(&g, &msgid) || !ber_get_int(&g, &maxsz) ||
        !ber_get_str(&g, ASN_OCTET_STR, &s, &sl) || sl != 1 || !ber_get_int(&g, &model))
        return false;
    out->msgid = (int32_t)msgid;
    out->flags = s[0];
    if (!ber_get_str(&msg, ASN_OCTET_STR, &s, &sl)) return false;
    ber_r_init(&spr, s, sl);
    int64_t boots, etime;
    if (!ber_enter(&spr, ASN_SEQUENCE, &sp) || !ber_get_str(&sp, ASN_OCTET_STR, &s, &sl) || sl > 32 ||
        !ber_get_int(&sp, &boots) || !ber_get_int(&sp, &etime))
        return false;
    memcpy(out->eid, s, sl);
    out->elen = (uint8_t)sl;
    out->boots = (uint32_t)boots;
    out->etime = (uint32_t)etime;
    if (out->flags & 2) return true;   /* encrypted: only reports are plaintext, so this is a response */
    ber_r_t sc;
    if (!ber_enter(&msg, ASN_SEQUENCE, &sc) || !ber_get_str(&sc, ASN_OCTET_STR, &s, &sl) ||
        !ber_get_str(&sc, ASN_OCTET_STR, &s, &sl))
        return false;
    return parse_pdu(&sc, out);
}

static const char *report_name(const snmp_oid_t *o)
{
    static const char *names[] = {"?", "unsupportedSecLevel", "notInTimeWindow", "unknownUserName",
                                  "unknownEngineID", "wrongDigest", "decryptionError"};
    static const uint32_t usm_stats[] = {1, 3, 6, 1, 6, 3, 15, 1, 1};
    if (o->len >= 10 && !memcmp(o->v, usm_stats, sizeof(usm_stats)) && o->v[9] >= 1 && o->v[9] <= 6)
        return names[o->v[9]];
    return "report";
}

/* ---------- transport ---------- */

static bool resolve_host(const char *host, uint32_t *ip, char *err, size_t n)
{
    struct in_addr a;
    if (inet_aton(host, &a)) { *ip = a.s_addr; return true; }
    size_t l = strlen(host);
    if (l > 6 && !strcasecmp(host + l - 6, ".local")) {
        char name[64];
        snprintf(name, sizeof(name), "%.*s", (int)(l - 6), host);
        esp_ip4_addr_t addr;
        if (mdns_query_a(name, 2000, &addr) == ESP_OK) { *ip = addr.addr; return true; }
        snprintf(err, n, "cannot resolve %s via mDNS", host);
        return false;
    }
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *res = NULL;
    if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
        *ip = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
        freeaddrinfo(res);
        return true;
    }
    snprintf(err, n, "cannot resolve host %s", host);
    return false;
}

static void rate_pace(void)
{
    const int64_t step = 1000000 / RATE_PER_SEC;
    int64_t now = esp_timer_get_time();
    if (s_bucket_us < now - step * RATE_PER_SEC) s_bucket_us = now - step * RATE_PER_SEC;
    s_bucket_us += step;
    if (s_bucket_us > now) {
        s_paced++;
        vTaskDelay(pdMS_TO_TICKS((s_bucket_us - now) / 1000 + 1));
    }
}

static bool send_to(int sock, uint32_t ip, uint16_t port, const uint8_t *buf, size_t len)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip };
    return sendto(sock, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) == (int)len;
}

/* Wait for a reply from ip:port; match() decides whether it's ours. Returns false on timeout. */
static bool wait_reply(int sock, uint32_t ip, uint16_t port, int timeout_ms, uint8_t *buf, size_t cap,
                       bool (*match)(const reply_t *, int, const void *), const void *ctx, reply_t *out)
{
    int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    for (;;) {
        int64_t left = deadline - esp_timer_get_time();
        if (left <= 0) return false;
        /* lwIP works in whole ms and treats 0 as "block forever", so round up */
        int64_t ms = (left + 999) / 1000;
        struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int r = recvfrom(sock, buf, cap, 0, (struct sockaddr *)&from, &fl);
        if (r <= 0) continue;
        if (from.sin_addr.s_addr != ip || from.sin_port != htons(port)) continue;
        int ver;
        if (parse_reply(buf, r, &ver, out) && match(out, ver, ctx)) return true;
    }
}

static bool match_reqid(const reply_t *r, int ver, const void *ctx)
{
    return ver != 3 && r->pdu_tag == PDU_RESPONSE && r->reqid == *(const int32_t *)ctx;
}

static bool match_msgid(const reply_t *r, int ver, const void *ctx)
{
    return ver == 3 && r->msgid == *(const int32_t *)ctx;
}

static int32_t rand_id(void) { return (int32_t)(esp_random() & 0x7FFFFFFF); }

/* ---------- v3 ---------- */

static engine_t *engine_find(uint32_t ip, uint16_t port)
{
    for (int i = 0; i < ENGINE_CACHE_N; i++) {
        if (s_engines[i].used && s_engines[i].ip == ip && s_engines[i].port == port) return &s_engines[i];
    }
    return NULL;
}

static engine_t *engine_store(uint32_t ip, uint16_t port, const reply_t *r)
{
    engine_t *e = engine_find(ip, port);
    if (!e) {
        e = &s_engines[0];
        for (int i = 0; i < ENGINE_CACHE_N; i++) {
            if (!s_engines[i].used) { e = &s_engines[i]; break; }
            if (s_engines[i].at_us < e->at_us) e = &s_engines[i];
        }
    }
    e->used = true;
    e->ip = ip;
    e->port = port;
    memcpy(e->eid, r->eid, r->elen);
    e->elen = r->elen;
    e->boots = r->boots;
    e->etime = r->etime;
    e->at_us = esp_timer_get_time();
    return e;
}

static uint32_t engine_time_now(const engine_t *e)
{
    return e->etime + (uint32_t)((esp_timer_get_time() - e->at_us) / 1000000);
}

/* Fill credentials from inline fields or the named config user. */
static bool get_cred(const cJSON *rcv, v3cred_t *c, char *err, size_t n)
{
    memset(c, 0, sizeof(*c));
    const char *user = jstr(rcv, "user", NULL);
    if (!user || !*user) { snprintf(err, n, "v3 receiver needs 'user'"); return false; }
    strlcpy(c->user, user, sizeof(c->user));

    const char *auth = jstr(rcv, "auth", NULL), *priv = jstr(rcv, "priv", NULL);
    const char *ap = jstr(rcv, "auth_pass", NULL), *pp = jstr(rcv, "priv_pass", NULL);
    if (!auth && !ap) {
        /* use the agent's configured v3 user */
        bool found = false;
        cfg_lock();
        const cJSON *u;
        cJSON_ArrayForEach(u, cfg_get("agent.v3.users")) {
            if (!strcmp(cfg_str_of(u, "name", ""), user)) {
                c->auth = usm_auth_from_name(cfg_str_of(u, "auth", "none"));
                c->priv = usm_priv_from_name(cfg_str_of(u, "priv", "none"));
                strlcpy(c->auth_pass, cfg_str_of(u, "auth_pass", ""), sizeof(c->auth_pass));
                strlcpy(c->priv_pass, cfg_str_of(u, "priv_pass", ""), sizeof(c->priv_pass));
                found = true;
                break;
            }
        }
        cfg_unlock();
        if (!found) {
            snprintf(err, n, "v3 user '%s' is not configured; give auth/auth_pass (and priv/priv_pass) inline", user);
            return false;
        }
    } else {
        c->auth = usm_auth_from_name(auth ? auth : "sha");
        c->priv = usm_priv_from_name(priv ? priv : (pp ? "aes" : "none"));
        if (c->auth < 0 || c->priv < 0) { snprintf(err, n, "auth must be md5|sha|none, priv des|aes|none"); return false; }
        strlcpy(c->auth_pass, ap ? ap : "", sizeof(c->auth_pass));
        strlcpy(c->priv_pass, pp ? pp : "", sizeof(c->priv_pass));
    }
    if (c->auth == USM_AUTH_NONE) c->priv = USM_PRIV_NONE;

    const char *lvl = jstr(rcv, "security_level", NULL);
    if (lvl) {
        if (!strcasecmp(lvl, "noAuthNoPriv")) { c->auth = USM_AUTH_NONE; c->priv = USM_PRIV_NONE; }
        else if (!strcasecmp(lvl, "authNoPriv")) {
            if (!c->auth) { snprintf(err, n, "user '%s' has no auth for authNoPriv", user); return false; }
            c->priv = USM_PRIV_NONE;
        } else if (!strcasecmp(lvl, "authPriv")) {
            if (!c->auth || !c->priv) { snprintf(err, n, "user '%s' lacks auth/priv for authPriv", user); return false; }
        } else { snprintf(err, n, "security_level must be noAuthNoPriv|authNoPriv|authPriv"); return false; }
    }
    if ((c->auth && strlen(c->auth_pass) < 8) || (c->priv && strlen(c->priv_pass) < 8)) {
        snprintf(err, n, "v3 passwords must be at least 8 characters");
        return false;
    }
    return true;
}

static const char *level_name(const v3cred_t *c)
{
    return c->priv ? "authPriv" : c->auth ? "authNoPriv" : "noAuthNoPriv";
}

/* ---------- argument parsing ---------- */

static bool parse_trap(const cJSON *args, trap_t *t, char *err, size_t n)
{
    const char *oid = jstr(args, "oid", NULL);
    if (!oid) oid = jstr(args, "standard", NULL);
    if (!oid) { snprintf(err, n, "'oid' (trap OID or coldStart|warmStart|linkDown|linkUp|authenticationFailure) required"); return false; }
    int std = 0;
    for (size_t i = 0; i < sizeof(s_std) / sizeof(s_std[0]); i++) {
        if (!strcasecmp(oid, s_std[i].name)) std = s_std[i].last;
    }
    if (std) {
        oid_set(&t->trap_oid, SNMP_TRAPS, 9);
        oid_append(&t->trap_oid, std);
    } else if (!oid_parse(oid, &t->trap_oid)) {
        snprintf(err, n, "invalid trap oid '%s'", oid);
        return false;
    }

    /* RFC 3584 3.2 mapping to v1 fields; overridable via "v1": {enterprise, generic, specific} */
    if (std) {
        t->generic = std - 1;
        t->specific = 0;
        cfg_lock();
        oid_parse(cfg_str("agent.enterprise_oid", "1.3.6.1.4.1.99999"), &t->enterprise);
        cfg_unlock();
    } else {
        t->generic = 6;
        t->specific = (int)t->trap_oid.v[t->trap_oid.len - 1];
        t->enterprise = t->trap_oid;
        t->enterprise.len -= (t->trap_oid.len >= 3 && t->trap_oid.v[t->trap_oid.len - 2] == 0) ? 2 : 1;
    }
    const cJSON *v1 = cJSON_GetObjectItemCaseSensitive(args, "v1");
    if (cJSON_IsObject(v1)) {
        const char *ent = jstr(v1, "enterprise", NULL);
        if (ent && !oid_parse(ent, &t->enterprise)) { snprintf(err, n, "v1.enterprise: invalid OID"); return false; }
        t->generic = jint(v1, "generic", t->generic);
        t->specific = jint(v1, "specific", t->specific);
        if (t->generic < 0 || t->generic > 6) { snprintf(err, n, "v1.generic must be 0..6"); return false; }
    }

    /* uptime and varbinds are read under the config lock (consistent snapshot) */
    snmp_oid_t up;
    oid_set(&up, SYSUPTIME0, 9);
    /* sysUpTime.0 can be overridden with any type and up to MIBV_MAX_LEN bytes: read it into a
     * full-size buffer and use it only when it is a 4-byte TimeTicks (review H4) */
    uint8_t ty;
    uint8_t ub[MIBV_MAX_LEN];
    uint16_t ul;
    uint32_t up32;
    if (mib_read(&up, &ty, ub, sizeof(ub), &ul) && ty == ASN_TIMETICKS && ul == sizeof(up32)) {
        memcpy(&up32, ub, sizeof(up32));
        t->uptime = up32;
    } else {
        t->uptime = (uint32_t)(esp_timer_get_time() / 10000);
    }

    const cJSON *vbs = cJSON_GetObjectItemCaseSensitive(args, "varbinds");
    if (vbs && !cJSON_IsArray(vbs)) { snprintf(err, n, "'varbinds' must be an array"); return false; }
    int nvb = cJSON_GetArraySize(vbs);
    if (nvb > MAX_EXTRA_VB) { snprintf(err, n, "at most %d varbinds", MAX_EXTRA_VB); return false; }
    t->vb = nvb ? calloc(nvb, sizeof(vb_t)) : NULL;
    if (nvb && !t->vb) { snprintf(err, n, "out of memory"); return false; }

    bool ok = true;
    cfg_lock();
    for (int i = 0; i < nvb && ok; i++) {
        const cJSON *v = cJSON_GetArrayItem(vbs, i);
        vb_t *d = &t->vb[i];
        const char *ref = cJSON_IsString(v) ? v->valuestring : jstr(v, "ref", jstr(v, "oid", NULL));
        char e2[96];
        if (!ref) { snprintf(err, n, "varbinds[%d]: 'ref' (name/table ref/OID) required", i); ok = false; break; }
        if (!mib_resolve_ref(ref, &d->oid, e2, sizeof(e2))) { snprintf(err, n, "varbinds[%d]: %s", i, e2); ok = false; break; }
        const cJSON *val = cJSON_IsObject(v) ? cJSON_GetObjectItemCaseSensitive(v, "value") : NULL;
        const char *tname = cJSON_IsObject(v) ? jstr(v, "type", NULL) : NULL;
        bool live = mib_read(&d->oid, &d->type, d->buf, sizeof(d->buf), &d->len);
        if (!val) {
            if (!live) { snprintf(err, n, "varbinds[%d]: no such instance '%s' (give type+value for a literal)", i, ref); ok = false; }
            continue;
        }
        if (tname) d->type = mibv_type_from_name(tname);
        else if (!live) { snprintf(err, n, "varbinds[%d]: 'type' required for '%s'", i, ref); ok = false; break; }
        if (!d->type) { snprintf(err, n, "varbinds[%d]: unknown type '%s'", i, tname); ok = false; break; }
        if (!mibv_from_json(d->type, val, d->buf, sizeof(d->buf), &d->len, e2, sizeof(e2))) {
            snprintf(err, n, "varbinds[%d]: %s", i, e2);
            ok = false;
        }
    }
    cfg_unlock();
    t->nvb = nvb;
    return ok;
}

/* ---------- per receiver ---------- */

typedef struct {
    const char *status;   /* sent | acked | timeout | error */
    char msg[128];
    int attempts;
    int rtt_ms;
} result_t;

static void send_one(int sock, const cJSON *rcv, const trap_t *t, int timeout_ms, int retries,
                     uint8_t *buf, uint8_t *pdu, uint8_t *rx, result_t *res, cJSON *jr)
{
    char err[128];
    const char *host = jstr(rcv, "host", NULL);
    int port = jint(rcv, "port", 162);
    const char *vs = jstr(rcv, "version", "v2c");
    bool inform = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(rcv, "inform"));
    int ver = !strcmp(vs, "v1") ? SNMP_V1 : !strcmp(vs, "v2c") ? SNMP_V2C : !strcmp(vs, "v3") ? SNMP_V3 : -1;

    cJSON_AddStringToObject(jr, "host", host ? host : "");
    cJSON_AddNumberToObject(jr, "port", port);
    cJSON_AddStringToObject(jr, "version", vs);
    cJSON_AddBoolToObject(jr, "inform", inform);
    res->status = "error";

    if (!host || ver < 0 || port <= 0 || port > 65535) {
        snprintf(res->msg, sizeof(res->msg), "receiver needs host, port 1..65535, version v1|v2c|v3");
        return;
    }
    if (inform && ver == SNMP_V1) { snprintf(res->msg, sizeof(res->msg), "v1 has no informs"); return; }
    uint32_t ip;
    if (!resolve_host(host, &ip, res->msg, sizeof(res->msg))) return;

    int64_t t0 = esp_timer_get_time();
    if (ver != SNMP_V3) {
        const char *comm = jstr(rcv, "community", "public");
        int32_t reqid = rand_id();
        uint32_t agent_ip = 0;
        if (ver == SNMP_V1) {
            net_status_t st;
            net_get_status(&st);
            struct in_addr a;
            if (inet_aton(st.ip, &a)) agent_ip = a.s_addr;
        }
        size_t len = build_community_msg(buf, MSG_MAX_SIZE, ver, comm, t, inform ? PDU_INFORM : PDU_TRAPV2, reqid, agent_ip);
        if (!len) { snprintf(res->msg, sizeof(res->msg), "message too large"); return; }
        for (int a = 0; a <= (inform ? retries : 0); a++) {
            rate_pace();
            res->attempts++;
            if (!send_to(sock, ip, port, buf, len)) { snprintf(res->msg, sizeof(res->msg), "sendto failed (errno %d)", errno); return; }
            snmp_agent_count_trap();
            if (!inform) { res->status = "sent"; return; }
            reply_t r;
            if (wait_reply(sock, ip, port, timeout_ms, rx, MSG_MAX_SIZE, match_reqid, &reqid, &r)) {
                res->status = "acked";
                res->rtt_ms = (int)((esp_timer_get_time() - t0) / 1000);
                return;
            }
        }
        res->status = "timeout";
        snprintf(res->msg, sizeof(res->msg), "no response after %d attempt(s)", res->attempts);
        return;
    }

    /* SNMPv3 */
    v3cred_t c __attribute__((cleanup(wipe_cred)));
    if (!get_cred(rcv, &c, res->msg, sizeof(res->msg))) return;
    cJSON_AddStringToObject(jr, "user", c.user);
    cJSON_AddStringToObject(jr, "security_level", level_name(&c));

    uint8_t eid[32], elen;
    uint32_t boots, etime;
    engine_t *eng = NULL;
    if (!inform) {
        /* traps: we are the authoritative engine */
        snmp_agent_engine_id(eid, &elen);
        boots = snmp_agent_engine_boots();
        etime = snmp_agent_engine_time();
    } else {
        eng = engine_find(ip, port);
        if (!eng) {
            /* RFC 3414 4: discovery probe (noAuthNoPriv, empty engine ID, reportable) */
            ber_w_t w;
            ber_w_init(&w, pdu, MSG_MAX_SIZE);
            put_v2_pdu(&w, PDU_GET, rand_id(), NULL);
            int32_t msgid = rand_id();
            size_t len = build_v3_msg(buf, MSG_MAX_SIZE, msgid, true, NULL, 0, 0, 0, "", 0, 0, NULL, NULL, pdu, w.pos);
            reply_t r;
            bool got = false;
            for (int a = 0; a <= retries && !got; a++) {
                send_to(sock, ip, port, buf, len);
                got = wait_reply(sock, ip, port, timeout_ms, rx, MSG_MAX_SIZE, match_msgid, &msgid, &r);
            }
            if (!got || !r.elen) {
                res->status = "timeout";
                snprintf(res->msg, sizeof(res->msg), "engine discovery failed (no report from receiver)");
                return;
            }
            eng = engine_store(ip, port, &r);
        }
        memcpy(eid, eng->eid, eng->elen);
        elen = eng->elen;
    }
    char hex[65];
    for (int i = 0; i < elen; i++) sprintf(hex + 2 * i, "%02x", eid[i]);
    cJSON_AddStringToObject(jr, "engine_id", hex);

    uint8_t akey[20] __attribute__((cleanup(wipe_key)));
    uint8_t pkey[20] __attribute__((cleanup(wipe_key))) = {0};
    if (!usm_localize(c.auth, c.auth_pass, eid, elen, akey) ||
        (c.priv && !usm_localize(c.auth, c.priv_pass, eid, elen, pkey))) {
        snprintf(res->msg, sizeof(res->msg), "key localization failed");
        return;
    }

    int32_t reqid = rand_id();
    ber_w_t w;
    ber_w_init(&w, pdu, MSG_MAX_SIZE);
    put_v2_pdu(&w, inform ? PDU_INFORM : PDU_TRAPV2, reqid, t);
    if (w.overflow) { snprintf(res->msg, sizeof(res->msg), "message too large"); return; }
    size_t pdu_len = w.pos;

    bool resynced = false;
    for (int a = 0; a <= (inform ? retries : 0); a++) {
        if (eng) { boots = eng->boots; etime = engine_time_now(eng); }
        int32_t msgid = rand_id();
        size_t len = build_v3_msg(buf, MSG_MAX_SIZE, msgid, inform, eid, elen, boots, etime, c.user,
                                  c.auth, c.priv, akey, pkey, pdu, pdu_len);
        if (!len) { snprintf(res->msg, sizeof(res->msg), "message too large, or encryption/authentication failed"); return; }
        rate_pace();
        res->attempts++;
        if (!send_to(sock, ip, port, buf, len)) { snprintf(res->msg, sizeof(res->msg), "sendto failed (errno %d)", errno); return; }
        snmp_agent_count_trap();
        if (!inform) { res->status = "sent"; return; }
        reply_t r;
        if (!wait_reply(sock, ip, port, timeout_ms, rx, MSG_MAX_SIZE, match_msgid, &msgid, &r)) continue;
        if (r.pdu_tag == PDU_REPORT) {
            const char *rep = report_name(&r.first_oid);
            if (!strcmp(rep, "notInTimeWindow") && !resynced) {
                engine_store(ip, port, &r);
                resynced = true;
                a--;   /* retry once with the receiver's clock, not counted */
                continue;
            }
            if (!strcmp(rep, "unknownEngineID") && eng) eng->used = false;   /* rediscover next time */
            snprintf(res->msg, sizeof(res->msg), "receiver reported %s", rep);
            return;
        }
        res->status = "acked";
        res->rtt_ms = (int)((esp_timer_get_time() - t0) / 1000);
        return;
    }
    res->status = "timeout";
    snprintf(res->msg, sizeof(res->msg), "no response after %d attempt(s)", res->attempts);
}

/* ---------- public ---------- */

esp_err_t trap_sender_init(void)
{
    if (!usm_init()) return ESP_ERR_NO_MEM;
    s_send_lock = xSemaphoreCreateMutex();
    return s_send_lock ? ESP_OK : ESP_ERR_NO_MEM;
}

cJSON *trap_send(const cJSON *args, char *err, size_t n)
{
    const cJSON *rcvs = cJSON_GetObjectItemCaseSensitive(args, "receivers");
    int nr = cJSON_GetArraySize(rcvs);
    if (!cJSON_IsArray(rcvs) || nr < 1) { snprintf(err, n, "'receivers' must be a non-empty array of {host, port, version, ...}"); return NULL; }
    if (nr > MAX_RECEIVERS) { snprintf(err, n, "at most %d receivers per call", MAX_RECEIVERS); return NULL; }
    int timeout_ms = jint(args, "timeout_ms", 1500);
    int retries = jint(args, "retries", 2);
    if (timeout_ms < 100 || timeout_ms > 10000 || retries < 0 || retries > 5) {
        snprintf(err, n, "timeout_ms must be 100..10000, retries 0..5");
        return NULL;
    }

    trap_t t = {0};
    if (!parse_trap(args, &t, err, n)) { free(t.vb); return NULL; }

    uint8_t *buf = malloc(MSG_MAX_SIZE * 3);
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!buf || sock < 0) {
        snprintf(err, n, "no memory/socket");
        free(buf); free(t.vb);
        if (sock >= 0) close(sock);
        return NULL;
    }
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(sock, (struct sockaddr *)&any, sizeof(any));

    xSemaphoreTake(s_send_lock, portMAX_DELAY);

    char oidstr[160];
    oid_format(&t.trap_oid, oidstr, sizeof(oidstr));
    cJSON *out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "trap_oid", oidstr);
    cJSON_AddNumberToObject(out, "uptime", t.uptime);
    cJSON *arr = cJSON_AddArrayToObject(out, "results");
    int sent = 0, acked = 0, failed = 0;
    const cJSON *rcv;
    cJSON_ArrayForEach(rcv, rcvs) {
        cJSON *jr = cJSON_CreateObject();
        result_t res = {0};
        send_one(sock, rcv, &t, timeout_ms, retries, buf, buf + MSG_MAX_SIZE, buf + 2 * MSG_MAX_SIZE, &res, jr);
        cJSON_AddStringToObject(jr, "status", res.status);
        if (res.msg[0]) cJSON_AddStringToObject(jr, "error", res.msg);
        if (res.attempts > 1) cJSON_AddNumberToObject(jr, "attempts", res.attempts);
        if (!strcmp(res.status, "acked")) cJSON_AddNumberToObject(jr, "rtt_ms", res.rtt_ms);
        cJSON_AddItemToArray(arr, jr);

        const char *host = jstr(rcv, "host", "?");
        const char *vs = jstr(rcv, "version", "v2c");
        bool inform = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(rcv, "inform"));
        if (!strcmp(res.status, "sent") || !strcmp(res.status, "acked")) {
            sent++;
            s_sent++;
            if (!strcmp(res.status, "acked")) { acked++; s_acked++; }
            events_post(EV_TRAP_SENT, "%s %s -> %s%s", inform ? "inform" : "trap", vs, host,
                        !strcmp(res.status, "acked") ? " ack" : "");
        } else {
            failed++;
            s_failed++;
            events_post(EV_TRAP_FAIL, "%s %s -> %s: %s", inform ? "inform" : "trap", vs, host, res.msg);
        }
    }
    xSemaphoreGive(s_send_lock);
    close(sock);
    free(buf);
    free(t.vb);
    cJSON_AddNumberToObject(out, "sent", sent);
    cJSON_AddNumberToObject(out, "acked", acked);
    cJSON_AddNumberToObject(out, "failed", failed);
    ESP_LOGI(TAG, "%s: %d sent, %d acked, %d failed", oidstr, sent, acked, failed);
    return out;
}

cJSON *trap_stats_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "sent", s_sent);
    cJSON_AddNumberToObject(o, "acked", s_acked);
    cJSON_AddNumberToObject(o, "failed", s_failed);
    cJSON_AddNumberToObject(o, "rate_paced", s_paced);
    return o;
}
