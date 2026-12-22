/* SNMP request frames for the host tests (test_main.c peek corpus, lwip_parse/). Header-only. */
#pragma once
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t b[4096];
    size_t n;
} fr_buf_t;

/* length form for every TLV the builder writes: 0 minimal, 2 = 0x82 hh ll, 4 = 0x84 00 00 hh ll */
static int fr_len_form;

static inline void fr_put(fr_buf_t *o, const void *p, size_t n)
{
    if (n) {
        memcpy(o->b + o->n, p, n);
    }
    o->n += n;
}

static inline void fr_tlv(fr_buf_t *o, uint8_t tag, const void *v, size_t n)
{
    uint8_t h[8] = { tag };
    size_t hl;
    if (fr_len_form == 4) {
        h[1] = 0x84;
        h[2] = 0;
        h[3] = 0;
        h[4] = (uint8_t)(n >> 8);
        h[5] = (uint8_t)n;
        hl = 6;
    } else if (n < 0x80 && fr_len_form != 2) {
        h[1] = (uint8_t)n;
        hl = 2;
    } else {
        h[1] = 0x82;
        h[2] = (uint8_t)(n >> 8);
        h[3] = (uint8_t)n;
        hl = 4;
    }
    fr_put(o, h, hl);
    fr_put(o, v, n);
}

static inline void fr_int(fr_buf_t *o, uint8_t v) { fr_tlv(o, 0x02, &v, 1); }

static inline void fr_str(fr_buf_t *o, const void *s, size_t n) { fr_tlv(o, 0x04, s, n); }

/* GetRequest (pdu_tag 0xa0) or SetRequest (0xa3) for sysDescr.0 */
static inline void fr_pdu(fr_buf_t *o, uint8_t pdu_tag)
{
    static const uint8_t oid[] = { 0x2b, 6, 1, 2, 1, 1, 1, 0 };
    fr_buf_t vb = { 0 }, vbl = { 0 }, pdu = { 0 };
    fr_tlv(&vb, 0x06, oid, sizeof(oid));
    if (pdu_tag == 0xa3) {
        fr_str(&vb, "x", 1);
    } else {
        fr_tlv(&vb, 0x05, NULL, 0);
    }
    fr_tlv(&vbl, 0x30, vb.b, vb.n);
    fr_int(&pdu, 7);   /* request-id */
    fr_int(&pdu, 0);
    fr_int(&pdu, 0);
    fr_tlv(&pdu, 0x30, vbl.b, vbl.n);
    fr_tlv(o, pdu_tag, pdu.b, pdu.n);
}

static inline void fr_v2c(fr_buf_t *out, uint8_t version, const char *community, size_t clen)
{
    fr_buf_t m = { 0 };
    fr_int(&m, version);
    fr_str(&m, community, clen);
    fr_pdu(&m, 0xa0);
    out->n = 0;
    fr_tlv(out, 0x30, m.b, m.n);
}

typedef struct {
    const char *eid;
    size_t eid_len;
    const char *user;
    size_t user_len;
    size_t auth_len, priv_len, ctx_name_len;
    uint8_t flags;
    int gd_extra;   /* added to msgGlobalData's declared length (decoy test) */
} fr_v3_t;

static inline void fr_v3(fr_buf_t *out, const fr_v3_t *a)
{
    static char fill[2048];
    memset(fill, 'A', sizeof(fill));
    fr_buf_t gd = { 0 }, usm = { 0 }, sp = { 0 }, sc = { 0 }, m = { 0 };
    fr_int(&gd, 42);                               /* msgID */
    static const uint8_t mx[] = { 0x05, 0xdc };    /* msgMaxSize 1500 */
    fr_tlv(&gd, 0x02, mx, 2);
    fr_tlv(&gd, 0x04, &a->flags, 1);               /* msgFlags */
    fr_int(&gd, 3);                                /* USM */
    fr_str(&usm, a->eid, a->eid_len);              /* msgAuthoritativeEngineID */
    fr_int(&usm, 1);                               /* boots */
    fr_int(&usm, 1);                               /* time */
    fr_str(&usm, a->user, a->user_len);            /* msgUserName */
    fr_str(&usm, fill, a->auth_len);               /* msgAuthenticationParameters */
    fr_str(&usm, fill, a->priv_len);               /* msgPrivacyParameters */
    fr_tlv(&sp, 0x30, usm.b, usm.n);
    fr_str(&sc, a->eid, a->eid_len);               /* contextEngineID */
    fr_str(&sc, fill, a->ctx_name_len);            /* contextName */
    fr_pdu(&sc, 0xa0);
    fr_int(&m, 3);
    size_t gd_at = m.n;
    fr_tlv(&m, 0x30, gd.b, gd.n);
    if (a->gd_extra && m.b[gd_at + 1] < 0x80) {
        m.b[gd_at + 1] = (uint8_t)(m.b[gd_at + 1] + a->gd_extra);
    }
    fr_tlv(&m, 0x04, sp.b, sp.n);
    fr_tlv(&m, 0x30, sc.b, sc.n);
    out->n = 0;
    fr_tlv(out, 0x30, m.b, m.n);
}
