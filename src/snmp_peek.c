/* Pre-parse of an incoming SNMP request (security, review H1). Portable: host-tested.
 *
 * The receive task decides the write rights of a packet from its version and its community
 * (v1/v2c) or msgUserName (v3) before lwIP parses it. This parser therefore:
 *   - reads the header the way lwIP's snmp_msg.c does: element by element, never skipping a
 *     container by its declared length (msgGlobalData, msgSecurityParameters), with lwIP's
 *     length rules (long form with any number of leading zero octets, at most 0xFFFE, no
 *     indefinite form);
 *   - is stricter than lwIP wherever they could differ (exact container ends, the field sizes
 *     of lwIP's struct snmp_request, no NUL inside a community or user name);
 *   - fails closed: anything it does not accept is dropped by the caller.
 * lwIP then checks that it decoded the same version and name (SNMP_MSG_REQUEST_CHECK hook in
 * lwip_patched/snmp_msg.c, snmp_agent_request_check()), so a frame the two parsers read
 * differently is dropped too. Ported from SimStation components/snmp_agent/sa_peek.c, plus v1. */
#include <string.h>
#include "snmp_peek.h"

#define T_INTEGER  0x02
#define T_OCTETSTR 0x04
#define T_SEQUENCE 0x30

typedef struct {
    const uint8_t *p, *end;
} rd_t;

/* One TLV header as lwIP's snmp_asn1_dec_tlv() reads it; *len must fit in what is left. */
static bool tl(rd_t *r, uint8_t *tag, size_t *len)
{
    if (r->end - r->p < 2) return false;
    *tag = *r->p++;
    if ((*tag & 0x1F) == 0x1F) return false;   /* extended tag: lwIP rejects it */
    uint8_t b = *r->p++;
    if (b < 0x80) {
        *len = b;
    } else if (b == 0x80) {
        return false;                           /* indefinite length */
    } else {
        size_t n = b & 0x7F, v = 0;
        if ((size_t)(r->end - r->p) < n) return false;
        while (n--) {
            if (v > 0xFF) return false;         /* lwIP: at most 16 bits after leading zeros */
            v = (v << 8) | *r->p++;
            if (v == 0xFFFF) return false;
        }
        *len = v;
    }
    return (size_t)(r->end - r->p) >= *len;
}

/* Header of a constructed element: r continues inside it (like lwIP); *inner_end is where the
 * element ends according to its length. */
static bool enter_hdr(rd_t *r, uint8_t tag, const uint8_t **inner_end)
{
    uint8_t t;
    size_t len;
    if (!tl(r, &t, &len) || t != tag) return false;
    *inner_end = r->p + len;
    return true;
}

/* INTEGER as lwIP's snmp_asn1_dec_s32t() reads it: 1..4 octets. */
static bool s32(rd_t *r, int32_t *v)
{
    uint8_t t;
    size_t len;
    if (!tl(r, &t, &len) || t != T_INTEGER || len < 1 || len > 4) return false;
    uint32_t x = (r->p[0] & 0x80) ? 0xFFFFFFFFu : 0;
    for (size_t i = 0; i < len; i++) x = (x << 8) | r->p[i];
    r->p += len;
    *v = (int32_t)x;
    return true;
}

/* OCTET STRING of at most max bytes */
static bool str(rd_t *r, size_t max, const uint8_t **s, size_t *len)
{
    uint8_t t;
    if (!tl(r, &t, len) || t != T_OCTETSTR || *len > max) return false;
    *s = r->p;
    r->p += *len;
    return true;
}

/* copies a name that has no NUL inside (lwIP compares names with strcmp/strncmp) */
static bool copy_name(char *dst, const uint8_t *s, size_t len)
{
    if (memchr(s, 0, len)) return false;
    memcpy(dst, s, len);
    dst[len] = 0;
    return true;
}

bool snmp_peek(const uint8_t *buf, size_t len, snmp_peek_t *out)
{
    memset(out, 0, sizeof(*out));
    out->ver = SNMP_PEEK_MALFORMED;
    if (!buf) return false;
    rd_t r = { buf, buf + len };
    const uint8_t *msg_end, *gd_end, *sp_end, *usm_end, *s;
    size_t sl;
    int32_t ver, tmp;
    /* message SEQUENCE: lwIP requires it to span the whole datagram */
    if (!enter_hdr(&r, T_SEQUENCE, &msg_end) || msg_end != r.end || !s32(&r, &ver)) return false;
    if (ver == SNMP_PEEK_V1 || ver == SNMP_PEEK_V2C) {
        /* lwIP treats a community longer than SNMP_MAX_COMMUNITY_STR_LEN (32) as empty */
        if (!str(&r, SNMP_PEEK_NAME_MAX, &s, &sl) || !sl || !copy_name(out->name, s, sl)) return false;
        out->ver = ver;
        return true;
    }
    if (ver != SNMP_PEEK_V3) {
        out->ver = SNMP_PEEK_BAD_VERSION;
        return false;
    }
    /* msgGlobalData: msgID, msgMaxSize, msgFlags (1 octet), msgSecurityModel (3 = USM) */
    if (!enter_hdr(&r, T_SEQUENCE, &gd_end) || !s32(&r, &tmp) || !s32(&r, &tmp) || !str(&r, 1, &s, &sl) || sl != 1 ||
        !s32(&r, &tmp) || tmp != 3 || r.p != gd_end)
        return false;
    /* msgSecurityParameters: OCTET STRING wrapping the USM SEQUENCE */
    if (!enter_hdr(&r, T_OCTETSTR, &sp_end) || !enter_hdr(&r, T_SEQUENCE, &usm_end) || usm_end != sp_end) return false;
    /* field sizes of lwIP's struct snmp_request (snmp_msg.h): engine ID 32, user name 31
     * (32 has no NUL there), msgAuthenticationParameters 12, msgPrivacyParameters 8 */
    if (!str(&r, SNMP_PEEK_ENGINE_ID_MAX, &s, &sl) || !s32(&r, &tmp) || !s32(&r, &tmp) ||
        !str(&r, SNMP_PEEK_USER_MAX, &s, &sl) || !copy_name(out->name, s, sl) ||
        !str(&r, SNMP_PEEK_AUTH_PARAM_MAX, &s, &sl) || !str(&r, SNMP_PEEK_PRIV_PARAM_MAX, &s, &sl) || r.p != usm_end) {
        out->name[0] = 0;
        return false;
    }
    out->ver = SNMP_PEEK_V3;
    return true;
}
