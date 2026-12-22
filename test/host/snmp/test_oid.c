/* Lesson 32 / review L9: OID text parsing and BER encoding limits (src/ber.c), ASan/UBSan.
 * Note: on a 64-bit host strtoul() does not saturate at 2^32 - 1 as it does on the ESP32, so
 * the old code passes the 2^32 case here too; the new parser has no such dependency. */
#include <stdio.h>
#include <string.h>
#include "ber.h"

static int s_fail, s_checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        s_checks++;                                                                  \
        if (!(c)) {                                                                  \
            s_fail++;                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

static bool enc(const char *s, uint8_t *out, size_t *n)
{
    snmp_oid_t o;
    if (!oid_parse(s, &o)) return false;
    ber_w_t w;
    ber_w_init(&w, out, 64);
    ber_put_oid(&w, &o);
    *n = w.pos;
    return !w.overflow;
}

int main(void)
{
    snmp_oid_t o;
    uint8_t b[64];
    size_t n;
    CHECK(oid_parse("1.3.6.1.4.1.4294967295", &o) && o.len == 7 && o.v[6] == 4294967295u);
    CHECK(!oid_parse("1.3.6.1.4.1.4294967296", &o));
    CHECK(!oid_parse("1.3.18446744073709551617", &o));          /* 2^64 + 1: wraps a 64-bit strtoul */
    CHECK(!oid_parse("1.3.99999999999999999999999999", &o));
    CHECK(!oid_parse_suffix("4294967296", &o));
    CHECK(oid_parse_suffix("0.4294967295", &o) && o.len == 2);
    /* first two arcs (X.690) */
    CHECK(!oid_parse("3.1", &o));
    CHECK(!oid_parse("1.40", &o));
    CHECK(!oid_parse("0.40", &o));
    CHECK(oid_parse("2.100", &o));
    CHECK(oid_parse("1.39", &o));
    CHECK(!oid_parse("2.4294967216", &o));                       /* 80 + arc would overflow */
    CHECK(oid_parse("2.4294967215", &o));
    /* syntax */
    CHECK(!oid_parse("1..3", &o) && !oid_parse("1.3.", &o) && !oid_parse("1.-3", &o) && !oid_parse("", &o));
    CHECK(oid_parse(".1.3.6", &o) && o.len == 3);
    /* encoding: 1.3.6.1 = 2b 06 01; 2.100 = 81 34 */
    CHECK(enc("1.3.6.1", b, &n) && n == 5 && b[0] == 0x06 && b[1] == 3 && b[2] == 0x2b);
    CHECK(enc("2.100", b, &n) && n == 4 && b[2] == 0x81 && b[3] == 0x34);
    CHECK(enc("2.4294967215", b, &n));
    /* an OID that bypassed oid_parse is refused by the encoder instead of wrapping */
    o.len = 2;
    o.v[0] = 7;
    o.v[1] = 1;
    ber_w_t w;
    ber_w_init(&w, b, sizeof(b));
    ber_put_oid(&w, &o);
    CHECK(w.overflow);
    printf("test_oid: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail ? 1 : 0;
}
