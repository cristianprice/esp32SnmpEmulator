/* Malformed-frame corpus through the receive loop's strict pre-parse (src/snmp_peek.c,
 * review H1/C1), under ASan/UBSan. Adapted from SimStation test/host/snmp_agent/test_main.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "snmp_peek.h"
#include "snmp_frames.h"

static int s_fail, s_checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        s_checks++;                                                                  \
        if (!(c)) {                                                                  \
            s_fail++;                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

/* every frame is copied to an exactly sized heap block so ASan sees any over-read */
static bool peek_bytes(const uint8_t *b, size_t n, snmp_peek_t *pk)
{
    uint8_t *heap = malloc(n ? n : 1);
    if (n) memcpy(heap, b, n);
    bool ok = snmp_peek(heap, n, pk);
    free(heap);
    return ok;
}

static bool peek_frame(const fr_buf_t *f, snmp_peek_t *pk) { return peek_bytes(f->b, f->n, pk); }

static void v3_frame(fr_buf_t *f, const char *user, size_t ulen, size_t auth, size_t priv, size_t eid_len, int gd_extra)
{
    static const char eid[40] = "\x80\x00\x01\x86\x9f\x03\x11\x22\x33\x44\x55" "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    fr_v3_t a = { eid, eid_len, user, ulen, auth, priv, 0, 0x07, gd_extra };
    fr_v3(f, &a);
}

int main(void)
{
    fr_buf_t f;
    snmp_peek_t pk;
    /* accepted: what net-snmp sends (short, 0x82 and leading-zero 0x84 lengths, as lwIP does) */
    for (int form = 0; form <= 4; form += 2) {
        fr_len_form = form;
        fr_v2c(&f, 1, "public", 6);
        CHECK(peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_V2C && !strcmp(pk.name, "public"));
        fr_v2c(&f, 0, "private", 7);
        CHECK(peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_V1 && !strcmp(pk.name, "private"));
        v3_frame(&f, "simuser", 7, 12, 8, 11, 0);
        CHECK(peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_V3 && !strcmp(pk.name, "simuser"));
        v3_frame(&f, "", 0, 0, 0, 0, 0);   /* discovery: empty engine ID and user */
        CHECK(peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_V3 && pk.name[0] == 0);
    }
    fr_len_form = 0;
    v3_frame(&f, "abcdefghijklmnopqrstuvwxyz01234", 31, 12, 8, 32, 0);   /* every field at its maximum */
    CHECK(peek_frame(&f, &pk) && strlen(pk.name) == 31);
    static const char c32[] = "abcdefghijklmnopqrstuvwxyz012345";
    fr_v2c(&f, 1, c32, 32);
    CHECK(peek_frame(&f, &pk) && !strcmp(pk.name, c32));

    /* rejected: oversize fields (C1 and the other fixed-size fields of lwIP's request) */
    v3_frame(&f, "u", 1, 13, 0, 11, 0);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "u", 1, 1000, 0, 11, 0);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "u", 1, 0, 9, 11, 0);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "u", 1, 0, 0, 33, 0);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "abcdefghijklmnopqrstuvwxyz012345", 32, 0, 0, 11, 0);
    CHECK(!peek_frame(&f, &pk));
    fr_v2c(&f, 1, "abcdefghijklmnopqrstuvwxyz0123456", 33);
    CHECK(!peek_frame(&f, &pk));
    /* rejected: names with a NUL (lwIP's strcmp/strncmp would see a prefix), empty community;
     * this includes the old placeholder trick "\x01\x00<anything>" */
    fr_v2c(&f, 1, "pub\0lic", 7);
    CHECK(!peek_frame(&f, &pk));
    fr_v2c(&f, 1, "\x01\0public", 8);
    CHECK(!peek_frame(&f, &pk));
    fr_v2c(&f, 1, "", 0);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "ali\0ce", 6, 0, 0, 11, 0);
    CHECK(!peek_frame(&f, &pk));
    /* the old placeholder community "\x01" is an ordinary (unknown) community now */
    fr_v2c(&f, 1, "\x01", 1);
    CHECK(peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_V2C && !strcmp(pk.name, "\x01"));
    /* rejected: versions SNMP does not have (2, 4) */
    fr_v2c(&f, 2, "public", 6);
    CHECK(!peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_BAD_VERSION);
    fr_v2c(&f, 4, "public", 6);
    CHECK(!peek_frame(&f, &pk) && pk.ver == SNMP_PEEK_BAD_VERSION);
    /* rejected: msgGlobalData whose declared length does not end where its fields end (the
     * decoy-USM-block trick: lwIP reads it field by field and ignores that length) */
    v3_frame(&f, "simuser", 7, 12, 0, 11, 3);
    CHECK(!peek_frame(&f, &pk));
    v3_frame(&f, "simuser", 7, 12, 0, 11, 1);
    CHECK(!peek_frame(&f, &pk));
    /* rejected: encodings lwIP refuses or reads differently */
    static const uint8_t indefinite[] = { 0x30, 0x80, 0x02, 0x01, 0x01, 0x04, 0x01, 'p', 0x00, 0x00 };
    CHECK(!peek_bytes(indefinite, sizeof(indefinite), &pk));
    static const uint8_t ext_tag[] = { 0x3f, 0x05, 0x02, 0x01, 0x01, 0x04, 0x00 };
    CHECK(!peek_bytes(ext_tag, sizeof(ext_tag), &pk));
    static const uint8_t len_ffff[] = { 0x30, 0x82, 0xff, 0xff, 0x02, 0x01, 0x01 };
    CHECK(!peek_bytes(len_ffff, sizeof(len_ffff), &pk));
    static const uint8_t int5[] = { 0x30, 0x0a, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 'p' };
    CHECK(!peek_bytes(int5, sizeof(int5), &pk));
    /* accepted like lwIP: long-form lengths with many leading zero octets (variant B of H1:
     * the old pre-parse failed open on 0x84, now it reads them exactly as lwIP does) */
    static const uint8_t zeros6[] = { 0x30, 0x86, 0, 0, 0, 0, 0, 0x0b, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c' };
    CHECK(peek_bytes(zeros6, sizeof(zeros6), &pk) && pk.ver == SNMP_PEEK_V2C && !strcmp(pk.name, "public"));
    /* rejected: trailing bytes, every truncation, and a length longer than the datagram */
    fr_v2c(&f, 1, "public", 6);
    fr_buf_t g = f;
    g.b[g.n++] = 0;
    CHECK(!peek_frame(&g, &pk));
    for (size_t n = 0; n < f.n; n++) CHECK(!peek_bytes(f.b, n, &pk));
    v3_frame(&f, "simuser", 7, 12, 8, 11, 0);
    for (size_t n = 0; n < f.n; n++) CHECK(!peek_bytes(f.b, n, &pk));
    g = f;
    g.b[1] = (uint8_t)(g.b[1] + 1);
    CHECK(!peek_frame(&g, &pk));
    CHECK(!snmp_peek(NULL, 0, &pk));
    /* random garbage and mutations never crash or over-read (ASan) */
    srandom(1);
    fr_buf_t seeds[3];
    fr_v2c(&seeds[0], 1, "public", 6);
    v3_frame(&seeds[1], "simuser", 7, 12, 8, 11, 0);
    v3_frame(&seeds[2], "", 0, 0, 0, 0, 0);
    for (int it = 0; it < 100000; it++) {
        uint8_t b[256];
        size_t n = (size_t)(random() % sizeof(b));
        if (it & 1) {
            const fr_buf_t *s = &seeds[it % 3];
            memcpy(b, s->b, s->n);
            n = s->n;
            b[random() % n] = (uint8_t)random();
        } else {
            for (size_t i = 0; i < n; i++) b[i] = (uint8_t)random();
        }
        if (peek_bytes(b, n, &pk)) CHECK(strlen(pk.name) <= SNMP_PEEK_NAME_MAX);
    }
    printf("test_peek: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail ? 1 : 0;
}
