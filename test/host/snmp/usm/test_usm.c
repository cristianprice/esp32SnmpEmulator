/* Review L2: every mbedTLS call in src/usm.c fails once (link-time --wrap), ASan/UBSan.
 * For each injected failure the call must return false with zeroed outputs, and the next
 * clean call must derive the key from scratch (nothing was cached) and get it right.
 * Key derivation is checked against RFC 3414 A.3 and an independent one-shot reference.
 * Review L10: the lock is created by usm_init() only (the stub mutex aborts if it is NULL). */
#include <stdio.h>
#include <string.h>
#include "usm.h"
#include "mbedtls/md.h"
#include "mbedtls/md5.h"
#include "mbedtls/sha1.h"
#include "mbedtls/des.h"
#include "mbedtls/aes.h"

static int s_fail, s_checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        s_checks++;                                                                  \
        if (!(c)) {                                                                  \
            s_fail++;                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

int g_mutexes_created;

/* ---- fault injection: the g_fail_at-th wrapped call (1-based) fails; 0 = none */
static long g_calls, g_fail_at;
static int fault(void) { return ++g_calls == g_fail_at; }
static void arm(long at) { g_calls = 0; g_fail_at = at; }

const mbedtls_md_info_t *__real_mbedtls_md_info_from_type(mbedtls_md_type_t t);
int __real_mbedtls_md_setup(mbedtls_md_context_t *c, const mbedtls_md_info_t *i, int hmac);
int __real_mbedtls_md_starts(mbedtls_md_context_t *c);
int __real_mbedtls_md_update(mbedtls_md_context_t *c, const unsigned char *in, size_t n);
int __real_mbedtls_md_finish(mbedtls_md_context_t *c, unsigned char *out);
int __real_mbedtls_md_hmac(const mbedtls_md_info_t *i, const unsigned char *k, size_t kl, const unsigned char *in,
                           size_t n, unsigned char *out);
int __real_mbedtls_des_setkey_enc(mbedtls_des_context *c, const unsigned char k[MBEDTLS_DES_KEY_SIZE]);
int __real_mbedtls_des_crypt_cbc(mbedtls_des_context *c, int mode, size_t n, unsigned char iv[8],
                                 const unsigned char *in, unsigned char *out);
int __real_mbedtls_aes_setkey_enc(mbedtls_aes_context *c, const unsigned char *k, unsigned int bits);
int __real_mbedtls_aes_crypt_cfb128(mbedtls_aes_context *c, int mode, size_t n, size_t *off, unsigned char iv[16],
                                    const unsigned char *in, unsigned char *out);

const mbedtls_md_info_t *__wrap_mbedtls_md_info_from_type(mbedtls_md_type_t t)
{
    return fault() ? NULL : __real_mbedtls_md_info_from_type(t);
}
int __wrap_mbedtls_md_setup(mbedtls_md_context_t *c, const mbedtls_md_info_t *i, int hmac)
{
    return fault() ? MBEDTLS_ERR_MD_ALLOC_FAILED : __real_mbedtls_md_setup(c, i, hmac);
}
int __wrap_mbedtls_md_starts(mbedtls_md_context_t *c)
{
    return fault() ? MBEDTLS_ERR_MD_BAD_INPUT_DATA : __real_mbedtls_md_starts(c);
}
int __wrap_mbedtls_md_update(mbedtls_md_context_t *c, const unsigned char *in, size_t n)
{
    return fault() ? MBEDTLS_ERR_MD_BAD_INPUT_DATA : __real_mbedtls_md_update(c, in, n);
}
int __wrap_mbedtls_md_finish(mbedtls_md_context_t *c, unsigned char *out)
{
    return fault() ? MBEDTLS_ERR_MD_BAD_INPUT_DATA : __real_mbedtls_md_finish(c, out);
}
int __wrap_mbedtls_md_hmac(const mbedtls_md_info_t *i, const unsigned char *k, size_t kl, const unsigned char *in,
                           size_t n, unsigned char *out)
{
    return fault() ? MBEDTLS_ERR_MD_ALLOC_FAILED : __real_mbedtls_md_hmac(i, k, kl, in, n, out);
}
int __wrap_mbedtls_des_setkey_enc(mbedtls_des_context *c, const unsigned char k[MBEDTLS_DES_KEY_SIZE])
{
    return fault() ? -1 : __real_mbedtls_des_setkey_enc(c, k);
}
int __wrap_mbedtls_des_crypt_cbc(mbedtls_des_context *c, int mode, size_t n, unsigned char iv[8],
                                 const unsigned char *in, unsigned char *out)
{
    return fault() ? MBEDTLS_ERR_DES_INVALID_INPUT_LENGTH : __real_mbedtls_des_crypt_cbc(c, mode, n, iv, in, out);
}
int __wrap_mbedtls_aes_setkey_enc(mbedtls_aes_context *c, const unsigned char *k, unsigned int bits)
{
    return fault() ? MBEDTLS_ERR_AES_INVALID_KEY_LENGTH : __real_mbedtls_aes_setkey_enc(c, k, bits);
}
int __wrap_mbedtls_aes_crypt_cfb128(mbedtls_aes_context *c, int mode, size_t n, size_t *off, unsigned char iv[16],
                                    const unsigned char *in, unsigned char *out)
{
    return fault() ? MBEDTLS_ERR_AES_BAD_INPUT_DATA : __real_mbedtls_aes_crypt_cfb128(c, mode, n, off, iv, in, out);
}

/* ---- independent reference: RFC 3414 A.2 with the one-shot hash functions (not wrapped) */
static uint8_t s_mb[1048576];

static void ref_key(int auth, const char *pass, const uint8_t *eid, size_t elen, uint8_t key[20])
{
    size_t pl = strlen(pass), kl = auth == USM_AUTH_MD5 ? 16 : 20;
    for (size_t i = 0; i < sizeof(s_mb); i++) s_mb[i] = (uint8_t)pass[i % pl];
    uint8_t ku[20], buf[72];
    if (auth == USM_AUTH_MD5) mbedtls_md5(s_mb, sizeof(s_mb), ku);
    else mbedtls_sha1(s_mb, sizeof(s_mb), ku);
    memcpy(buf, ku, kl);
    memcpy(buf + kl, eid, elen);
    memcpy(buf + kl + elen, ku, kl);
    memset(key, 0, 20);
    if (auth == USM_AUTH_MD5) mbedtls_md5(buf, 2 * kl + elen, key);
    else mbedtls_sha1(buf, 2 * kl + elen, key);
}

static bool zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

static const uint8_t EID[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

static void test_kat(void)
{
    /* RFC 3414 A.3.1 / A.3.2: password "maplesyrup", engine ID 00..02 */
    static const uint8_t md5[16] = {0x52, 0x6f, 0x5e, 0xed, 0x9f, 0xcc, 0xe2, 0x6f,
                                    0x89, 0x64, 0xc2, 0x93, 0x07, 0x87, 0xd8, 0x2b};
    static const uint8_t sha[20] = {0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23,
                                    0x5f, 0xc7, 0x15, 0x1f, 0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f};
    uint8_t k[20], r[20];
    arm(0);
    CHECK(usm_localize(USM_AUTH_MD5, "maplesyrup", EID, sizeof(EID), k));
    CHECK(!memcmp(k, md5, 16) && zero(k + 16, 4));
    ref_key(USM_AUTH_MD5, "maplesyrup", EID, sizeof(EID), r);
    CHECK(!memcmp(k, r, 20));
    CHECK(usm_localize(USM_AUTH_SHA, "maplesyrup", EID, sizeof(EID), k));
    CHECK(!memcmp(k, sha, 20));
    ref_key(USM_AUTH_SHA, "maplesyrup", EID, sizeof(EID), r);
    CHECK(!memcmp(k, r, 20));

    /* input checks */
    memset(k, 0xAA, sizeof(k));
    CHECK(usm_localize(USM_AUTH_NONE, "whatever", EID, sizeof(EID), k) && zero(k, 20));
    memset(k, 0xAA, sizeof(k));
    CHECK(!usm_localize(USM_AUTH_SHA, "", EID, sizeof(EID), k) && zero(k, 20));
    uint8_t big[USM_ENGINE_ID_MAX + 1] = {0x80};
    memset(k, 0xAA, sizeof(k));
    CHECK(!usm_localize(USM_AUTH_SHA, "maplesyrup", big, sizeof(big), k) && zero(k, 20));
    CHECK(usm_localize(USM_AUTH_SHA, "maplesyrup", big, USM_ENGINE_ID_MAX, k) && !zero(k, 20));
}

/* every injected failure during a cold localization */
static void sweep_localize(int auth)
{
    static int seq;
    char pw[40];
    uint8_t k[20], r[20];

    snprintf(pw, sizeof(pw), "count-%d-%d", auth, seq++);
    arm(0);
    CHECK(usm_localize(auth, pw, EID, sizeof(EID), k));
    long cold = g_calls;
    CHECK(cold > 16384);
    arm(0);
    CHECK(usm_localize(auth, pw, EID, sizeof(EID), k));
    long hit = g_calls;   /* cache hit: only the cache-index hash */
    CHECK(hit > 0 && hit < 10);

    int tried = 0;
    /* calls 1..16 (cache-index hash, setup, first updates), every 509th, and the last 16 */
    for (long at = 1; at <= cold; at = (at < 16 || at >= cold - 16) ? at + 1 : (at + 509 < cold - 16 ? at + 509 : cold - 16)) {
        snprintf(pw, sizeof(pw), "pw-%d-%d-%ld", auth, seq++, at);
        memset(k, 0xAA, sizeof(k));
        arm(at);
        bool ok = usm_localize(auth, pw, EID, sizeof(EID), k);
        CHECK(!ok);
        CHECK(zero(k, 20));
        CHECK(g_calls >= at);   /* the fault was reached */
        if (ok || !zero(k, 20)) fprintf(stderr, "  auth %d, failure at call %ld of %ld\n", auth, at, cold);

        arm(0);   /* clean retry: a full derivation (nothing cached), correct key */
        CHECK(usm_localize(auth, pw, EID, sizeof(EID), k));
        CHECK(g_calls == cold);
        ref_key(auth, pw, EID, sizeof(EID), r);
        CHECK(!memcmp(k, r, 20));
        tried++;
    }
    CHECK(tried > 40);

    /* a cached key is not served when the cache-index hash fails */
    for (long at = 1; at <= hit; at++) {
        memset(k, 0xAA, sizeof(k));
        arm(at);
        CHECK(!usm_localize(auth, pw, EID, sizeof(EID), k));
        CHECK(zero(k, 20));
    }
    arm(0);
    CHECK(usm_localize(auth, pw, EID, sizeof(EID), k) && g_calls == hit);
    printf("auth %d: cold localization %ld mbedTLS calls, %d failure points checked, cache hit %ld\n", auth, cold,
           tried, hit);
}

static void test_hmac(void)
{
    uint8_t key[20], out[USM_AUTH_PARAM_LEN], full[20];
    uint8_t msg[100];
    for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(i * 7 + 1);
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)i;
    for (int auth = USM_AUTH_MD5; auth <= USM_AUTH_SHA; auth++) {
        arm(0);
        CHECK(usm_hmac96(auth, key, msg, sizeof(msg), out));
        long n = g_calls;
        CHECK(n == 2);
        const mbedtls_md_info_t *md = __real_mbedtls_md_info_from_type(auth == USM_AUTH_MD5 ? MBEDTLS_MD_MD5 : MBEDTLS_MD_SHA1);
        __real_mbedtls_md_hmac(md, key, auth == USM_AUTH_MD5 ? 16 : 20, msg, sizeof(msg), full);
        CHECK(!memcmp(out, full, USM_AUTH_PARAM_LEN));
        for (long at = 1; at <= n; at++) {
            memset(out, 0xAA, sizeof(out));
            arm(at);
            CHECK(!usm_hmac96(auth, key, msg, sizeof(msg), out));
            CHECK(zero(out, sizeof(out)));
        }
    }
    arm(0);
    CHECK(!usm_hmac96(USM_AUTH_NONE, key, msg, sizeof(msg), out) && zero(out, sizeof(out)));
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void test_encrypt(void)
{
    uint8_t pkey[20], in[53], out[64], dec[64], salt[USM_SALT_LEN];
    for (size_t i = 0; i < sizeof(pkey); i++) pkey[i] = (uint8_t)(0xA0 + i);
    for (size_t i = 0; i < sizeof(in); i++) in[i] = (uint8_t)(0x30 + i);
    size_t n;

    for (int priv = USM_PRIV_DES; priv <= USM_PRIV_AES; priv++) {
        arm(0);
        CHECK(usm_encrypt(priv, pkey, 7, 1234, in, sizeof(in), out, &n, salt));
        CHECK(g_calls == 2);
        CHECK(n == (priv == USM_PRIV_DES ? 56u : sizeof(in)));
        if (priv == USM_PRIV_DES) {
            uint8_t iv[8];
            for (int i = 0; i < 8; i++) iv[i] = pkey[8 + i] ^ salt[i];
            mbedtls_des_context d;
            mbedtls_des_init(&d);
            mbedtls_des_setkey_dec(&d, pkey);
            CHECK(__real_mbedtls_des_crypt_cbc(&d, MBEDTLS_DES_DECRYPT, n, iv, out, dec) == 0);
            mbedtls_des_free(&d);
        } else {
            uint8_t iv[16];
            put_u32(iv, 7);
            put_u32(iv + 4, 1234);
            memcpy(iv + 8, salt, 8);
            size_t off = 0;
            mbedtls_aes_context a;
            mbedtls_aes_init(&a);
            __real_mbedtls_aes_setkey_enc(&a, pkey, 128);
            CHECK(__real_mbedtls_aes_crypt_cfb128(&a, MBEDTLS_AES_DECRYPT, n, &off, iv, out, dec) == 0);
            mbedtls_aes_free(&a);
        }
        CHECK(!memcmp(dec, in, sizeof(in)));

        for (long at = 1; at <= 2; at++) {
            memset(out, 0xAA, sizeof(out));
            n = 99;
            arm(at);
            CHECK(!usm_encrypt(priv, pkey, 7, 1234, in, sizeof(in), out, &n, salt));
            CHECK(n == 0);
            CHECK(zero(out, priv == USM_PRIV_DES ? 56 : sizeof(in)));   /* no plaintext, no partial ciphertext */
        }
    }
    arm(0);
    CHECK(!usm_encrypt(USM_PRIV_NONE, pkey, 7, 1234, in, sizeof(in), out, &n, salt) && n == 0);
}

int main(void)
{
    CHECK(usm_init());
    CHECK(g_mutexes_created == 1);
    test_kat();
    sweep_localize(USM_AUTH_MD5);
    sweep_localize(USM_AUTH_SHA);
    test_hmac();
    test_encrypt();
    CHECK(g_mutexes_created == 1);   /* no lazy creation */
    printf("test_usm: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail ? 1 : 0;
}
