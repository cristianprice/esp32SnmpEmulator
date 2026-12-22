#include <string.h>
#include "usm.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_random.h"
#include "mbedtls/md.h"
#include "mbedtls/des.h"
#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"

#define CACHE_N 8

typedef struct {
    bool used;
    uint8_t hash[20];   /* SHA1(auth | pass | engine id) */
    uint8_t key[20];
    uint32_t stamp;
} key_cache_t;

static key_cache_t s_cache[CACHE_N];
static uint32_t s_stamp;
static SemaphoreHandle_t s_lock;   /* s_cache, s_stamp, s_salt; created by usm_init() */
static uint64_t s_salt;

bool usm_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    return s_lock != NULL;
}

int usm_auth_from_name(const char *s)
{
    if (!s || !*s || !strcmp(s, "none")) return USM_AUTH_NONE;
    if (!strcmp(s, "md5")) return USM_AUTH_MD5;
    if (!strcmp(s, "sha")) return USM_AUTH_SHA;
    return -1;
}

int usm_priv_from_name(const char *s)
{
    if (!s || !*s || !strcmp(s, "none")) return USM_PRIV_NONE;
    if (!strcmp(s, "des")) return USM_PRIV_DES;
    if (!strcmp(s, "aes") || !strcmp(s, "aes128")) return USM_PRIV_AES;
    return -1;
}

static const mbedtls_md_info_t *md_of(int auth)
{
    if (auth == USM_AUTH_MD5) return mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    if (auth == USM_AUTH_SHA) return mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    return NULL;
}

/* SHA1(auth | pass | NUL | engine id): the cache index of a localized key. */
static bool cache_hash(int auth, const char *pass, const uint8_t *engine_id, size_t elen, uint8_t h[20])
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    uint8_t a = (uint8_t)auth;
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    bool ok = info && mbedtls_md_setup(&c, info, 0) == 0 && mbedtls_md_starts(&c) == 0 &&
              mbedtls_md_update(&c, &a, 1) == 0 &&
              mbedtls_md_update(&c, (const uint8_t *)pass, strlen(pass) + 1) == 0 &&
              mbedtls_md_update(&c, engine_id, elen) == 0 && mbedtls_md_finish(&c, h) == 0;
    mbedtls_md_free(&c);
    if (!ok) mbedtls_platform_zeroize(h, 20);
    return ok;
}

/* RFC 3414 A.2: Ku = H(1 MB of the repeated password), Kul = H(Ku | engine id | Ku).
 * The same algorithm as lwIP's snmpv3_password_to_key_*(), which ignore every mbedTLS return. */
static bool password_to_key(int auth, const char *pass, const uint8_t *engine_id, size_t elen, uint8_t key[20])
{
    const mbedtls_md_info_t *info = md_of(auth);
    size_t plen = strlen(pass);
    if (!info || !plen || elen > USM_ENGINE_ID_MAX) return false;
    size_t klen = mbedtls_md_get_size(info);

    uint8_t blk[64], ku[20];
    size_t idx = 0;
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    int r = mbedtls_md_setup(&c, info, 0);
    if (r == 0) r = mbedtls_md_starts(&c);
    for (uint32_t count = 0; r == 0 && count < 1048576; count += sizeof(blk)) {
        for (size_t i = 0; i < sizeof(blk); i++) {
            blk[i] = (uint8_t)pass[idx];
            if (++idx == plen) idx = 0;
        }
        r = mbedtls_md_update(&c, blk, sizeof(blk));
    }
    if (r == 0) r = mbedtls_md_finish(&c, ku);
    if (r == 0) r = mbedtls_md_starts(&c);
    if (r == 0) r = mbedtls_md_update(&c, ku, klen);
    if (r == 0) r = mbedtls_md_update(&c, engine_id, elen);
    if (r == 0) r = mbedtls_md_update(&c, ku, klen);
    if (r == 0) r = mbedtls_md_finish(&c, key);
    mbedtls_md_free(&c);
    mbedtls_platform_zeroize(blk, sizeof(blk));
    mbedtls_platform_zeroize(ku, sizeof(ku));
    if (r != 0) mbedtls_platform_zeroize(key, 20);
    return r == 0;
}

bool usm_localize(int auth, const char *pass, const uint8_t *engine_id, size_t elen, uint8_t key[20])
{
    memset(key, 0, 20);
    if (auth == USM_AUTH_NONE) return true;
    if (!pass || elen > USM_ENGINE_ID_MAX) return false;

    uint8_t h[20];
    if (!cache_hash(auth, pass, engine_id, elen, h)) return false;   /* no lookup, no insert */

    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < CACHE_N; i++) {
        if (s_cache[i].used && !memcmp(s_cache[i].hash, h, 20)) {
            memcpy(key, s_cache[i].key, 20);
            s_cache[i].stamp = ++s_stamp;
            xSemaphoreGive(s_lock);
            mbedtls_platform_zeroize(h, sizeof(h));
            return true;
        }
    }
    xSemaphoreGive(s_lock);

    if (!password_to_key(auth, pass, engine_id, elen, key)) {   /* key is zeroed; nothing cached */
        mbedtls_platform_zeroize(h, sizeof(h));
        return false;
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    int victim = 0;
    for (int i = 0; i < CACHE_N; i++) {
        if (!s_cache[i].used) { victim = i; break; }
        if (s_cache[i].stamp < s_cache[victim].stamp) victim = i;
    }
    s_cache[victim].used = true;
    memcpy(s_cache[victim].hash, h, 20);
    memcpy(s_cache[victim].key, key, 20);
    s_cache[victim].stamp = ++s_stamp;
    xSemaphoreGive(s_lock);
    mbedtls_platform_zeroize(h, sizeof(h));
    return true;
}

bool usm_hmac96(int auth, const uint8_t key[20], const uint8_t *msg, size_t len, uint8_t out[USM_AUTH_PARAM_LEN])
{
    uint8_t full[20];
    const mbedtls_md_info_t *md = md_of(auth);
    bool ok = md && mbedtls_md_hmac(md, key, auth == USM_AUTH_MD5 ? 16 : 20, msg, len, full) == 0;
    if (ok) memcpy(out, full, USM_AUTH_PARAM_LEN);
    else memset(out, 0, USM_AUTH_PARAM_LEN);
    mbedtls_platform_zeroize(full, sizeof(full));
    return ok;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

bool usm_encrypt(int priv, const uint8_t priv_key[20], uint32_t boots, uint32_t etime,
                 const uint8_t *in, size_t len, uint8_t *out, size_t *out_len, uint8_t salt[USM_SALT_LEN])
{
    *out_len = 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (!s_salt) s_salt = ((uint64_t)esp_random() << 32) | esp_random();   /* seeded at first use, normally after Wi-Fi is up */
    uint64_t sv = s_salt++;
    xSemaphoreGive(s_lock);

    if (priv == USM_PRIV_DES) {
        /* RFC 3414 8.1.1.1: salt = boots | local counter; IV = pre-IV xor salt */
        put_u32(salt, boots);
        put_u32(salt + 4, (uint32_t)sv);
        uint8_t iv[8];
        for (int i = 0; i < 8; i++) iv[i] = priv_key[8 + i] ^ salt[i];
        size_t plen = (len + 7) & ~(size_t)7;
        memcpy(out, in, len);
        memset(out + len, 0, plen - len);
        mbedtls_des_context d;
        mbedtls_des_init(&d);
        bool ok = mbedtls_des_setkey_enc(&d, priv_key) == 0 &&
                  mbedtls_des_crypt_cbc(&d, MBEDTLS_DES_ENCRYPT, plen, iv, out, out) == 0;
        mbedtls_des_free(&d);
        mbedtls_platform_zeroize(iv, sizeof(iv));
        if (!ok) { mbedtls_platform_zeroize(out, plen); return false; }   /* no plaintext left behind */
        *out_len = plen;
        return true;
    }
    if (priv == USM_PRIV_AES) {
        /* RFC 3826 3.1.2.1: IV = boots | time | 64-bit salt */
        put_u32(salt, (uint32_t)(sv >> 32));
        put_u32(salt + 4, (uint32_t)sv);
        uint8_t iv[16];
        put_u32(iv, boots);
        put_u32(iv + 4, etime);
        memcpy(iv + 8, salt, 8);
        mbedtls_aes_context a;
        mbedtls_aes_init(&a);
        size_t off = 0;
        bool ok = mbedtls_aes_setkey_enc(&a, priv_key, 128) == 0 &&
                  mbedtls_aes_crypt_cfb128(&a, MBEDTLS_AES_ENCRYPT, len, &off, iv, in, out) == 0;
        mbedtls_aes_free(&a);
        mbedtls_platform_zeroize(iv, sizeof(iv));
        if (!ok) { mbedtls_platform_zeroize(out, len); return false; }
        *out_len = len;
        return true;
    }
    return false;
}
