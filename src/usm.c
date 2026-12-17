#include <string.h>
#include "usm.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_random.h"
#include "mbedtls/md.h"
#include "mbedtls/des.h"
#include "mbedtls/aes.h"
#include "lwip/apps/snmpv3.h"

#define CACHE_N 8

typedef struct {
    bool used;
    uint8_t hash[20];   /* SHA1(auth | pass | engine id) */
    uint8_t key[20];
    uint32_t stamp;
} key_cache_t;

static key_cache_t s_cache[CACHE_N];
static uint32_t s_stamp;
static SemaphoreHandle_t s_lock;
static uint64_t s_salt;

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

void usm_localize(int auth, const char *pass, const uint8_t *engine_id, size_t elen, uint8_t key[20])
{
    memset(key, 0, 20);
    if (auth == USM_AUTH_NONE) return;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();

    uint8_t h[20];
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 0);
    mbedtls_md_starts(&c);
    uint8_t a = (uint8_t)auth;
    mbedtls_md_update(&c, &a, 1);
    mbedtls_md_update(&c, (const uint8_t *)pass, strlen(pass) + 1);
    mbedtls_md_update(&c, engine_id, elen);
    mbedtls_md_finish(&c, h);
    mbedtls_md_free(&c);

    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < CACHE_N; i++) {
        if (s_cache[i].used && !memcmp(s_cache[i].hash, h, 20)) {
            memcpy(key, s_cache[i].key, 20);
            s_cache[i].stamp = ++s_stamp;
            xSemaphoreGive(s_lock);
            return;
        }
    }
    xSemaphoreGive(s_lock);

    if (auth == USM_AUTH_MD5)
        snmpv3_password_to_key_md5((const u8_t *)pass, strlen(pass), engine_id, (u8_t)elen, key);
    else
        snmpv3_password_to_key_sha((const u8_t *)pass, strlen(pass), engine_id, (u8_t)elen, key);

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
}

void usm_hmac96(int auth, const uint8_t key[20], const uint8_t *msg, size_t len, uint8_t out[USM_AUTH_PARAM_LEN])
{
    uint8_t full[20];
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(auth == USM_AUTH_MD5 ? MBEDTLS_MD_MD5 : MBEDTLS_MD_SHA1);
    mbedtls_md_hmac(md, key, auth == USM_AUTH_MD5 ? 16 : 20, msg, len, full);
    memcpy(out, full, USM_AUTH_PARAM_LEN);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

bool usm_encrypt(int priv, const uint8_t priv_key[20], uint32_t boots, uint32_t etime,
                 const uint8_t *in, size_t len, uint8_t *out, size_t *out_len, uint8_t salt[USM_SALT_LEN])
{
    if (!s_salt) s_salt = ((uint64_t)esp_random() << 32) | esp_random();
    uint64_t sv = s_salt++;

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
        mbedtls_des_setkey_enc(&d, priv_key);
        int r = mbedtls_des_crypt_cbc(&d, MBEDTLS_DES_ENCRYPT, plen, iv, out, out);
        mbedtls_des_free(&d);
        *out_len = plen;
        return r == 0;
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
        mbedtls_aes_setkey_enc(&a, priv_key, 128);
        size_t off = 0;
        int r = mbedtls_aes_crypt_cfb128(&a, MBEDTLS_AES_ENCRYPT, len, &off, iv, in, out);
        mbedtls_aes_free(&a);
        *out_len = len;
        return r == 0;
    }
    return false;
}
