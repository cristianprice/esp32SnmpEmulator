#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509_crt.h"
#include "config_store.h"
#include "http_payload.h"
#include "http_sim.h"
#include "http_tls.h"
#include "net.h"

#define TLS_PATH "/littlefs/http_tls.pem"
#define TLS_TMP "/littlefs/http_tls.tmp"
#define CERT_MAX 8192
#define KEY_MAX 4096
#define USB_TIMEOUT_US (60LL * 1000000)

static bool s_usb_pending;

static bool fail(char *err, size_t n, const char *message)
{
    snprintf(err, n, "%s", message);
    return false;
}

static int random_bytes(void *ctx, unsigned char *out, size_t n)
{
    esp_fill_random(out, n);
    return 0;
}

void http_tls_pair_free(http_tls_pair_t *pair)
{
    if (pair->key) mbedtls_platform_zeroize(pair->key, pair->key_len);
    free(pair->key);
    free(pair->cert);
    *pair = (http_tls_pair_t){0};
}

bool http_tls_load(http_tls_pair_t *pair, char *err, size_t n)
{
    FILE *f = fopen(TLS_PATH, "rb");
    if (!f) return fail(err, n, "no HTTPS identity; generate or provision one before enabling HTTPS");
    uint32_t sizes[2];
    bool ok = fread(sizes, sizeof(*sizes), 2, f) == 2 &&
              sizes[0] > 0 && sizes[0] <= CERT_MAX && sizes[1] > 0 && sizes[1] <= KEY_MAX;
    if (ok) {
        pair->cert_len = sizes[0];
        pair->key_len = sizes[1];
        pair->cert = http_buffer_alloc(pair->cert_len);
        pair->key = http_buffer_alloc(pair->key_len);
        ok = pair->cert && pair->key &&
             fread(pair->cert, 1, pair->cert_len, f) == pair->cert_len &&
             fread(pair->key, 1, pair->key_len, f) == pair->key_len &&
             pair->cert[pair->cert_len - 1] == 0 && pair->key[pair->key_len - 1] == 0 && fgetc(f) == EOF;
    }
    fclose(f);
    if (!ok) {
        http_tls_pair_free(pair);
        return fail(err, n, "could not read the stored HTTPS identity");
    }
    return true;
}

static bool verify_pair(const http_tls_pair_t *pair)
{
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    bool ok = mbedtls_x509_crt_parse(&cert, pair->cert, pair->cert_len) == 0 &&
              mbedtls_pk_parse_key(&key, pair->key, pair->key_len, NULL, 0, random_bytes, NULL) == 0 &&
              mbedtls_pk_check_pair(&cert.pk, &key, random_bytes, NULL) == 0;
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&cert);
    return ok;
}

static bool store_pair(const http_tls_pair_t *pair, bool replace, char *err, size_t n)
{
    if (!verify_pair(pair)) return fail(err, n, "invalid PEM certificate chain or unmatched private key");
    /* A single atomic file replacement keeps the chain and key in sync across power loss.
     * The config lock prevents an HTTPS listener from starting mid-rotation. */
    cfg_lock();
    bool ok = false;
    if (!cfg_storage_ok()) {
        fail(err, n, "LittleFS is unavailable");
    } else if (http_sim_tls_active()) {
        fail(err, n, "disable HTTPS before changing its identity");
    } else if (!replace && access(TLS_PATH, F_OK) == 0) {
        fail(err, n, "an identity already exists; set replace to rotate it");
    } else {
        const uint32_t sizes[] = {pair->cert_len, pair->key_len};
        FILE *f = fopen(TLS_TMP, "wb");
        ok = f && fwrite(sizes, sizeof(*sizes), 2, f) == 2 &&
             fwrite(pair->cert, 1, pair->cert_len, f) == pair->cert_len &&
             fwrite(pair->key, 1, pair->key_len, f) == pair->key_len &&
             fflush(f) == 0 && fsync(fileno(f)) == 0;
        if (f && fclose(f) != 0) ok = false;
        if (ok) ok = rename(TLS_TMP, TLS_PATH) == 0;
        if (!ok) {
            unlink(TLS_TMP);
            fail(err, n, "could not store the HTTPS identity");
        }
    }
    cfg_unlock();
    return ok;
}

static cJSON *metadata(const http_tls_pair_t *pair, bool include_pem)
{
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    unsigned char hash[32];
    if (mbedtls_x509_crt_parse(&cert, pair->cert, pair->cert_len) != 0 ||
        mbedtls_sha256(cert.raw.p, cert.raw.len, hash, 0) != 0) {
        mbedtls_x509_crt_free(&cert);
        return NULL;
    }
    char hex[65], expiry[32];
    for (unsigned i = 0; i < sizeof(hash); i++) snprintf(hex + i * 2, 3, "%02x", hash[i]);
    mbedtls_x509_time t = cert.valid_to;
    snprintf(expiry, sizeof(expiry), "%04d-%02d-%02dT%02d:%02d:%02dZ", t.year, t.mon, t.day, t.hour, t.min, t.sec);
    cJSON *out = cJSON_CreateObject();
    cJSON_AddStringToObject(out, "sha256", hex);
    cJSON_AddStringToObject(out, "expires_utc", expiry);
    if (include_pem) cJSON_AddStringToObject(out, "certificate", (const char *)pair->cert);
    mbedtls_x509_crt_free(&cert);
    return out;
}

cJSON *http_tls_get(const cJSON *args, char *err, size_t n)
{
    http_tls_pair_t pair = {0};
    cfg_lock();
    bool ok = http_tls_load(&pair, err, n);
    cfg_unlock();
    if (!ok) return NULL;
    cJSON *out = metadata(&pair, cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "include_pem")));
    http_tls_pair_free(&pair);
    return out;
}

static bool dns_name(const char *name)
{
    if (!name || !*name || strlen(name) > 50) return false;
    const char *start = name;
    for (const char *p = name; ; p++) {
        char c = *p;
        if (!c || c == '.') {
            if (p == start || *start == '-' || p[-1] == '-') return false;
            if (!c) return true;
            start = p + 1;
        } else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '-')) return false;
    }
}

static bool generate_pair(http_tls_pair_t *pair, const char *host, time_t now)
{
    const time_t end = now + 365LL * 86400;
    const time_t start = now - 300;
    struct tm utc;
    char before[16], after[16], dn[64];
    if (!gmtime_r(&start, &utc) || !strftime(before, sizeof(before), "%Y%m%d%H%M%S", &utc) ||
        !gmtime_r(&end, &utc) || !strftime(after, sizeof(after), "%Y%m%d%H%M%S", &utc)) return false;
    snprintf(dn, sizeof(dn), "CN=%s", host);
    /* DER GeneralNames: one dNSName for the configured host, plus its mDNS name
     * when the configured host is a single label. */
    unsigned char san[120];
    size_t len = strlen(host), pos = 2;
    san[0] = 0x30;
    san[pos++] = 0x82;
    san[pos++] = len;
    memcpy(san + pos, host, len);
    pos += len;
    if (!strchr(host, '.')) {
        san[pos++] = 0x82;
        san[pos++] = len + 6;
        memcpy(san + pos, host, len);
        pos += len;
        memcpy(san + pos, ".local", 6);
        pos += 6;
    }
    san[1] = pos - 2;
    unsigned char serial[16];
    esp_fill_random(serial, sizeof(serial));
    serial[0] = (serial[0] & 0x7f) | 1;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);
    pair->cert_len = 2048;
    pair->key_len = 512;
    pair->cert = http_buffer_alloc(pair->cert_len);
    pair->key = http_buffer_alloc(pair->key_len);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &key);
    bool ok = pair->cert && pair->key &&
              mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
              mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), random_bytes, NULL) == 0 &&
              mbedtls_x509write_crt_set_subject_name(&crt, dn) == 0 &&
              mbedtls_x509write_crt_set_issuer_name(&crt, dn) == 0 &&
              mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) == 0 &&
              mbedtls_x509write_crt_set_validity(&crt, before, after) == 0 &&
              mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1) == 0 &&
              mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) == 0 &&
              mbedtls_x509write_crt_set_extension(&crt, MBEDTLS_OID_SUBJECT_ALT_NAME,
                                                MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), 0, san, pos) == 0 &&
              mbedtls_x509write_crt_pem(&crt, pair->cert, pair->cert_len, random_bytes, NULL) == 0 &&
              mbedtls_pk_write_key_pem(&key, pair->key, pair->key_len) == 0;
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    if (ok) {
        pair->cert_len = strlen((const char *)pair->cert) + 1;
        size_t key_len = strlen((const char *)pair->key) + 1;
        mbedtls_platform_zeroize(pair->key + key_len, pair->key_len - key_len);
        pair->key_len = key_len;
    }
    return ok;
}

cJSON *http_tls_generate(const cJSON *args, char *err, size_t n)
{
    net_status_t net;
    net_get_status(&net);
    const char *host = cfg_str_of(args, "hostname", net.hostname);
    const cJSON *timestamp = cJSON_GetObjectItemCaseSensitive(args, "unix_time");
    double now = timestamp && cJSON_IsNumber(timestamp) ? timestamp->valuedouble : (double)time(NULL);
    if (!dns_name(host) || now < 1704067200.0 || now >= 4102444800.0 ||
        (timestamp && (!cJSON_IsNumber(timestamp) || now != (double)(time_t)now))) {
        fail(err, n, "valid DNS hostname and UTC Unix time in seconds required");
        return NULL;
    }
    http_tls_pair_t pair = {0};
    cJSON *out = NULL;
    if (!generate_pair(&pair, host, (time_t)now)) fail(err, n, "certificate generation failed");
    else if (store_pair(&pair, cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "replace")), err, n))
        out = metadata(&pair, true);
    http_tls_pair_free(&pair);
    return out;
}

static bool usb_read(void *data, size_t n, int64_t deadline)
{
    unsigned char *out = data;
    while (n && esp_timer_get_time() < deadline) {
        int got = usb_serial_jtag_read_bytes(out, n, pdMS_TO_TICKS(100));
        if (got > 0) { out += got; n -= got; }
    }
    return n == 0;
}

static void usb_provision(void *arg)
{
    /* MCP only arms the window. The local port receives exact byte counts and never
     * echoes the PEM data; the driver is uninstalled on the core that installed it. */
    const bool replace = arg != NULL;
    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 256, .rx_buffer_size = 2048};
    http_tls_pair_t pair = {0};
    char err[128] = "invalid or incomplete USB provisioning data";
    bool ok = false;
    bool installed = usb_serial_jtag_driver_install(&usb) == ESP_OK;
    if (installed) {
        usb_serial_jtag_vfs_use_driver();
        int64_t deadline = esp_timer_get_time() + USB_TIMEOUT_US;
        puts("HTTP_SIM_TLS READY");
        fflush(stdout);
        char line[64] = "";
        size_t i = 0, cert = 0, key = 0;
        while (i < sizeof(line) - 1 && usb_read(&line[i], 1, deadline) && line[i] != '\n') i++;
        bool complete = i < sizeof(line) - 1 && line[i] == '\n';
        line[i] = 0;
        char extra;
        if (complete && sscanf(line, "HTTP_SIM_TLS %zu %zu %c", &cert, &key, &extra) == 2 &&
            cert > 0 && cert < CERT_MAX && key > 0 && key < KEY_MAX) {
            pair.cert_len = cert + 1;
            pair.key_len = key + 1;
            pair.cert = http_buffer_alloc(pair.cert_len);
            pair.key = http_buffer_alloc(pair.key_len);
            if (pair.cert && pair.key && usb_read(pair.cert, cert, deadline) && usb_read(pair.key, key, deadline) &&
                !memchr(pair.cert, 0, cert) && !memchr(pair.key, 0, key)) {
                pair.cert[cert] = pair.key[key] = 0;
                ok = store_pair(&pair, replace, err, sizeof(err));
            }
        }
    } else snprintf(err, sizeof(err), "USB Serial/JTAG could not be opened");
    http_tls_pair_free(&pair);
    if (ok) puts("HTTP_SIM_TLS OK");
    else printf("HTTP_SIM_TLS ERROR %s\n", err);
    fflush(stdout);
    if (installed) {
        usb_serial_jtag_wait_tx_done(pdMS_TO_TICKS(500));
        usb_serial_jtag_vfs_use_nonblocking();
        usb_serial_jtag_driver_uninstall();
    }
    cfg_lock();
    s_usb_pending = false;
    cfg_unlock();
    vTaskDelete(NULL);
}

cJSON *http_tls_arm_usb(const cJSON *args, char *err, size_t n)
{
    cfg_lock();
    bool ok = false;
    if (!cfg_storage_ok()) fail(err, n, "LittleFS is unavailable");
    else if (http_sim_tls_active()) fail(err, n, "disable HTTPS before provisioning an identity");
    else if (s_usb_pending) fail(err, n, "USB provisioning is already armed");
    else {
        void *replace = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "replace")) ? (void *)1 : NULL;
        ok = xTaskCreatePinnedToCore(usb_provision, "http_tls_usb", 6144, replace, 3, NULL, 0) == pdPASS;
        if (ok) s_usb_pending = true;
        else fail(err, n, "could not start USB provisioning");
    }
    cfg_unlock();
    if (!ok) return NULL;
    cJSON *out = cJSON_CreateObject();
    cJSON_AddNumberToObject(out, "timeout_s", USB_TIMEOUT_US / 1000000);
    return out;
}
