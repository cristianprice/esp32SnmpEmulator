#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_heap_caps.h"
#include "esp_littlefs.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/base64.h"
#include "config_store.h"
#include "http_payload.h"

#define PAYLOAD_DIR "/littlefs/http_payloads"
#define UPLOAD_TMP PAYLOAD_DIR "/upload.tmp"
#define ID_LEN 24
#define FLASH_RESERVE (128 * 1024)
#define FILE_LIMIT 64
#define UPLOAD_IDLE_US (120LL * 1000000)

static SemaphoreHandle_t s_lock;
/* Deletion takes the config lock and then this lock. Handlers pin before reading the
 * route snapshot and never take the config lock, so even retired snapshots stay readable. */
static unsigned s_pins;
static struct {
    char id[ID_LEN + 1];
    size_t size, offset;
    int64_t touched;
} s_upload;

bool http_payload_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    return s_lock != NULL;
}

void *http_buffer_alloc(size_t size)
{
    void *p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(size);
}

static void lock(void) { xSemaphoreTake(s_lock, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGive(s_lock); }

void http_payload_pin(void)
{
    lock();
    s_pins++;
    unlock();
}

void http_payload_unpin(void)
{
    lock();
    s_pins--;
    unlock();
}

static bool valid_id(const char *id)
{
    return id && strlen(id) == ID_LEN && strspn(id, "0123456789abcdef") == ID_LEN;
}

static bool payload_path(const char *id, char *path, size_t size)
{
    if (!valid_id(id)) return false;
    snprintf(path, size, PAYLOAD_DIR "/%s", id);
    return true;
}

bool http_payload_exists(const char *id)
{
    char path[sizeof(PAYLOAD_DIR) + ID_LEN + 1];
    struct stat st;
    return payload_path(id, path, sizeof(path)) && stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

FILE *http_payload_open(const char *id)
{
    char path[sizeof(PAYLOAD_DIR) + ID_LEN + 1];
    return payload_path(id, path, sizeof(path)) ? fopen(path, "rb") : NULL;
}

size_t http_payload_available(void)
{
    /* Leave room for the atomic config rewrite and LittleFS metadata/COW blocks. */
    size_t total, used;
    if (!cfg_storage_ok() || esp_littlefs_info("littlefs", &total, &used) != ESP_OK ||
        used >= total || total - used <= FLASH_RESERVE) return 0;
    return total - used - FLASH_RESERVE;
}

static cJSON *error(char *err, size_t n, const char *message)
{
    snprintf(err, n, "%s", message);
    return NULL;
}

static bool storage_ready(char *err, size_t n)
{
    if (s_lock && cfg_storage_ok()) return true;
    error(err, n, "LittleFS payload storage is unavailable");
    return false;
}

static bool integer(const cJSON *args, const char *key, int *value)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(args, key);
    if (!cJSON_IsNumber(j) || j->valueint < 0 || j->valuedouble != j->valueint) return false;
    *value = j->valueint;
    return true;
}

static cJSON *upload_status(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "id", s_upload.id);
    cJSON_AddNumberToObject(o, "offset", s_upload.offset);
    cJSON_AddNumberToObject(o, "size", s_upload.size);
    return o;
}

static bool upload_matches(const cJSON *args)
{
    return s_upload.id[0] && !strcmp(cfg_str_of(args, "id", ""), s_upload.id) &&
           esp_timer_get_time() - s_upload.touched < UPLOAD_IDLE_US;
}

static void cancel_upload(void)
{
    unlink(UPLOAD_TMP);
    memset(&s_upload, 0, sizeof(s_upload));
}

cJSON *http_payload_begin(const cJSON *args, char *err, size_t n)
{
    int size;
    if (!storage_ready(err, n)) return NULL;
    if (!integer(args, "size", &size)) return error(err, n, "size must be a nonnegative integer");
    lock();
    cJSON *out = NULL;
    if (s_upload.id[0] && esp_timer_get_time() - s_upload.touched < UPLOAD_IDLE_US) {
        error(err, n, "an upload is already active");
        goto done;
    }
    if (mkdir(PAYLOAD_DIR, 0755) != 0 && errno != EEXIST) {
        error(err, n, "cannot create the payload directory");
        goto done;
    }
    cancel_upload();
    DIR *dir = opendir(PAYLOAD_DIR);
    if (!dir) {
        error(err, n, "cannot open the payload directory");
        goto done;
    }
    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) count += valid_id(entry->d_name);
    closedir(dir);
    if (count >= FILE_LIMIT || (size_t)size >= http_payload_available()) {
        error(err, n, "payload storage quota exceeded; remove unused payloads");
        goto done;
    }
    FILE *f = fopen(UPLOAD_TMP, "wb");
    if (!f || fclose(f) != 0) {
        cancel_upload();
        error(err, n, "cannot start the upload");
        goto done;
    }
    do {
        snprintf(s_upload.id, sizeof(s_upload.id), "%08lx%08lx%08lx",
                 (unsigned long)esp_random(), (unsigned long)esp_random(), (unsigned long)esp_random());
    } while (http_payload_exists(s_upload.id));
    s_upload.size = size;
    s_upload.touched = esp_timer_get_time();
    out = upload_status();
done:
    unlock();
    return out;
}

cJSON *http_payload_append(const cJSON *args, char *err, size_t n)
{
    int offset;
    const char *data = cfg_str_of(args, "base64", NULL);
    if (!storage_ready(err, n)) return NULL;
    if (!integer(args, "offset", &offset) || !data || strlen(data) > 4 * ((HTTP_PAYLOAD_CHUNK + 2) / 3))
        return error(err, n, "offset and up to 4096 base64-encoded bytes are required");
    lock();
    cJSON *out = NULL;
    if (!upload_matches(args) || (size_t)offset != s_upload.offset) {
        error(err, n, "upload ID or offset does not match the active upload");
        goto done;
    }
    unsigned char *buf = http_buffer_alloc(HTTP_PAYLOAD_CHUNK);
    size_t bytes = 0;
    if (!buf || mbedtls_base64_decode(buf, HTTP_PAYLOAD_CHUNK, &bytes, (const unsigned char *)data, strlen(data)) ||
        !bytes || bytes > s_upload.size - s_upload.offset || bytes >= http_payload_available()) {
        free(buf);
        error(err, n, "invalid chunk or payload storage quota exceeded");
        goto done;
    }
    /* Close each chunk instead of holding a LittleFS handle across MCP calls. */
    FILE *f = fopen(UPLOAD_TMP, "ab");
    bool ok = f && fwrite(buf, 1, bytes, f) == bytes;
    if (f && fclose(f) != 0) ok = false;
    free(buf);
    if (!ok) {
        cancel_upload();
        error(err, n, "flash write failed; upload canceled");
        goto done;
    }
    s_upload.offset += bytes;
    s_upload.touched = esp_timer_get_time();
    out = upload_status();
done:
    unlock();
    return out;
}

cJSON *http_payload_finish(const cJSON *args, char *err, size_t n)
{
    if (!storage_ready(err, n)) return NULL;
    lock();
    cJSON *out = NULL;
    if (!upload_matches(args) || s_upload.offset != s_upload.size) {
        error(err, n, "upload ID does not match or upload is incomplete");
    } else {
        char path[sizeof(PAYLOAD_DIR) + ID_LEN + 1];
        payload_path(s_upload.id, path, sizeof(path));
        FILE *f = fopen(UPLOAD_TMP, "r+b");
        struct stat st;
        bool ok = f && fstat(fileno(f), &st) == 0 && (size_t)st.st_size == s_upload.size &&
                  fsync(fileno(f)) == 0;
        if (f && fclose(f) != 0) ok = false;
        /* Only the final filename is visible to route validation and readers. */
        if (ok && rename(UPLOAD_TMP, path) == 0) out = upload_status();
        else error(err, n, "could not publish payload; upload canceled");
        cancel_upload();
    }
    unlock();
    return out;
}

cJSON *http_payload_abort(const cJSON *args, char *err, size_t n)
{
    if (!storage_ready(err, n)) return NULL;
    lock();
    bool ok = s_upload.id[0] && !strcmp(cfg_str_of(args, "id", ""), s_upload.id);
    if (ok) cancel_upload();
    unlock();
    if (!ok) return error(err, n, "upload ID does not match");
    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return out;
}

cJSON *http_payload_list(const cJSON *args, char *err, size_t n)
{
    if (!storage_ready(err, n)) return NULL;
    lock();
    cJSON *out = cJSON_CreateObject();
    cJSON *files = cJSON_AddArrayToObject(out, "payloads");
    cJSON_AddNumberToObject(out, "available_bytes", http_payload_available());
    DIR *dir = opendir(PAYLOAD_DIR);
    if (!dir && errno != ENOENT) {
        cJSON_Delete(out);
        out = error(err, n, "cannot list payloads");
    }
    if (dir) {
        struct dirent *entry;
        while ((entry = readdir(dir))) {
            char path[sizeof(PAYLOAD_DIR) + ID_LEN + 1];
            struct stat st;
            if (!payload_path(entry->d_name, path, sizeof(path)) || stat(path, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            cJSON *file = cJSON_CreateObject();
            cJSON_AddStringToObject(file, "id", entry->d_name);
            cJSON_AddNumberToObject(file, "size", st.st_size);
            cJSON_AddItemToArray(files, file);
        }
        closedir(dir);
    }
    unlock();
    return out;
}

cJSON *http_payload_remove(const cJSON *args, char *err, size_t n)
{
    if (!storage_ready(err, n)) return NULL;
    const char *id = cfg_str_of(args, "id", NULL);
    char path[sizeof(PAYLOAD_DIR) + ID_LEN + 1];
    if (!payload_path(id, path, sizeof(path))) return error(err, n, "valid payload ID required");
    cfg_lock();
    lock();
    bool ok = false;
    if (s_pins) error(err, n, "a response is in flight; retry when idle");
    else if (cfg_payload_can_remove(id, err, n)) {
        ok = unlink(path) == 0;
        if (!ok) error(err, n, "could not remove payload");
    }
    unlock();
    cfg_unlock();
    if (!ok) return NULL;
    cJSON *out = cJSON_CreateObject();
    cJSON_AddBoolToObject(out, "ok", true);
    return out;
}
