#include "board.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_littlefs.h"
#include "config_store.h"
#include "mib.h"
#include "mib_value.h"
#include "snmp_types.h"
#include "events.h"

static const char *TAG = "cfg";

#define CFG_PATH     "/littlefs/config.json"
#define CFG_TMP_PATH "/littlefs/config.tmp"
#define CFG_MAX_SIZE (48 * 1024)
#define MAX_LISTENERS 8

extern const char s_defaults_json[] asm("_binary_config_json_start");

static SemaphoreHandle_t s_mutex;
static cJSON *s_root;
static bool s_dirty;
static bool s_storage_ok;
static const char *s_source = "defaults";
static cfg_listener_t s_listeners[MAX_LISTENERS];
static int s_nlisteners;

void cfg_lock(void)   { xSemaphoreTakeRecursive(s_mutex, portMAX_DELAY); }
void cfg_unlock(void) { xSemaphoreGiveRecursive(s_mutex); }
cJSON *cfg_root(void) { return s_root; }
const char *cfg_source(void) { return s_source; }
bool cfg_storage_ok(void) { return s_storage_ok; }
bool cfg_dirty(void) { return s_dirty; }

void cfg_add_listener(cfg_listener_t fn)
{
    if (s_nlisteners < MAX_LISTENERS) s_listeners[s_nlisteners++] = fn;
}

/* Every caller swaps in a new tree, and the MIB view holds pointers into the old one,
 * so a structural change always requires a MIB rebuild. */
static void notify(unsigned changes)
{
    if (changes != CFG_CH_VALUES) changes |= CFG_CH_MIB;
    for (int i = 0; i < s_nlisteners; i++) s_listeners[i](changes);
}

void cfg_changed(unsigned changes)
{
    cfg_lock();
    s_dirty = true;
    notify(changes);
    cfg_unlock();
}

/* ---------- path helpers ---------- */

const cJSON *cfg_get(const char *path)
{
    const cJSON *node = s_root;
    char key[32];
    while (node && path && *path) {
        const char *dot = strchr(path, '.');
        size_t n = dot ? (size_t)(dot - path) : strlen(path);
        if (n >= sizeof(key)) return NULL;
        memcpy(key, path, n); key[n] = 0;
        node = cJSON_GetObjectItemCaseSensitive(node, key);
        path = dot ? dot + 1 : NULL;
    }
    return node;
}

const char *cfg_str(const char *path, const char *def)
{
    const cJSON *j = cfg_get(path);
    return cJSON_IsString(j) ? j->valuestring : def;
}

int cfg_int(const char *path, int def)
{
    const cJSON *j = cfg_get(path);
    return cJSON_IsNumber(j) ? j->valueint : def;
}

bool cfg_bool(const char *path, bool def)
{
    const cJSON *j = cfg_get(path);
    return cJSON_IsBool(j) ? cJSON_IsTrue(j) : def;
}

/* ---------- validation ---------- */

#define ERR(...) do { snprintf(err, n, __VA_ARGS__); return false; } while (0)

static bool opt_string(const cJSON *obj, const char *key, size_t maxlen, const char *ctx, char *err, size_t n)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!j) return true;
    if (!cJSON_IsString(j)) ERR("%s.%s: must be a string", ctx, key);
    if (strlen(j->valuestring) > maxlen) ERR("%s.%s: longer than %u chars", ctx, key, (unsigned)maxlen);
    return true;
}

static bool opt_int(const cJSON *obj, const char *key, int lo, int hi, const char *ctx, char *err, size_t n)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!j) return true;
    if (!cJSON_IsNumber(j) || j->valuedouble != (double)j->valueint || j->valueint < lo || j->valueint > hi)
        ERR("%s.%s: must be an integer %d..%d", ctx, key, lo, hi);
    return true;
}

static bool opt_object(const cJSON *obj, const char *key, const cJSON **out, char *err, size_t n)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(obj, key);
    *out = j;
    if (j && !cJSON_IsObject(j)) ERR("%s: must be an object", key);
    return true;
}

static bool one_of(const char *s, const char *const *list)
{
    for (; *list; list++) if (strcmp(s, *list) == 0) return true;
    return false;
}

/* agent.communities: [{name, access ro|rw}] (legacy {read, write} object still accepted) */
static bool validate_communities(const cJSON *comm, char *err, size_t n)
{
    if (!comm) return true;
    if (cJSON_IsObject(comm)) {
        if (!(opt_string(comm, "read", 32, "agent.communities", err, n) && opt_string(comm, "write", 32, "agent.communities", err, n)))
            return false;
        if (strlen(cfg_str_of(comm, "read", "public")) == 0) ERR("agent.communities.read: must not be empty");
        return true;
    }
    if (!cJSON_IsArray(comm)) ERR("agent.communities: must be an array of {name, access}");
    if (cJSON_GetArraySize(comm) > CFG_MAX_COMMUNITIES) ERR("agent.communities: at most %d communities", CFG_MAX_COMMUNITIES);
    static const char *const access[] = {"ro", "rw", NULL};
    int i = 0;
    const cJSON *c;
    cJSON_ArrayForEach(c, comm) {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(c, "name");
        if (!cJSON_IsObject(c) || !cJSON_IsString(name) || !*name->valuestring || strlen(name->valuestring) > 32)
            ERR("agent.communities[%d].name: 1..32 chars required", i);
        for (const char *p = name->valuestring; *p; p++)
            if (*p < 0x21 || *p > 0x7e) ERR("agent.communities[%d].name: printable ASCII without spaces", i);
        for (const cJSON *o = comm->child; o != c; o = o->next) {
            const cJSON *on = cJSON_GetObjectItemCaseSensitive(o, "name");
            if (cJSON_IsString(on) && !strcmp(on->valuestring, name->valuestring))
                ERR("agent.communities: duplicate community '%s'", name->valuestring);
        }
        if (!one_of(cfg_str_of(c, "access", "ro"), access)) ERR("agent.communities[%d].access: ro|rw", i);
        i++;
    }
    return true;
}

static bool validate_v3(const cJSON *v3, char *err, size_t n)
{
    if (!v3) return true;
    if (!cJSON_IsObject(v3)) ERR("agent.v3: must be an object");
    const cJSON *eid = cJSON_GetObjectItemCaseSensitive(v3, "engine_id");
    if (eid) {
        if (!cJSON_IsString(eid)) ERR("agent.v3.engine_id: must be a hex string");
        size_t l = strlen(eid->valuestring);
        if (l && (l % 2 || l < 10 || l > 64 || strspn(eid->valuestring, "0123456789abcdefABCDEF") != l))
            ERR("agent.v3.engine_id: must be empty or 5..32 bytes of hex");
    }
    const cJSON *users = cJSON_GetObjectItemCaseSensitive(v3, "users");
    if (!users) return true;
    if (!cJSON_IsArray(users)) ERR("agent.v3.users: must be an array");
    if (cJSON_GetArraySize(users) > 8) ERR("agent.v3.users: at most 8 users");
    static const char *const auths[] = {"none", "md5", "sha", NULL};
    static const char *const privs[] = {"none", "des", "aes128", NULL};
    static const char *const access[] = {"ro", "rw", NULL};
    int i = 0;
    const cJSON *u;
    cJSON_ArrayForEach(u, users) {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(u, "name");
        if (!cJSON_IsString(name) || !*name->valuestring || strlen(name->valuestring) > 32)
            ERR("agent.v3.users[%d].name: 1..32 chars required", i);
        for (const cJSON *o = users->child; o != u; o = o->next) {
            const cJSON *on = cJSON_GetObjectItemCaseSensitive(o, "name");
            if (cJSON_IsString(on) && strcmp(on->valuestring, name->valuestring) == 0)
                ERR("agent.v3.users: duplicate user '%s'", name->valuestring);
        }
        const char *auth = cfg_str_of(u, "auth", "none");
        const char *priv = cfg_str_of(u, "priv", "none");
        if (!one_of(auth, auths)) ERR("agent.v3.users[%d].auth: none|md5|sha (SHA-2 is not supported by lwIP)", i);
        if (!one_of(priv, privs)) ERR("agent.v3.users[%d].priv: none|des|aes128", i);
        if (!one_of(cfg_str_of(u, "access", "ro"), access)) ERR("agent.v3.users[%d].access: ro|rw", i);
        if (strcmp(priv, "none") && !strcmp(auth, "none")) ERR("agent.v3.users[%d]: privacy requires authentication", i);
        if (strcmp(auth, "none") && strlen(cfg_str_of(u, "auth_pass", "")) < 8)
            ERR("agent.v3.users[%d].auth_pass: at least 8 chars", i);
        if (strcmp(priv, "none") && strlen(cfg_str_of(u, "priv_pass", "")) < 8)
            ERR("agent.v3.users[%d].priv_pass: at least 8 chars", i);
        i++;
    }
    return true;
}

const char *cfg_str_of(const cJSON *obj, const char *key, const char *def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(j) ? j->valuestring : def;
}

bool cfg_validate(const cJSON *root, char *err, size_t n)
{
    if (!cJSON_IsObject(root)) ERR("config must be a JSON object");
    const cJSON *sec;

    if (!opt_object(root, "device", &sec, err, n)) return false;
    if (sec && !(opt_string(sec, "name", 64, "device", err, n) && opt_string(sec, "location", 128, "device", err, n) &&
                 opt_string(sec, "contact", 128, "device", err, n) && opt_string(sec, "descr", 128, "device", err, n)))
        return false;

    if (!opt_object(root, "mcp", &sec, err, n)) return false;
    if (sec && !opt_int(sec, "port", 1, 65535, "mcp", err, n)) return false;

    if (!opt_object(root, "agent", &sec, err, n)) return false;
    if (sec) {
        if (!opt_int(sec, "port", 1, 65535, "agent", err, n)) return false;
        const cJSON *eo = cJSON_GetObjectItemCaseSensitive(sec, "enterprise_oid");
        snmp_oid_t oid;
        if (eo && (!cJSON_IsString(eo) || !oid_parse(eo->valuestring, &oid)))
            ERR("agent.enterprise_oid: must be a dotted OID");
        const cJSON *vers = cJSON_GetObjectItemCaseSensitive(sec, "allow_versions");
        if (vers) {
            static const char *const vl[] = {"v1", "v2c", "v3", NULL};
            const cJSON *v;
            if (!cJSON_IsArray(vers)) ERR("agent.allow_versions: must be an array");
            cJSON_ArrayForEach(v, vers) {
                if (!cJSON_IsString(v) || !one_of(v->valuestring, vl)) ERR("agent.allow_versions: items are v1|v2c|v3");
            }
        }
        if (!validate_communities(cJSON_GetObjectItemCaseSensitive(sec, "communities"), err, n)) return false;
        if (!validate_v3(cJSON_GetObjectItemCaseSensitive(sec, "v3"), err, n)) return false;
    }

    if (!mib_build(root, NULL, err, n)) return false;

    if (!opt_object(root, "display", &sec, err, n)) return false;
    if (sec && !(opt_int(sec, "sda", 0, BOARD_GPIO_MAX, "display", err, n) && opt_int(sec, "scl", 0, BOARD_GPIO_MAX, "display", err, n) &&
                 opt_int(sec, "width", 8, 128, "display", err, n) && opt_int(sec, "height", 8, 64, "display", err, n) &&
                 opt_int(sec, "x_offset", 0, 120, "display", err, n) && opt_int(sec, "y_offset", 0, 56, "display", err, n)))
        return false;

    if (!opt_object(root, "logging", &sec, err, n)) return false;
    if (sec) {
        static const char *const lv[] = {"none", "error", "warn", "info", "debug", "verbose", NULL};
        const cJSON *l = cJSON_GetObjectItemCaseSensitive(sec, "level");
        if (l && (!cJSON_IsString(l) || !one_of(l->valuestring, lv))) ERR("logging.level: none|error|warn|info|debug|verbose");
        const cJSON *levels = cJSON_GetObjectItemCaseSensitive(sec, "levels");
        if (levels) {
            if (!cJSON_IsObject(levels)) ERR("logging.levels: must be an object");
            const cJSON *t;
            cJSON_ArrayForEach(t, levels) {
                if (!cJSON_IsString(t) || !one_of(t->valuestring, lv)) ERR("logging.levels.%s: invalid level", t->string);
            }
        }
    }
    return true;
}

/* ---------- load / save ---------- */

static char *read_file(const char *path, char *err, size_t n)
{
    FILE *f = fopen(path, "r");
    if (!f) { snprintf(err, n, "cannot open %s", path); return NULL; }
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size <= 0 || st.st_size > CFG_MAX_SIZE) {
        fclose(f);
        snprintf(err, n, "%s: invalid size", path);
        return NULL;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { fclose(f); snprintf(err, n, "out of memory"); return NULL; }
    size_t got = fread(buf, 1, (size_t)st.st_size, f);
    fclose(f);
    buf[got] = 0;
    return buf;
}

static cJSON *parse_and_validate(const char *text, char *err, size_t n)
{
    const char *where = NULL;
    cJSON *root = cJSON_ParseWithOpts(text, &where, false);
    if (!root) {
        snprintf(err, n, "JSON parse error near offset %d", where ? (int)(where - text) : -1);
        return NULL;
    }
    if (!cfg_validate(root, err, n)) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

static cJSON *load_defaults(void)
{
    char err[160];
    cJSON *root = parse_and_validate(s_defaults_json, err, sizeof(err));
    if (!root) {
        ESP_LOGE(TAG, "built-in defaults invalid: %s", err);
        root = cJSON_CreateObject();
    }
    return root;
}

static void install(cJSON *root, const char *source, unsigned changes)
{
    cfg_lock();
    cJSON *old = s_root;
    s_root = root;
    s_source = source;
    notify(changes);
    cJSON_Delete(old);
    cfg_unlock();
}

static cJSON *load_from_flash(char *err, size_t n)
{
    if (!s_storage_ok) { snprintf(err, n, "storage not mounted"); return NULL; }
    char *text = read_file(CFG_PATH, err, n);
    if (!text) return NULL;
    cJSON *root = parse_and_validate(text, err, n);
    free(text);
    return root;
}

esp_err_t cfg_init(void)
{
    s_mutex = xSemaphoreCreateRecursiveMutex();
    esp_vfs_littlefs_conf_t conf = {
        .base_path = "/littlefs",
        .partition_label = "littlefs",
        .format_if_mount_failed = false,   /* never write flash implicitly */
    };
    esp_err_t e = esp_vfs_littlefs_register(&conf);
    s_storage_ok = (e == ESP_OK);
    if (!s_storage_ok) {
        ESP_LOGE(TAG, "LittleFS mount failed: %s", esp_err_to_name(e));
        events_post(EV_CFG_ERROR, "FS MOUNT FAIL");
    }

    char err[160] = "";
    cJSON *root = load_from_flash(err, sizeof(err));
    if (root) {
        ESP_LOGI(TAG, "config loaded from %s", CFG_PATH);
        s_root = root;
        s_source = "flash";
        events_post(EV_CFG_LOADED, "CFG LOADED");
    } else {
        ESP_LOGW(TAG, "using built-in defaults (%s)", err);
        s_root = load_defaults();
        s_source = "defaults";
        events_post(EV_CFG_ERROR, "CFG DEFAULTS");
    }
    s_dirty = false;
    return ESP_OK;
}

bool cfg_replace(cJSON *candidate, unsigned changes, char *err, size_t n)
{
    if (!cfg_validate(candidate, err, n)) return false;
    cfg_lock();
    cJSON *old = s_root;
    s_root = candidate;
    s_dirty = true;
    notify(changes);
    cJSON_Delete(old);
    cfg_unlock();
    return true;
}

void cfg_json_merge(cJSON *target, const cJSON *patch)
{
    const cJSON *p;
    cJSON_ArrayForEach(p, patch) {
        if (cJSON_IsNull(p)) {
            cJSON_DeleteItemFromObjectCaseSensitive(target, p->string);
        } else if (cJSON_IsObject(p)) {
            cJSON *t = cJSON_GetObjectItemCaseSensitive(target, p->string);
            if (!cJSON_IsObject(t)) {
                t = cJSON_CreateObject();
                if (cJSON_HasObjectItem(target, p->string)) cJSON_ReplaceItemInObjectCaseSensitive(target, p->string, t);
                else cJSON_AddItemToObject(target, p->string, t);
            }
            cfg_json_merge(t, p);
        } else {
            cJSON *dup = cJSON_Duplicate(p, true);
            if (cJSON_HasObjectItem(target, p->string)) cJSON_ReplaceItemInObjectCaseSensitive(target, p->string, dup);
            else cJSON_AddItemToObject(target, p->string, dup);
        }
    }
}

static unsigned section_change(const char *section)
{
    if (!section) return CFG_CH_ALL;
    if (!strcmp(section, "device")) return CFG_CH_DEVICE;
    if (!strcmp(section, "agent")) return CFG_CH_AGENT | CFG_CH_V3 | CFG_CH_MIB;
    if (!strcmp(section, "mib")) return CFG_CH_MIB;
    if (!strcmp(section, "display")) return CFG_CH_DISPLAY;
    if (!strcmp(section, "logging")) return CFG_CH_LOG;
    if (!strcmp(section, "mcp")) return CFG_CH_MCP;
    return CFG_CH_ALL;
}

bool cfg_merge_patch(const char *section, const cJSON *patch, char *err, size_t n)
{
    if (!cJSON_IsObject(patch)) { snprintf(err, n, "patch must be a JSON object"); return false; }
    cfg_lock();
    cJSON *copy = cJSON_Duplicate(s_root, true);
    cJSON *target = copy;
    if (section && *section) {
        target = cJSON_GetObjectItemCaseSensitive(copy, section);
        if (!cJSON_IsObject(target)) {
            target = cJSON_CreateObject();
            if (cJSON_HasObjectItem(copy, section)) cJSON_ReplaceItemInObjectCaseSensitive(copy, section, target);
            else cJSON_AddItemToObject(copy, section, target);
        }
    }
    cfg_json_merge(target, patch);
    bool ok = cfg_replace(copy, section_change(section), err, n);
    if (!ok) cJSON_Delete(copy);
    cfg_unlock();
    return ok;
}

esp_err_t cfg_save(char *err, size_t n)
{
    if (!s_storage_ok) { snprintf(err, n, "LittleFS not mounted; cannot save"); return ESP_ERR_INVALID_STATE; }
    cfg_lock();
    char *text = cJSON_Print(s_root);
    cfg_unlock();
    if (!text) { snprintf(err, n, "out of memory"); return ESP_ERR_NO_MEM; }
    size_t len = strlen(text);
    esp_err_t res = ESP_OK;
    FILE *f = fopen(CFG_TMP_PATH, "w");
    if (!f) {
        snprintf(err, n, "cannot create %s", CFG_TMP_PATH);
        res = ESP_FAIL;
    } else {
        bool ok = fwrite(text, 1, len, f) == len && fflush(f) == 0 && fsync(fileno(f)) == 0;
        fclose(f);
        if (!ok || rename(CFG_TMP_PATH, CFG_PATH) != 0) {
            unlink(CFG_TMP_PATH);
            snprintf(err, n, "write/rename failed");
            res = ESP_FAIL;
        }
    }
    cJSON_free(text);
    if (res == ESP_OK) {
        cfg_lock();
        s_dirty = false;
        s_source = "flash";
        cfg_unlock();
        ESP_LOGI(TAG, "config saved (%u bytes)", (unsigned)len);
        events_post(EV_CFG_SAVED, "CONFIG SAVED");
    } else {
        ESP_LOGE(TAG, "save failed: %s", err);
        events_post(EV_CFG_ERROR, "SAVE FAILED");
    }
    return res;
}

bool cfg_reload(char *err, size_t n)
{
    cJSON *root = load_from_flash(err, n);
    if (!root) return false;
    install(root, "flash", CFG_CH_ALL);
    cfg_lock();
    s_dirty = false;
    cfg_unlock();
    events_post(EV_CFG_LOADED, "CFG RELOADED");
    return true;
}

void cfg_factory_reset(void)
{
    install(load_defaults(), "defaults", CFG_CH_ALL);
    cfg_lock();
    s_dirty = true;
    cfg_unlock();
    ESP_LOGW(TAG, "factory defaults loaded into RAM (not saved)");
    events_post(EV_CFG_LOADED, "DEFAULTS (RAM)");
}
