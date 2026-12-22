#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "config_store.h"
#include "http_payload.h"
#include "http_sim.h"
#include "http_sim_path.h"
#include "http_tls.h"
#include "mcp_server.h"
#include "socket_budget.h"

#define TAG "http_sim"
#define HTTP_SIM_DEFAULT_HTTP_PORT 80
#define HTTP_SIM_DEFAULT_HTTPS_PORT 443
#define HEADER_COUNT 6
#define HEADER_NAME_LEN 32
#define HEADER_VALUE_LEN 128
#define REQUEST_MAX 8192
#define IO_DEADLINE_US (10LL * 1000000)
#define RETIRE_DEPTH 6
#ifdef CONFIG_SPIRAM
#define ROUTE_LIMIT 24
#else
#define ROUTE_LIMIT 8
#endif
#define HTTP_CLIENTS SOCK_HTTP_SIM_CLIENTS     /* counted in socket_budget.h */

static const struct {
    const char *name;
    httpd_method_t method;
} methods[] = {
    {"GET", HTTP_GET}, {"HEAD", HTTP_HEAD}, {"POST", HTTP_POST}, {"PUT", HTTP_PUT},
    {"PATCH", HTTP_PATCH}, {"DELETE", HTTP_DELETE}, {"OPTIONS", HTTP_OPTIONS},
};

typedef struct {
    char path[HTTP_SIM_PATH_MAX + 1], payload[25];
    httpd_method_t method;
    int status;
    unsigned header_count;
    struct { char name[HEADER_NAME_LEN + 1], value[HEADER_VALUE_LEN + 1]; } headers[HEADER_COUNT];
} route_t;

typedef struct {
    /* The global pointer owns one reference; a request keeps its own through the send. */
    unsigned refs, count;
    route_t routes[];
} snapshot_t;

typedef struct {
    httpd_handle_t server;
    bool tls;
    uint16_t port;
    atomic_bool active;
} listener_t;

static SemaphoreHandle_t s_routes_lock;
static QueueHandle_t s_retire;
static snapshot_t *s_routes;
static listener_t *s_http, *s_https;
static atomic_uint s_requests, s_errors;
static uint16_t s_ctrl_port = 32900;
static char s_startup_error[160];

static const cJSON *item(const cJSON *j, const char *key)
{
    return cJSON_GetObjectItemCaseSensitive(j, key);
}

static bool fail(char *err, size_t n, const char *message)
{
    snprintf(err, n, "%s", message);
    return false;
}

static bool alnum(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static bool header_valid(const cJSON *h)
{
    if (!h->string || !*h->string || strlen(h->string) > HEADER_NAME_LEN || !cJSON_IsString(h) ||
        strlen(h->valuestring) > HEADER_VALUE_LEN) return false;
    for (const unsigned char *p = (const unsigned char *)h->string; *p; p++) {
        if (!alnum(*p) && !strchr("!#$%&'*+-.^_`|~", *p)) return false;
    }
    for (const unsigned char *p = (const unsigned char *)h->valuestring; *p; p++) {
        if ((*p < 0x20 && *p != '\t') || *p == 0x7f) return false;
    }
    static const char *const managed[] = {
        "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Upgrade", "Trailer",
    };
    for (size_t i = 0; i < sizeof(managed) / sizeof(*managed); i++) {
        if (!strcasecmp(h->string, managed[i])) return false;
    }
    return true;
}

static bool int_range(const cJSON *v, int min, int max)
{
    return cJSON_IsNumber(v) && v->valuedouble == v->valueint && v->valueint >= min && v->valueint <= max;
}

static int port_of(const cJSON *section, const char *key, int fallback)
{
    const cJSON *p = item(section, key);
    return cJSON_IsNumber(p) ? p->valueint : fallback;
}

static bool status_no_body(int status) { return status == 204 || status == 205 || status == 304; }

static bool known_fields(const cJSON *object, const char *const *allowed, size_t count)
{
    const cJSON *field;
    cJSON_ArrayForEach(field, object) {
        size_t i = 0;
        while (i < count && strcmp(field->string, allowed[i])) i++;
        if (i == count) return false;
        for (const cJSON *prev = object->child; prev != field; prev = prev->next)
            if (!strcmp(prev->string, field->string)) return false;
    }
    return true;
}

bool http_sim_validate(const cJSON *root, char *err, size_t n)
{
    static const char *const settings[] = {"http_enabled", "https_enabled", "http_port", "https_port", "routes"};
    static const char *const fields[] = {"name", "path", "method", "status", "headers", "payload"};
    const cJSON *sim = item(root, "http_sim");
    if (!sim) return true;
    if (!cJSON_IsObject(sim) || !known_fields(sim, settings, sizeof(settings) / sizeof(*settings)))
        return fail(err, n, "http_sim must be an object with unique, supported settings");
    const cJSON *http = item(sim, "http_enabled"), *https = item(sim, "https_enabled");
    const cJSON *hp = item(sim, "http_port"), *sp = item(sim, "https_port");
    if ((http && !cJSON_IsBool(http)) || (https && !cJSON_IsBool(https)))
        return fail(err, n, "http_sim enable flags must be boolean");
    if ((hp && !int_range(hp, 1, 65535)) || (sp && !int_range(sp, 1, 65535)))
        return fail(err, n, "http_sim ports must be integers between 1 and 65535");
    int mcp = port_of(item(root, "mcp"), "port", MCP_DEFAULT_PORT);
    int http_port = port_of(sim, "http_port", HTTP_SIM_DEFAULT_HTTP_PORT);
    int https_port = port_of(sim, "https_port", HTTP_SIM_DEFAULT_HTTPS_PORT);
    if ((cJSON_IsTrue(http) && http_port == mcp) || (cJSON_IsTrue(https) && https_port == mcp) ||
        (cJSON_IsTrue(http) && cJSON_IsTrue(https) && http_port == https_port))
        return fail(err, n, "http_sim listener ports must be distinct from each other and MCP");
    const cJSON *routes = item(sim, "routes");
    if (routes && (!cJSON_IsArray(routes) || cJSON_GetArraySize(routes) > ROUTE_LIMIT))
        return fail(err, n, "http_sim.routes must be an array within this board's route limit");
    const cJSON *r;
    cJSON_ArrayForEach(r, routes) {
        const char *name = cfg_str_of(r, "name", ""), *path = cfg_str_of(r, "path", "");
        const char *method = cfg_str_of(r, "method", "");
        const cJSON *status = item(r, "status"), *headers = item(r, "headers"), *payload = item(r, "payload");
        char normalized[HTTP_SIM_PATH_MAX + 1];
        if (!cJSON_IsObject(r) || !*name || strlen(name) > 32)
            return fail(err, n, "http_sim route names must have 1 to 32 bytes");
        if (!http_path_normalize(path, strlen(path), normalized) || http_path_reserved(normalized))
            return fail(err, n, "http_sim route path is invalid or starts with reserved /mcp prefix");
        size_t i = 0;
        while (i < sizeof(methods) / sizeof(*methods) && strcmp(method, methods[i].name)) i++;
        if (i == sizeof(methods) / sizeof(*methods)) return fail(err, n, "http_sim route method is unsupported");
        if (status && !int_range(status, 200, 599)) return fail(err, n, "http_sim status must be an integer from 200 to 599");
        if (item(r, "body")) return fail(err, n, "http_sim bodies must be uploaded to flash; specify a payload ID");
        if (!known_fields(r, fields, sizeof(fields) / sizeof(*fields)))
            return fail(err, n, "http_sim routes must use unique, supported fields");
        if (payload && (!cJSON_IsString(payload) || !http_payload_exists(payload->valuestring) ||
                        (status && status_no_body(status->valueint))))
            return fail(err, n, "http_sim payload must be a published ID and the status must allow a body");
        if (headers && !cJSON_IsObject(headers)) return fail(err, n, "http_sim route headers must be an object");
        unsigned count = 0;
        const cJSON *h;
        cJSON_ArrayForEach(h, headers) {
            if (++count > HEADER_COUNT || !header_valid(h))
                return fail(err, n, "http_sim route has too many headers or an invalid or managed header");
            for (const cJSON *prev = headers->child; prev != h; prev = prev->next) {
                if (!strcasecmp(prev->string, h->string))
                    return fail(err, n, "http_sim route header names must be unique");
            }
        }
        for (const cJSON *prev = routes->child; prev != r; prev = prev->next) {
            if (!strcmp(name, cfg_str_of(prev, "name", "")))
                return fail(err, n, "http_sim route names must be unique");
            if (!strcmp(method, cfg_str_of(prev, "method", ""))) {
                char other[HTTP_SIM_PATH_MAX + 1];
                const char *p = cfg_str_of(prev, "path", "");
                if (http_path_normalize(p, strlen(p), other) && !strcmp(normalized, other))
                    return fail(err, n, "http_sim route method and normalized path must be unique");
            }
        }
    }
    return true;
}

static snapshot_t *make_snapshot(const cJSON *routes)
{
    unsigned count = cJSON_GetArraySize(routes);
    snapshot_t *s = http_buffer_alloc(sizeof(*s) + count * sizeof(route_t));
    if (!s) return NULL;
    s->refs = 1;
    s->count = count;
    route_t *out = s->routes;
    const cJSON *r;
    cJSON_ArrayForEach(r, routes) {
        const char *p = cfg_str_of(r, "path", ""), *m = cfg_str_of(r, "method", "");
        http_path_normalize(p, strlen(p), out->path);
        for (size_t i = 0; i < sizeof(methods) / sizeof(*methods); i++)
            if (!strcmp(m, methods[i].name)) out->method = methods[i].method;
        out->status = port_of(r, "status", 200);
        strcpy(out->payload, cfg_str_of(r, "payload", ""));
        out->header_count = 0;
        const cJSON *h;
        cJSON_ArrayForEach(h, item(r, "headers")) {
            unsigned i = out->header_count++;
            strcpy(out->headers[i].name, h->string);
            strcpy(out->headers[i].value, h->valuestring);
        }
        out++;
    }
    return s;
}

static snapshot_t *get_routes(void)
{
    xSemaphoreTake(s_routes_lock, portMAX_DELAY);
    snapshot_t *routes = s_routes;
    if (routes) routes->refs++;
    xSemaphoreGive(s_routes_lock);
    return routes;
}

static void put_routes(snapshot_t *routes)
{
    if (!routes) return;
    xSemaphoreTake(s_routes_lock, portMAX_DELAY);
    bool last = --routes->refs == 0;
    xSemaphoreGive(s_routes_lock);
    if (last) free(routes);
}

static bool send_bytes(httpd_req_t *req, const void *buf, size_t n, int64_t deadline)
{
    const char *p = buf;
    while (n && esp_timer_get_time() < deadline) {
        int sent = httpd_send(req, p, n);
        if (sent <= 0) return false;
        p += sent;
        n -= sent;
    }
    return n == 0;
}

static const char *reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Content Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default: return "";
    }
}

static esp_err_t respond(httpd_req_t *req, int status, const route_t *route, const char *allow, bool close)
{
    FILE *f = NULL;
    char *buf = NULL;
    size_t length = 0;
    int64_t deadline = esp_timer_get_time() + IO_DEADLINE_US;
    if (route && route->payload[0]) {
        f = http_payload_open(route->payload);
        struct stat st;
        if (!f || fstat(fileno(f), &st) != 0 || st.st_size < 0 ||
            (req->method != HTTP_HEAD && st.st_size > 0 && !(buf = http_buffer_alloc(HTTP_PAYLOAD_CHUNK)))) {
            status = 503;
            route = NULL;
        } else length = st.st_size;
    }
    if (status >= 400) atomic_fetch_add(&s_errors, 1);
    /* Fixed-length framing also lets HEAD advertise the file size without sending it. */
    char line[HEADER_NAME_LEN + HEADER_VALUE_LEN + 48];
    int len = snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\n", status, reason(status));
    bool ok = send_bytes(req, line, len, deadline);
    if (status != 204 && status != 304) {
        len = snprintf(line, sizeof(line), "Content-Length: %zu\r\n", length);
        ok = ok && send_bytes(req, line, len, deadline);
    }
    if (allow) {
        len = snprintf(line, sizeof(line), "Allow: %s\r\n", allow);
        ok = ok && send_bytes(req, line, len, deadline);
    }
    if (route) {
        bool content_type = false;
        for (unsigned i = 0; i < route->header_count && ok; i++) {
            content_type |= !strcasecmp(route->headers[i].name, "Content-Type");
            len = snprintf(line, sizeof(line), "%s: %s\r\n", route->headers[i].name, route->headers[i].value);
            ok = send_bytes(req, line, len, deadline);
        }
        if (f && !content_type) {
            const char type[] = "Content-Type: application/octet-stream\r\n";
            ok = ok && send_bytes(req, type, sizeof(type) - 1, deadline);
        }
    }
    const char *ending = close ? "Connection: close\r\n\r\n" : "\r\n";
    ok = ok && send_bytes(req, ending, strlen(ending), deadline);
    if (f && buf) {
        while (ok && length) {
            size_t want = length < HTTP_PAYLOAD_CHUNK ? length : HTTP_PAYLOAD_CHUNK;
            size_t got = fread(buf, 1, want, f);
            ok = got == want && send_bytes(req, buf, got, deadline);
            length -= got;
        }
    }
    if (f) fclose(f);
    free(buf);
    if (!ok && status < 400) atomic_fetch_add(&s_errors, 1);
    return ok && !close ? ESP_OK : ESP_FAIL;
}

static esp_err_t dispatch(httpd_req_t *req)
{
    atomic_fetch_add(&s_requests, 1);
    listener_t *listener = req->user_ctx;
    if (!atomic_load(&listener->active)) return respond(req, 503, NULL, NULL, true);
    char path[HTTP_SIM_PATH_MAX + 1];
    if (!http_path_normalize(req->uri, strcspn(req->uri, "?"), path)) return respond(req, 400, NULL, NULL, true);
    if (http_path_reserved(path)) return respond(req, 404, NULL, NULL, true);
    if (req->content_len > REQUEST_MAX) return respond(req, 413, NULL, NULL, true);
    int64_t deadline = esp_timer_get_time() + IO_DEADLINE_US;
    for (size_t left = req->content_len; left;) {
        char discard[256];
        if (esp_timer_get_time() >= deadline) return ESP_FAIL;
        int got = httpd_req_recv(req, discard, left < sizeof(discard) ? left : sizeof(discard));
        if (got <= 0) return ESP_FAIL;
        left -= got;
    }
    /* Pin before acquiring the snapshot so deletion cannot race an older route. */
    http_payload_pin();
    snapshot_t *s = get_routes();
    const route_t *match = NULL, *head_fallback = NULL;
    bool allowed[sizeof(methods) / sizeof(*methods)] = {0};
    for (unsigned i = 0; s && i < s->count; i++) {
        const route_t *r = &s->routes[i];
        if (strcmp(path, r->path)) continue;
        if (req->method == r->method) { match = r; break; }
        if (r->method == HTTP_GET) {
            head_fallback = r;
            allowed[1] = true;
        }
        for (size_t j = 0; j < sizeof(methods) / sizeof(*methods); j++)
            if (r->method == methods[j].method) allowed[j] = true;
    }
    if (!match && req->method == HTTP_HEAD) match = head_fallback;
    char allow[48] = "";
    if (!match) {
        for (size_t i = 0; i < sizeof(methods) / sizeof(*methods); i++) {
            if (!allowed[i]) continue;
            if (*allow) strcat(allow, ", ");
            strcat(allow, methods[i].name);
        }
    }
    esp_err_t result = respond(req, match ? match->status : *allow ? 405 : 404, match,
                               *allow ? allow : NULL, false);
    put_routes(s);
    http_payload_unpin();
    return result;
}

static void stop_listener(listener_t *listener)
{
    if (!listener) return;
    esp_err_t e = listener->tls ? httpd_ssl_stop(listener->server) : httpd_stop(listener->server);
    if (e == ESP_OK) free(listener);
    else ESP_LOGE(TAG, "Could not stop listener on port %u: %s", listener->port, esp_err_to_name(e));
}

static void retire_task(void *arg)
{
    listener_t *listener;
    for (;;) {
        if (xQueueReceive(s_retire, &listener, portMAX_DELAY)) stop_listener(listener);
    }
}

static void configure_server(httpd_config_t *c, int port, bool tls)
{
    c->server_port = port;
    c->ctrl_port = s_ctrl_port++;
    if (s_ctrl_port == 33000) s_ctrl_port = 32900;
    c->max_open_sockets = tls ? SOCK_HTTPS_SIM_CLIENTS : HTTP_CLIENTS;
    c->max_uri_handlers = 1;
    c->uri_match_fn = httpd_uri_match_wildcard;
    c->lru_purge_enable = true;
    c->recv_wait_timeout = 2;
    c->send_wait_timeout = 2;
    c->stack_size = tls ? 8192 : 4096;
}

static listener_t *start_listener(int port, bool tls, char *err, size_t n)
{
    listener_t *listener = calloc(1, sizeof(*listener));
    if (!listener) { fail(err, n, "out of memory creating HTTP listener"); return NULL; }
    listener->port = port;
    listener->tls = tls;
    atomic_init(&listener->active, false);
    esp_err_t e;
    if (tls) {
        http_tls_pair_t pair = {0};
        if (!http_tls_load(&pair, err, n)) { free(listener); return NULL; }
        httpd_ssl_config_t c = HTTPD_SSL_CONFIG_DEFAULT();
        configure_server(&c.httpd, port, true);
        c.port_secure = port;
        c.servercert = pair.cert;
        c.servercert_len = pair.cert_len;
        c.prvtkey_pem = pair.key;
        c.prvtkey_len = pair.key_len;
        c.tls_handshake_timeout_ms = 3000;
        e = httpd_ssl_start(&listener->server, &c);
        http_tls_pair_free(&pair);
    } else {
        httpd_config_t c = HTTPD_DEFAULT_CONFIG();
        configure_server(&c, port, false);
        e = httpd_start(&listener->server, &c);
    }
    if (e != ESP_OK) {
        snprintf(err, n, "could not start %s on port %d: %s", tls ? "HTTPS" : "HTTP", port, esp_err_to_name(e));
        free(listener);
        return NULL;
    }
    const httpd_uri_t uri = {.uri = "/*", .method = HTTP_ANY, .handler = dispatch, .user_ctx = listener};
    e = httpd_register_uri_handler(listener->server, &uri);
    if (e != ESP_OK) {
        fail(err, n, "could not install simulator request handler");
        stop_listener(listener);
        return NULL;
    }
    return listener;
}

static void retire(listener_t *listener)
{
    if (!listener) return;
    /* Stop may wait for a streaming request. Never wait for it under the config lock. */
    atomic_store(&listener->active, false);
    xQueueSend(s_retire, &listener, 0);
}

bool http_sim_apply(const cJSON *root, char *err, size_t n)
{
    const cJSON *sim = item(root, "http_sim");
    int http = cJSON_IsTrue(item(sim, "http_enabled")) ? port_of(sim, "http_port", HTTP_SIM_DEFAULT_HTTP_PORT) : 0;
    int https = cJSON_IsTrue(item(sim, "https_enabled")) ? port_of(sim, "https_port", HTTP_SIM_DEFAULT_HTTPS_PORT) : 0;
    if (!s_retire) return !(http || https) || fail(err, n, "simulator initialization failed");
    int mcp = mcp_server_port();
    if (mcp && (http == mcp || https == mcp)) return fail(err, n, "simulator port conflicts with the running MCP listener");
    if ((s_http && https == s_http->port) || (s_https && http == s_https->port))
        return fail(err, n, "disable the existing listener before switching its port to another transport");
    bool change_http = http != (s_http ? s_http->port : 0);
    bool change_https = https != (s_https ? s_https->port : 0);
    if ((change_http || change_https) && uxQueueSpacesAvailable(s_retire) < 2)
        return fail(err, n, "previous listeners are still shutting down; retry");
    /* Stage replacements on different ports. They return 503 until both transports
     * have started and the route table can be swapped in one step. */
    snapshot_t *next = (http || https) ? make_snapshot(item(sim, "routes")) : NULL;
    if ((http || https) && !next) return fail(err, n, "out of memory preparing route snapshot");
    listener_t *new_http = NULL, *new_https = NULL;
    if (change_http && http && !(new_http = start_listener(http, false, err, n))) goto rollback;
    if (change_https && https && !(new_https = start_listener(https, true, err, n))) goto rollback;
    xSemaphoreTake(s_routes_lock, portMAX_DELAY);
    snapshot_t *old = s_routes;
    s_routes = next;
    if (change_http) {
        retire(s_http);
        s_http = new_http;
        if (s_http) atomic_store(&s_http->active, true);
    }
    if (change_https) {
        retire(s_https);
        s_https = new_https;
        if (s_https) atomic_store(&s_https->active, true);
    }
    xSemaphoreGive(s_routes_lock);
    put_routes(old);
    s_startup_error[0] = 0;
    return true;
rollback:
    retire(new_http);
    retire(new_https);
    put_routes(next);
    return false;
}

bool http_sim_tls_active(void) { return s_https != NULL; }

void http_sim_start(void)
{
    if (!http_payload_init()) return;
    s_routes_lock = xSemaphoreCreateMutex();
    s_retire = xQueueCreate(RETIRE_DEPTH, sizeof(listener_t *));
    if (!s_routes_lock || !s_retire || xTaskCreate(retire_task, "http_retire", 3072, NULL, 3, NULL) != pdPASS) {
        if (s_routes_lock) vSemaphoreDelete(s_routes_lock);
        if (s_retire) vQueueDelete(s_retire);
        s_retire = NULL;
        ESP_LOGE(TAG, "simulator initialization failed");
        return;
    }
    cfg_lock();
    if (!http_sim_apply(cfg_root(), s_startup_error, sizeof(s_startup_error))) ESP_LOGE(TAG, "%s", s_startup_error);
    cfg_unlock();
}

cJSON *http_sim_status(const cJSON *args, char *err, size_t n)
{
    cJSON *o = cJSON_CreateObject();
    cfg_lock();
    cJSON_AddBoolToObject(o, "ready", s_retire != NULL);
    cJSON_AddBoolToObject(o, "unsaved_changes", cfg_dirty());
    cJSON_AddNumberToObject(o, "http_port", s_http ? s_http->port : 0);
    cJSON_AddNumberToObject(o, "https_port", s_https ? s_https->port : 0);
    cJSON_AddNumberToObject(o, "routes", cJSON_GetArraySize(cfg_get("http_sim.routes")));
    if (*s_startup_error) cJSON_AddStringToObject(o, "startup_error", s_startup_error);
    cfg_unlock();
    cJSON_AddNumberToObject(o, "requests", atomic_load(&s_requests));
    cJSON_AddNumberToObject(o, "errors", atomic_load(&s_errors));
    cJSON_AddNumberToObject(o, "payload_available_bytes", http_payload_available());
    cJSON_AddNumberToObject(o, "internal_free", heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    cJSON_AddNumberToObject(o, "internal_largest", heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    cJSON_AddNumberToObject(o, "psram_free", heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    return o;
}
