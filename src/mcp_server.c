#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>
#include "mcp_server.h"
#include "mcp_tools.h"
#include "config_store.h"
#include "events.h"
#include "http_payload.h"
#include "json_depth.h"
#include "mcp_limits.h"
#include "socket_budget.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_app_desc.h"
#include "esp_random.h"
#include "mdns.h"

static const char *TAG = "mcp";

#define MAX_BODY 16384
#define LATEST_PROTOCOL "2025-06-18"

static const char *const s_protocols[] = {"2025-06-18", "2025-03-26", "2024-11-05"};

static const char *INSTRUCTIONS =
    "This device simulates SNMP v1/v2c/v3 and configurable HTTP(S) routes. "
    "Config edits change RAM only; call save_config to persist them to flash. "
    "Explicit HTTP payload uploads and HTTPS identity provisioning use flash independently. "
    "Enterprise scalars/tables live under the configured enterprise OID; MIB-II (1.3.6.1.2.1) shows live data "
    "unless an object is overridden - set_value on a MIB-II object or override_mib2 copies it into the config, "
    "restore_mib2 returns it to live data. Overrides are read-only over SNMP. "
    "Traps are never sent automatically: use send_trap with explicit receivers. "
    "Use walk/get_value to verify what an SNMP manager sees.";

static char s_session[33];
static int s_port;

int mcp_server_port(void) { return s_port; }

static cJSON *rpc_error(const cJSON *id, int code, const char *message)
{
    cJSON *r = cJSON_CreateObject();
    cJSON_AddStringToObject(r, "jsonrpc", "2.0");
    cJSON_AddItemToObject(r, "id", id ? cJSON_Duplicate(id, true) : cJSON_CreateNull());
    cJSON *e = cJSON_AddObjectToObject(r, "error");
    cJSON_AddNumberToObject(e, "code", code);
    cJSON_AddStringToObject(e, "message", message);
    return r;
}

static cJSON *rpc_result(const cJSON *id, cJSON *result)
{
    cJSON *r = cJSON_CreateObject();
    cJSON_AddStringToObject(r, "jsonrpc", "2.0");
    cJSON_AddItemToObject(r, "id", cJSON_Duplicate(id, true));
    cJSON_AddItemToObject(r, "result", result);
    return r;
}

static cJSON *tool_call(const cJSON *params)
{
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(params, "name");
    const cJSON *args = cJSON_GetObjectItemCaseSensitive(params, "arguments");
    bool is_error = false;
    cJSON *out = mcp_tools_call(cJSON_IsString(name) ? name->valuestring : NULL, args, &is_error);
    char *text = cJSON_PrintUnformatted(out);
    cJSON *res = cJSON_CreateObject();
    cJSON *content = cJSON_AddArrayToObject(res, "content");
    cJSON *c = cJSON_CreateObject();
    cJSON_AddStringToObject(c, "type", "text");
    cJSON_AddStringToObject(c, "text", text ? text : "{}");
    cJSON_AddItemToArray(content, c);
    if (cJSON_IsObject(out) && !is_error) cJSON_AddItemToObject(res, "structuredContent", out);
    else cJSON_Delete(out);
    cJSON_AddBoolToObject(res, "isError", is_error);
    cJSON_free(text);
    return res;
}

/* Returns the response for one JSON-RPC message, or NULL for notifications. */
static cJSON *handle(const cJSON *req, bool *initialized)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(req, "id");
    const cJSON *method = cJSON_GetObjectItemCaseSensitive(req, "method");
    const cJSON *params = cJSON_GetObjectItemCaseSensitive(req, "params");
    if (!cJSON_IsObject(req) || !cJSON_IsString(method)) {
        /* responses from the client (we never send requests) are ignored */
        if (cJSON_IsObject(req) && (cJSON_HasObjectItem(req, "result") || cJSON_HasObjectItem(req, "error"))) return NULL;
        return rpc_error(id, -32600, "invalid request");
    }
    const char *m = method->valuestring;
    bool notification = (id == NULL);

    if (!strcmp(m, "initialize")) {
        const cJSON *pv = cJSON_GetObjectItemCaseSensitive(params, "protocolVersion");
        const char *ver = LATEST_PROTOCOL;
        for (size_t i = 0; cJSON_IsString(pv) && i < sizeof(s_protocols) / sizeof(s_protocols[0]); i++) {
            if (!strcmp(pv->valuestring, s_protocols[i])) ver = s_protocols[i];
        }
        cJSON *r = cJSON_CreateObject();
        cJSON_AddStringToObject(r, "protocolVersion", ver);
        cJSON *caps = cJSON_AddObjectToObject(r, "capabilities");
        cJSON_AddBoolToObject(cJSON_AddObjectToObject(caps, "tools"), "listChanged", false);
        cJSON *si = cJSON_AddObjectToObject(r, "serverInfo");
        cJSON_AddStringToObject(si, "name", "esp32SnmpEmulator");
        cJSON_AddStringToObject(si, "version", esp_app_get_description()->version);
        cJSON_AddStringToObject(r, "instructions", INSTRUCTIONS);
        *initialized = true;
        ESP_LOGI(TAG, "initialize (protocol %s)", ver);
        return notification ? (cJSON_Delete(r), NULL) : rpc_result(id, r);
    }
    if (!strncmp(m, "notifications/", 14)) return NULL;
    if (notification) return NULL;
    if (!strcmp(m, "ping")) return rpc_result(id, cJSON_CreateObject());
    if (!strcmp(m, "tools/list")) {
        cJSON *r = cJSON_CreateObject();
        cJSON_AddItemToObject(r, "tools", mcp_tools_list());
        return rpc_result(id, r);
    }
    if (!strcmp(m, "tools/call")) {
        if (!cJSON_IsObject(params)) return rpc_error(id, -32602, "params required");
        return rpc_result(id, tool_call(params));
    }
    if (!strcmp(m, "resources/list")) {
        cJSON *r = cJSON_CreateObject();
        cJSON_AddArrayToObject(r, "resources");
        return rpc_result(id, r);
    }
    if (!strcmp(m, "prompts/list")) {
        cJSON *r = cJSON_CreateObject();
        cJSON_AddArrayToObject(r, "prompts");
        return rpc_result(id, r);
    }
    ESP_LOGW(TAG, "unknown method %s", m);
    return rpc_error(id, -32601, "method not found");
}

/* Whole-response send deadline (lesson 2 / L7). httpd_resp_send only fails when a single
 * send() makes no progress for send_wait_timeout, so a reader that drains a few bytes every
 * few seconds could hold the only MCP task for minutes on a large get_config. The session's
 * send function is overridden with one that fails once the deadline has passed; httpd then
 * closes the socket. INT64_MAX between responses leaves httpd's own error replies unbounded,
 * as before. Only the MCP httpd task touches s_send_deadline. */
static int64_t s_send_deadline = INT64_MAX;

static int deadline_send(httpd_handle_t hd, int sockfd, const char *buf, size_t len, int flags)
{
    (void)hd;
    if (esp_timer_get_time() > s_send_deadline) {
        ESP_LOGW(TAG, "response not drained in time; closing");
        return HTTPD_SOCK_ERR_FAIL;
    }
    int r = send(sockfd, buf, len, flags);
    if (r >= 0) return r;
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? HTTPD_SOCK_ERR_TIMEOUT : HTTPD_SOCK_ERR_FAIL;
}

static esp_err_t send_json(httpd_req_t *req, cJSON *body)
{
    char *s = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (!s) return httpd_resp_send_500(req);
    size_t len = strlen(s);
    httpd_resp_set_type(req, "application/json");
    httpd_sess_set_send_override(req->handle, httpd_req_to_sockfd(req), deadline_send);
    s_send_deadline = mcp_io_deadline_us(esp_timer_get_time(), len);
    esp_err_t e = httpd_resp_send(req, s, len);
    s_send_deadline = INT64_MAX;
    cJSON_free(s);
    return e;
}

static int body_recv(void *ctx, char *buf, size_t n)
{
    int r = httpd_req_recv(ctx, buf, n);
    if (r == HTTPD_SOCK_ERR_TIMEOUT) return MCP_RECV_TIMEOUT;
    return r > 0 ? r : 0;   /* HTTPD_SOCK_ERR_FAIL (-1) etc.: the peer is gone, stop at once */
}

static int64_t now_us(void) { return esp_timer_get_time(); }

static esp_err_t mcp_post(httpd_req_t *req)
{
    if (req->content_len > MAX_BODY) {
        httpd_resp_set_status(req, "413 Payload Too Large");
        return httpd_resp_send(req, NULL, 0);
    }
    char *buf = req->content_len >= HTTP_PAYLOAD_CHUNK ?
                http_buffer_alloc(req->content_len + 1) : malloc(req->content_len + 1);
    if (!buf) return httpd_resp_send_500(req);
    /* Overall body deadline: a client that sends nothing, or one byte per socket timeout,
     * must not hold the only MCP task (H3). ESP_FAIL closes the socket. */
    size_t got = req->content_len;
    mcp_body_t body = mcp_recv_body(buf, got, body_recv, now_us, req);
    if (body != MCP_BODY_OK) {
        if (body == MCP_BODY_DEADLINE) ESP_LOGW(TAG, "request body not received in time; closing");
        free(buf);
        return ESP_FAIL;
    }
    buf[got] = 0;
    /* cJSON recursion on a deeply nested body would overflow this task's stack (H2). */
    if (json_too_deep(buf, got, JSON_MAX_DEPTH)) {
        free(buf);
        ESP_LOGW(TAG, "JSON-RPC body nested deeper than %d", JSON_MAX_DEPTH);
        return send_json(req, rpc_error(NULL, -32700, "parse error: JSON nested too deeply"));
    }
    cJSON *in = cJSON_Parse(buf);
    free(buf);
    if (!in) {
        ESP_LOGW(TAG, "malformed JSON-RPC body");
        return send_json(req, rpc_error(NULL, -32700, "parse error"));
    }

    /* Batches are capped before anything runs, and at most one flash-writing tool runs per
     * request, so one 16 KB body cannot become hundreds of flash rewrites (M3). */
    char berr[96];
    int bcode = cJSON_IsArray(in) ? mcp_batch_check(in, berr, sizeof(berr)) : 0;
    if (bcode) {
        cJSON_Delete(in);
        ESP_LOGW(TAG, "%s", berr);
        return send_json(req, rpc_error(NULL, bcode, berr));
    }
    mcp_tools_request_begin();

    bool initialized = false;
    cJSON *out = NULL;
    if (cJSON_IsArray(in)) {
        out = cJSON_CreateArray();
        const cJSON *m;
        cJSON_ArrayForEach(m, in) {
            cJSON *r = handle(m, &initialized);
            if (r) cJSON_AddItemToArray(out, r);
        }
        if (!cJSON_GetArraySize(out)) { cJSON_Delete(out); out = NULL; }
    } else {
        out = handle(in, &initialized);
    }
    cJSON_Delete(in);

    if (initialized) {
        snprintf(s_session, sizeof(s_session), "%08lx%08lx%08lx%08lx", (unsigned long)esp_random(),
                 (unsigned long)esp_random(), (unsigned long)esp_random(), (unsigned long)esp_random());
        httpd_resp_set_hdr(req, "Mcp-Session-Id", s_session);
    }
    if (!out) {
        httpd_resp_set_status(req, "202 Accepted");
        return httpd_resp_send(req, NULL, 0);
    }
    return send_json(req, out);
}

static esp_err_t mcp_get(httpd_req_t *req)
{
    /* no server-initiated SSE stream */
    httpd_resp_set_status(req, "405 Method Not Allowed");
    httpd_resp_set_hdr(req, "Allow", "POST, DELETE");
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t mcp_delete(httpd_req_t *req)
{
    s_session[0] = 0;
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t root_get(httpd_req_t *req)
{
    bool err;
    cJSON *st = mcp_tools_call("get_status", NULL, &err);
    cJSON_AddStringToObject(st, "mcp_endpoint", "/mcp");
    return send_json(req, st);
}

void mcp_server_start(void)
{
    mcp_tools_init();
    cfg_lock();
    int port = cfg_int("mcp.port", MCP_DEFAULT_PORT);
    cfg_unlock();

    httpd_config_t c = HTTPD_DEFAULT_CONFIG();
    c.server_port = port;
    c.stack_size = 12288;
    c.max_open_sockets = SOCK_MCP_CLIENTS;   /* counted in socket_budget.h */
    c.lru_purge_enable = true;
    c.recv_wait_timeout = 10;
    c.send_wait_timeout = 10;
    httpd_handle_t h = NULL;
    if (httpd_start(&h, &c) != ESP_OK) {
        ESP_LOGE(TAG, "HTTP server start failed on port %d", port);
        events_post(EV_INFO, "MCP START FAIL");
        return;
    }
    cfg_lock();
    s_port = port;
    cfg_unlock();
    static const httpd_uri_t uris[] = {
        {.uri = "/mcp", .method = HTTP_POST, .handler = mcp_post},
        {.uri = "/mcp", .method = HTTP_GET, .handler = mcp_get},
        {.uri = "/mcp", .method = HTTP_DELETE, .handler = mcp_delete},
        {.uri = "/", .method = HTTP_GET, .handler = root_get},
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) httpd_register_uri_handler(h, &uris[i]);
    mdns_service_add(NULL, "_mcp", "_tcp", port, NULL, 0);
    ESP_LOGI(TAG, "MCP server on http://<ip>:%d/mcp", port);
}
