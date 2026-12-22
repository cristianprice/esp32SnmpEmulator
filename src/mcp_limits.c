#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "mcp_limits.h"

int64_t mcp_io_deadline_us(int64_t now_us, size_t len)
{
    return now_us + ((int64_t)MCP_IO_BASE_S + (int64_t)(len / MCP_IO_MIN_RATE)) * 1000000;
}

mcp_body_t mcp_recv_body(char *buf, size_t len, mcp_recv_fn recv, mcp_now_fn now, void *ctx)
{
    const int64_t deadline = mcp_io_deadline_us(now(), len);
    size_t got = 0;
    while (got < len) {
        if (now() > deadline) return MCP_BODY_DEADLINE;
        int r = recv(ctx, buf + got, len - got);
        if (r == MCP_RECV_TIMEOUT) continue;
        if (r <= 0) return MCP_BODY_CLOSED;
        got += (size_t)r;
    }
    return MCP_BODY_OK;
}

int mcp_batch_check(const cJSON *batch, char *err, size_t n)
{
    int count = cJSON_GetArraySize(batch);
    if (count == 0) {
        snprintf(err, n, "invalid request: empty batch");
        return -32600;
    }
    if (count > MCP_MAX_BATCH) {
        snprintf(err, n, "invalid request: batch of %d messages (at most %d per request)", count, MCP_MAX_BATCH);
        return -32600;
    }
    return 0;
}

static const char *str_of(const cJSON *o, const char *k, const char *def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(j) ? j->valuestring : def;
}

static int int_of(const cJSON *o, const char *k, int def)
{
    const cJSON *j = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsNumber(j) ? j->valueint : def;
}

/* dotted-quad literal (each octet 0..255): needs no lookup */
static bool ipv4_literal(const char *h)
{
    int dots = 0, digits = 0, value = 0;
    for (; *h; h++) {
        if (*h == '.') {
            if (!digits) return false;
            dots++;
            digits = value = 0;
        } else if (*h >= '0' && *h <= '9') {
            value = value * 10 + (*h - '0');
            if (++digits > 3 || value > 255) return false;
        } else {
            return false;
        }
    }
    return dots == 3 && digits;
}

int64_t mcp_trap_budget_ms(const cJSON *args)
{
    const cJSON *rcvs = cJSON_GetObjectItemCaseSensitive(args, "receivers");
    const int64_t timeout = int_of(args, "timeout_ms", 1500);
    const int64_t retries = int_of(args, "retries", 2);
    if (!cJSON_IsArray(rcvs) || timeout < 100 || timeout > 10000 || retries < 0 || retries > 5) return 0;
    int64_t total = 0;
    const cJSON *r;
    cJSON_ArrayForEach(r, rcvs) {
        const char *host = str_of(r, "host", NULL);
        if (!host) continue;   /* rejected per receiver without any wait */
        size_t l = strlen(host);
        if (!ipv4_literal(host)) total += (l > 6 && !strcasecmp(host + l - 6, ".local")) ? TRAP_MDNS_MS : TRAP_DNS_MS;
        const bool inform = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(r, "inform"));
        const bool v3 = !strcmp(str_of(r, "version", "v2c"), "v3");
        if (v3) total += TRAP_V3_KEYS_MS;
        if (!inform) {
            total += TRAP_PACE_MS;
            continue;
        }
        int64_t waits = retries + 1;
        if (v3) waits += (retries + 1) + 1;   /* discovery, resync */
        total += waits * (timeout + TRAP_PACE_MS);
    }
    return total;
}
