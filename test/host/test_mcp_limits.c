/* Host test for src/mcp_limits.c (H3, M3, M1). Build and run: make -C test/host */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mcp_limits.h"
#include "check.h"

/* ---- H3: body receive deadline with a simulated clock and socket ---- */

static int64_t s_now;
static int64_t fake_now(void) { return s_now; }

typedef struct {
    int mode;           /* 0 silent, 1 trickle one byte per timeout, 2 all at once, 3 close, 4 reset (-1) */
    int calls;
} peer_t;

#define SOCK_TIMEOUT_US (10LL * 1000000)   /* recv_wait_timeout of the MCP server */

static int fake_recv(void *ctx, char *buf, size_t n)
{
    peer_t *p = ctx;
    p->calls++;
    switch (p->mode) {
    case 0: s_now += SOCK_TIMEOUT_US; return MCP_RECV_TIMEOUT;
    case 1: s_now += SOCK_TIMEOUT_US - 1000000; buf[0] = 'x'; return 1;
    case 2: memset(buf, 'x', n); return (int)n;
    case 3: return 0;
    default: return -1;   /* HTTPD_SOCK_ERR_FAIL: must not be mistaken for a timeout */
    }
}

static void test_body(void)
{
    char buf[16384];
    peer_t silent = {0, 0}, trickle = {1, 0}, fast = {2, 0}, closed = {3, 0};

    s_now = 0;
    CHECK(mcp_recv_body(buf, sizeof(buf), fake_recv, fake_now, &fast) == MCP_BODY_OK);
    CHECK(fast.calls == 1);

    /* silent peer (the H3 slow loris): cut off after 30 s + 8 s for 16 KB, plus one socket timeout */
    s_now = 0;
    CHECK(mcp_recv_body(buf, sizeof(buf), fake_recv, fake_now, &silent) == MCP_BODY_DEADLINE);
    CHECK(s_now <= mcp_io_deadline_us(0, sizeof(buf)) + SOCK_TIMEOUT_US);
    CHECK(s_now >= mcp_io_deadline_us(0, sizeof(buf)));

    /* one byte every 9 s never resets the deadline */
    s_now = 0;
    CHECK(mcp_recv_body(buf, sizeof(buf), fake_recv, fake_now, &trickle) == MCP_BODY_DEADLINE);
    CHECK(s_now <= mcp_io_deadline_us(0, sizeof(buf)) + SOCK_TIMEOUT_US);
    CHECK(trickle.calls < 10);

    s_now = 0;
    CHECK(mcp_recv_body(buf, sizeof(buf), fake_recv, fake_now, &closed) == MCP_BODY_CLOSED);

    /* a reset socket ends the loop on the first call instead of spinning until the deadline */
    peer_t reset = {4, 0};
    s_now = 0;
    CHECK(mcp_recv_body(buf, sizeof(buf), fake_recv, fake_now, &reset) == MCP_BODY_CLOSED && reset.calls == 1);

    /* deadline formula: 30 s + 1 s per 2 KB */
    CHECK(mcp_io_deadline_us(5, 0) == 5 + 30LL * 1000000);
    CHECK(mcp_io_deadline_us(0, 16384) == 38LL * 1000000);
    /* an empty body needs no receive at all */
    peer_t none = {0, 0};
    CHECK(mcp_recv_body(buf, 0, fake_recv, fake_now, &none) == MCP_BODY_OK && none.calls == 0);
}

/* ---- M3: batch size ---- */

static cJSON *batch_of(int n)
{
    cJSON *b = cJSON_CreateArray();
    for (int i = 0; i < n; i++) {
        cJSON *m = cJSON_CreateObject();
        cJSON_AddStringToObject(m, "jsonrpc", "2.0");
        cJSON_AddNumberToObject(m, "id", i);
        cJSON_AddStringToObject(m, "method", "tools/call");
        cJSON_AddItemToArray(b, m);
    }
    return b;
}

static void test_batch(void)
{
    char err[96];
    cJSON *b;
    b = batch_of(0);
    CHECK(mcp_batch_check(b, err, sizeof(err)) == -32600);
    cJSON_Delete(b);
    b = batch_of(1);
    CHECK(mcp_batch_check(b, err, sizeof(err)) == 0);
    cJSON_Delete(b);
    b = batch_of(MCP_MAX_BATCH);
    CHECK(mcp_batch_check(b, err, sizeof(err)) == 0);
    cJSON_Delete(b);
    b = batch_of(MCP_MAX_BATCH + 1);
    err[0] = 0;
    CHECK(mcp_batch_check(b, err, sizeof(err)) == -32600 && strstr(err, "21"));
    cJSON_Delete(b);
    /* the review's attack: hundreds of save_config calls in one 16 KB body */
    const char *one = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"save_config\"}},";
    size_t per = strlen(one);
    int count = (int)(16384 / per);
    char *body = malloc(16384 + 2);
    size_t pos = 0;
    body[pos++] = '[';
    for (int i = 0; i < count - 1; i++, pos += per) memcpy(body + pos, one, per);
    memcpy(body + pos, one, per - 1);   /* last without the comma */
    pos += per - 1;
    body[pos++] = ']';
    body[pos] = 0;
    b = cJSON_Parse(body);
    CHECK(b && cJSON_GetArraySize(b) == count && count > 100);
    CHECK(mcp_batch_check(b, err, sizeof(err)) == -32600);
    cJSON_Delete(b);
    free(body);
}

/* ---- M1: send_trap budget ---- */

static int64_t budget(const char *json)
{
    cJSON *a = cJSON_Parse(json);
    CHECK(a != NULL);
    int64_t b = mcp_trap_budget_ms(a);
    cJSON_Delete(a);
    return b;
}

static void test_trap_budget(void)
{
    /* plain traps to IP literals: pacing only */
    CHECK(budget("{\"receivers\":[{\"host\":\"192.168.1.10\"},{\"host\":\"10.0.0.1\",\"version\":\"v1\"}]}") == 2 * TRAP_PACE_MS);
    /* v2c inform with defaults: 3 attempts of 1.5 s */
    CHECK(budget("{\"receivers\":[{\"host\":\"192.168.1.10\",\"inform\":true}]}") == 3 * (1500 + TRAP_PACE_MS));
    /* the README example (v2c trap by IP + v3 inform to nms.local) stays within the budget */
    int64_t readme = budget("{\"oid\":\"coldStart\",\"receivers\":[{\"host\":\"192.168.1.10\",\"port\":162,\"version\":\"v2c\"},"
                            "{\"host\":\"nms.local\",\"version\":\"v3\",\"inform\":true,\"user\":\"simuser\"}]}");
    CHECK(readme == TRAP_PACE_MS + TRAP_MDNS_MS + TRAP_V3_KEYS_MS + 7 * (1500 + TRAP_PACE_MS));
    CHECK(readme <= MCP_TOOL_BUDGET_MS);
    /* the review's worst case: 50 informs x 6 tries x 10 s is refused */
    cJSON *a = cJSON_CreateObject();
    cJSON_AddNumberToObject(a, "timeout_ms", 10000);
    cJSON_AddNumberToObject(a, "retries", 5);
    cJSON *rs = cJSON_AddArrayToObject(a, "receivers");
    for (int i = 0; i < 50; i++) {
        cJSON *r = cJSON_CreateObject();
        cJSON_AddStringToObject(r, "host", "192.168.1.250");
        cJSON_AddBoolToObject(r, "inform", true);
        cJSON_AddItemToArray(rs, r);
    }
    CHECK(mcp_trap_budget_ms(a) == 50LL * 6 * (10000 + TRAP_PACE_MS));
    CHECK(mcp_trap_budget_ms(a) > MCP_TOOL_BUDGET_MS);
    cJSON_Delete(a);
    /* host names cost a lookup each; IP-like but invalid strings count as names */
    CHECK(budget("{\"receivers\":[{\"host\":\"nms.example.com\"}]}") == TRAP_DNS_MS + TRAP_PACE_MS);
    CHECK(budget("{\"receivers\":[{\"host\":\"1.2.3\"}]}") == TRAP_DNS_MS + TRAP_PACE_MS);
    CHECK(budget("{\"receivers\":[{\"host\":\"1.2.3.4444\"}]}") == TRAP_DNS_MS + TRAP_PACE_MS);
    /* octets above 255 are not literals: inet_aton rejects them and getaddrinfo runs */
    CHECK(budget("{\"receivers\":[{\"host\":\"999.1.1.1\"}]}") == TRAP_DNS_MS + TRAP_PACE_MS);
    CHECK(budget("{\"receivers\":[{\"host\":\"1.1.1.256\"}]}") == TRAP_DNS_MS + TRAP_PACE_MS);
    CHECK(budget("{\"receivers\":[{\"host\":\"255.255.255.255\"}]}") == TRAP_PACE_MS);
    CHECK(budget("{\"receivers\":[{\"host\":\"a.local\"},{\"host\":\"b.LOCAL\"}]}") == 2 * (TRAP_MDNS_MS + TRAP_PACE_MS));
    /* three DNS names already exceed the budget */
    CHECK(budget("{\"receivers\":[{\"host\":\"a.b\"},{\"host\":\"c.d\"},{\"host\":\"e.f\"}]}") > MCP_TOOL_BUDGET_MS);
    /* arguments trap_send rejects itself cost nothing here */
    CHECK(budget("{\"timeout_ms\":50,\"receivers\":[{\"host\":\"a.b\"}]}") == 0);
    CHECK(budget("{\"retries\":6,\"receivers\":[{\"host\":\"a.b\"}]}") == 0);
    CHECK(budget("{\"receivers\":{}}") == 0);
    CHECK(budget("{\"receivers\":[{\"port\":162}]}") == 0);
    /* v3 inform: discovery + attempts + resync, keys */
    CHECK(budget("{\"timeout_ms\":1000,\"retries\":0,\"receivers\":[{\"host\":\"10.1.1.1\",\"version\":\"v3\",\"inform\":true}]}") ==
          TRAP_V3_KEYS_MS + 3 * (1000 + TRAP_PACE_MS));
}

int main(void)
{
    test_body();
    test_batch();
    test_trap_budget();
    return check_report("mcp_limits");
}
