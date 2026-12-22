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
    int mode;           /* 0 silent, 1 trickle one byte per timeout, 2 all at once, 3 close */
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
    default: return 0;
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

int main(void)
{
    test_body();
    test_batch();
    return check_report("mcp_limits");
}
