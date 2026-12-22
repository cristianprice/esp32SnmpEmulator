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

int main(void)
{
    test_body();
    return check_report("mcp_limits");
}
