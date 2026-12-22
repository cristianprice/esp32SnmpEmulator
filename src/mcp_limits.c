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
