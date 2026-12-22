#pragma once
/* Limits that keep one MCP request from holding the single httpd task (or flash) for long.
 * Pure C with no IDF dependencies, so test/host can exercise it. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

/* Request body / response: 30 s plus 1 s per 2 KB, then the socket is closed (H3, lessons 2/3). */
#define MCP_IO_BASE_S     30
#define MCP_IO_MIN_RATE   2048
int64_t mcp_io_deadline_us(int64_t now_us, size_t len);

/* One receive step: > 0 bytes read, MCP_RECV_TIMEOUT when nothing arrived within the socket
 * timeout, anything else (0 or negative) when the peer closed or the socket failed. */
#define MCP_RECV_TIMEOUT (-1)
typedef int (*mcp_recv_fn)(void *ctx, char *buf, size_t n);
typedef int64_t (*mcp_now_fn)(void);

typedef enum { MCP_BODY_OK, MCP_BODY_CLOSED, MCP_BODY_DEADLINE } mcp_body_t;
/* Reads exactly len bytes. Socket timeouts are retried, but only until the overall deadline,
 * which is checked before every receive; a client that trickles bytes is cut off as well.
 * Worst case hold: deadline + one socket receive timeout. */
mcp_body_t mcp_recv_body(char *buf, size_t len, mcp_recv_fn recv, mcp_now_fn now, void *ctx);

/* JSON-RPC batch: at most this many messages, checked before any of them runs (M3, lesson 6). */
#define MCP_MAX_BATCH 20
/* 0 when the batch may run, else the JSON-RPC error code (-32600) with a message in err. */
int mcp_batch_check(const cJSON *batch, char *err, size_t n);
