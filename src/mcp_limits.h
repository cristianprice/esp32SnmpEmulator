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
#define MCP_RECV_TIMEOUT (-1000)   /* distinct from every socket error code */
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

/* Long work inside the MCP task (M1, lesson 4). */
#define MCP_TOOL_BUDGET_MS  20000   /* worst-case wall time of one send_trap call */
#define MCP_WIFI_WAIT_MAX_S 15      /* set_wifi wait_s cap */
/* Worst-case duration of send_trap with these arguments, mirroring trap_sender.c: defaults
 * timeout_ms 1500 / retries 2; an inform waits up to (retries + 1) times; a v3 inform adds an
 * engine-discovery exchange of (retries + 1) waits and one notInTimeWindow resync; every
 * datagram is paced at 10/s; a v3 receiver localizes two keys; a host name is resolved per
 * receiver (mDNS 2 s, DNS estimated at 10 s). Returns 0 for arguments trap_send rejects. */
#define TRAP_PACE_MS     100
#define TRAP_V3_KEYS_MS  1000
#define TRAP_MDNS_MS     2000
#define TRAP_DNS_MS      10000
int64_t mcp_trap_budget_ms(const cJSON *args);
