#pragma once
/* MCP server: JSON-RPC 2.0 over HTTP POST /mcp (Streamable HTTP transport, JSON responses only). No auth. */
#define MCP_DEFAULT_PORT 8080

void mcp_server_start(void);
int mcp_server_port(void);
