#pragma once
#include <stdbool.h>
#include "cJSON.h"

/* MCP tool registry. */
void mcp_tools_init(void);
cJSON *mcp_tools_list(void);                                   /* array for tools/list */
/* Start of one HTTP request (single message or batch): resets the per-request flash-write gate. */
void mcp_tools_request_begin(void);
/* Runs a tool; returns the result JSON (or {"error": "..."} with *is_error set). Never NULL. */
cJSON *mcp_tools_call(const char *name, const cJSON *args, bool *is_error);
