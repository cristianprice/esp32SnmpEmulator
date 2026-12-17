#pragma once
#include <stdbool.h>
#include "cJSON.h"

/* MCP tool registry. */
cJSON *mcp_tools_list(void);                                   /* array for tools/list */
/* Runs a tool; returns the result JSON (or {"error": "..."} with *is_error set). Never NULL. */
cJSON *mcp_tools_call(const char *name, const cJSON *args, bool *is_error);
