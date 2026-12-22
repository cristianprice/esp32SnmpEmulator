#pragma once
/* JSON nesting limits (lesson 1). cJSON parses, copies, prints and deletes recursively, so
 * a few hundred '[' overflow a 12 KB httpd stack long before cJSON's own limit of 1000.
 * Every external JSON text (MCP request bodies, the saved config file) is scanned with
 * json_too_deep() before cJSON_Parse, and every config tree is checked with
 * json_tree_too_deep() before it is installed, so anything that can be saved can be loaded. */
#include <stdbool.h>
#include <stddef.h>
#include "cJSON.h"

/* Deepest legitimate config is about 7 levels (mib.tables[].rows[].{hex}); MCP requests
 * add 4 (batch, params, arguments, patch). */
#define JSON_MAX_DEPTH 16

/* True when the text nests arrays/objects deeper than max. Brackets inside strings
 * (including escaped quotes) are ignored. Linear, no recursion, no allocation. */
bool json_too_deep(const char *text, size_t len, int max);

/* True when the tree nests deeper than max (the root object or array is level 1).
 * Recursion stops at max + 1, so it is bounded even for a hostile tree. */
bool json_tree_too_deep(const cJSON *item, int max);
