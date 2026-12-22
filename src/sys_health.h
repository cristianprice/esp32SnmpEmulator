#pragma once
#include "cJSON.h"

/* [{name, stack_free_min (bytes), low?}] for the long-lived tasks; call from the MCP task. */
cJSON *sys_health_tasks_json(void);
/* {free, min_free, largest_block} of internal 8-bit RAM. */
cJSON *sys_health_heap_json(void);
