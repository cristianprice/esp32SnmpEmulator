#pragma once
/* Trap / inform sender. Traps are only ever sent from an explicit MCP call (send_trap). */
#include <stddef.h>
#include "cJSON.h"

/* Validates args, sends one notification per receiver and returns a result object:
 * { "sent": n, "acked": n, "failed": n, "results": [ {host, port, version, inform, status, ...} ] }.
 * Returns NULL (with err) when the arguments are invalid and nothing was sent. Blocks while informs
 * wait for acknowledgements. Must NOT be called with the config lock held. */
cJSON *trap_send(const cJSON *args, char *err, size_t n);

/* Counters since boot: sent / acked / failed / rate_limited. */
cJSON *trap_stats_json(void);
