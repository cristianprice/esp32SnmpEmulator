#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "cJSON.h"

bool http_sim_validate(const cJSON *root, char *err, size_t n);
bool http_sim_apply(const cJSON *root, char *err, size_t n); /* config lock held */
void http_sim_start(void);
bool http_sim_tls_active(void); /* config lock held */
cJSON *http_sim_status(const cJSON *args, char *err, size_t n);
