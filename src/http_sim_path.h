#pragma once

#include <stdbool.h>
#include <stddef.h>

#define HTTP_SIM_PATH_MAX 384

bool http_path_normalize(const char *path, size_t len, char out[HTTP_SIM_PATH_MAX + 1]);
bool http_path_reserved(const char *path);
