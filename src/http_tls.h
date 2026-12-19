#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "cJSON.h"

typedef struct {
    unsigned char *cert, *key;
    size_t cert_len, key_len;
} http_tls_pair_t;

bool http_tls_load(http_tls_pair_t *pair, char *err, size_t n);
void http_tls_pair_free(http_tls_pair_t *pair);
cJSON *http_tls_get(const cJSON *args, char *err, size_t n);
cJSON *http_tls_generate(const cJSON *args, char *err, size_t n);
cJSON *http_tls_arm_usb(const cJSON *args, char *err, size_t n);
