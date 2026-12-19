#pragma once

#include <stdbool.h>
#include <stdio.h>
#include "cJSON.h"

#define HTTP_PAYLOAD_CHUNK 4096

bool http_payload_init(void);
bool http_payload_exists(const char *id);
FILE *http_payload_open(const char *id);
void http_payload_pin(void);
void http_payload_unpin(void);
size_t http_payload_available(void);
void *http_buffer_alloc(size_t size);

cJSON *http_payload_begin(const cJSON *args, char *err, size_t n);
cJSON *http_payload_append(const cJSON *args, char *err, size_t n);
cJSON *http_payload_finish(const cJSON *args, char *err, size_t n);
cJSON *http_payload_abort(const cJSON *args, char *err, size_t n);
cJSON *http_payload_list(const cJSON *args, char *err, size_t n);
cJSON *http_payload_remove(const cJSON *args, char *err, size_t n);
