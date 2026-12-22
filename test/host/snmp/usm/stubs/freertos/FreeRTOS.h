#pragma once
/* Host stand-in for usm.c (test_usm.c). Single-threaded: a mutex is a counter that must
 * never be taken twice or given while free. */
#include <stdint.h>
#include <stdlib.h>

typedef int *SemaphoreHandle_t;
#define portMAX_DELAY 0xFFFFFFFFu

extern int g_mutexes_created;

static inline SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    g_mutexes_created++;
    return calloc(1, sizeof(int));
}
static inline int xSemaphoreTake(SemaphoreHandle_t m, uint32_t t)
{
    (void)t;
    if (!m || *m) abort();
    return ++*m;
}
static inline int xSemaphoreGive(SemaphoreHandle_t m)
{
    if (!m || *m != 1) abort();
    return --*m == 0;
}
