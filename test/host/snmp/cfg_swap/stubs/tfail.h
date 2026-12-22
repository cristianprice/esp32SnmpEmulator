/* Allocation failure injection for mib.c in test_cfg_swap.c (force-included with -include). */
#pragma once
#include <stdlib.h>
void *t_malloc(size_t n);
void *t_calloc(size_t n, size_t m);
void *t_realloc(void *p, size_t n);
#define malloc(n)     t_malloc(n)
#define calloc(n, m)  t_calloc(n, m)
#define realloc(p, n) t_realloc(p, n)
