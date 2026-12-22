#pragma once
/* Minimal assertion helper for the host tests: counts failures instead of aborting. */
#include <stdio.h>

static int s_checks, s_failures;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        s_checks++;                                                                 \
        if (!(cond)) {                                                              \
            s_failures++;                                                           \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                           \
    } while (0)

static inline int check_report(const char *name)
{
    printf("%s: %d checks, %d failures\n", name, s_checks, s_failures);
    return s_failures ? 1 : 0;
}
