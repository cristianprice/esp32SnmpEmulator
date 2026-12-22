/* Host test for src/json_depth.c (H2). Build and run: make -C test/host */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "json_depth.h"
#include "check.h"

static char *nest(int depth, char open, char close, const char *inner)
{
    size_t n = strlen(inner) + 2 * (size_t)depth + 1;
    char *s = malloc(n);
    memset(s, open, depth);
    strcpy(s + depth, inner);
    memset(s + depth + strlen(inner), close, depth);
    s[n - 1] = 0;
    return s;
}

static bool deep(const char *s) { return json_too_deep(s, strlen(s), JSON_MAX_DEPTH); }

int main(void)
{
    char *s16 = nest(16, '[', ']', "1"), *s17 = nest(17, '[', ']', "1");
    CHECK(!deep(s16));
    CHECK(deep(s17));
    /* the parsed tree agrees with the text scan */
    cJSON *t16 = cJSON_Parse(s16), *t17 = cJSON_Parse(s17);
    CHECK(t16 && t17);
    CHECK(!json_tree_too_deep(t16, JSON_MAX_DEPTH));
    CHECK(json_tree_too_deep(t17, JSON_MAX_DEPTH));
    cJSON_Delete(t16);
    cJSON_Delete(t17);
    free(s16);
    free(s17);

    /* the H2 attack body: 2000 '[' with nothing else is rejected without parsing */
    char *attack = malloc(2001);
    memset(attack, '[', 2000);
    attack[2000] = 0;
    CHECK(deep(attack));
    free(attack);

    /* brackets in strings, escaped quotes and backslashes are ignored */
    CHECK(!deep("{\"a\":\"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"}"));
    CHECK(!deep("{\"a\":\"\\\"[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"}"));
    CHECK(!deep("[\"\\\\\",\"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"]"));
    /* objects count like arrays */
    char *obj17 = nest(17, '{', '}', "");
    CHECK(deep(obj17));
    free(obj17);
    /* unbalanced closers never make the depth negative (no credit for leading ']') */
    CHECK(!deep("]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]"));
    char lead[64] = "]]]]";
    memset(lead + 4, '[', 17);
    lead[21] = 0;
    CHECK(deep(lead));
    lead[20] = 0;   /* 16 '[' */
    CHECK(!deep(lead));
    /* a scalar tree is depth 0 */
    cJSON *num = cJSON_CreateNumber(1);
    CHECK(!json_tree_too_deep(num, 0));
    cJSON_Delete(num);
    CHECK(!json_tree_too_deep(NULL, 1));

    /* the shipped default config and a deep but legitimate MCP request pass */
    FILE *f = fopen(DATA_CONFIG, "rb");
    CHECK(f != NULL);
    static char cfg[64 * 1024];
    size_t got = fread(cfg, 1, sizeof(cfg) - 1, f);
    fclose(f);
    cfg[got] = 0;
    CHECK(!json_too_deep(cfg, got, JSON_MAX_DEPTH));
    cJSON *root = cJSON_Parse(cfg);
    CHECK(root && !json_tree_too_deep(root, JSON_MAX_DEPTH));
    cJSON_Delete(root);
    const char *req = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"add_table\","
                      "\"arguments\":{\"table\":{\"name\":\"t\",\"oid\":\"1.3.6.1.4.1.99.1\",\"columns\":[{\"id\":1}],"
                      "\"rows\":[{\"c\":{\"hex\":\"00\"}}]}}}}]";
    CHECK(!deep(req));
    return check_report("json_depth");
}
