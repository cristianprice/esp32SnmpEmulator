/* Ported from SimStation components/http_server/json_depth.c (58311b7). */
#include "json_depth.h"

bool json_too_deep(const char *text, size_t len, int max)
{
    int depth = 0;
    bool str = false, esc = false;
    for (size_t i = 0; i < len; i++) {
        const char c = text[i];
        if (str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') str = false;
        } else if (c == '"') {
            str = true;
        } else if (c == '[' || c == '{') {
            if (++depth > max) return true;
        } else if ((c == ']' || c == '}') && depth > 0) {
            depth--;
        }
    }
    return false;
}

static bool too_deep(const cJSON *item, int level, int max)
{
    if (!cJSON_IsArray(item) && !cJSON_IsObject(item)) return false;
    if (level > max) return true;
    for (const cJSON *c = item->child; c; c = c->next) {
        if (too_deep(c, level + 1, max)) return true;
    }
    return false;
}

bool json_tree_too_deep(const cJSON *item, int max)
{
    return item && too_deep(item, 1, max);
}
