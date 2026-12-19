#include <string.h>
#include "http_sim_path.h"

static bool unreserved(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || (c && strchr("-._~", c));
}

static int unhex(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool http_path_normalize(const char *path, size_t len, char out[HTTP_SIM_PATH_MAX + 1])
{
    /* Resolve dot segments after decoding unreserved characters. Encoded delimiters
     * stay encoded so a literal slash and an encoded slash can identify different routes. */
    static const char hex[] = "0123456789ABCDEF";
    if (!path || !len || path[0] != '/' || len > HTTP_SIM_PATH_MAX) return false;
    size_t end = 0, segment = 1;
    out[end++] = '/';
    for (size_t i = 1; i <= len; i++) {
        unsigned char c = i < len ? path[i] : '/';
        if (c == '/') {
            size_t slen = end - segment;
            if (slen == 1 && out[segment] == '.') {
                end = segment;
            } else if (slen == 2 && !memcmp(out + segment, "..", 2)) {
                end = segment > 1 ? segment - 1 : 1;
                while (end > 1 && out[end - 1] != '/') end--;
            } else if (i < len) {
                out[end++] = '/';
            }
            segment = end;
        } else if (c == '%') {
            if (i + 2 >= len) return false;
            int hi = unhex(path[i + 1]), lo = unhex(path[i + 2]);
            if (hi < 0 || lo < 0) return false;
            i += 2;
            c = (hi << 4) | lo;
            if (c < 0x20 || c == 0x7f) return false;
            if (unreserved(c)) out[end++] = c;
            else {
                out[end++] = '%';
                out[end++] = hex[hi];
                out[end++] = hex[lo];
            }
        } else {
            if (!unreserved(c) && (!c || !strchr("!$&'()*+,;=:@", c))) return false;
            out[end++] = c;
        }
    }
    out[end] = 0;
    return true;
}

bool http_path_reserved(const char *path)
{
    return strncmp(path, "/mcp", 4) == 0;
}
