#include <assert.h>
#include <string.h>
#include "http_sim_path.h"

static void expect(const char *input, const char *expected, bool reserved)
{
    char path[HTTP_SIM_PATH_MAX + 1];
    assert(http_path_normalize(input, strcspn(input, "?"), path));
    assert(!strcmp(path, expected));
    assert(http_path_reserved(path) == reserved);
}

int main(void)
{
    expect("/", "/", false);
    expect("/mcp", "/mcp", true);
    expect("/mcp/status?kind=demo", "/mcp/status", true);
    expect("/mcp-status", "/mcp-status", true);
    expect("/%6dcp", "/mcp", true);
    expect("/foo/%2e%2e/mcp", "/mcp", true);
    expect("/foo/mcp/", "/foo/mcp/", false);
    expect("/foo//%7e%2f", "/foo//~%2F", false);
    expect("/foo/bar/../", "/foo/", false);
    char path[HTTP_SIM_PATH_MAX + 1];
    assert(!http_path_normalize("/bad%0a", 7, path));
    assert(!http_path_normalize("/bad%", 5, path));
    assert(!http_path_normalize("/bad?query", 10, path));
}
