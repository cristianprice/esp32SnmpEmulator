"""H2: deeply nested JSON must be refused without a reset.

  python3 h2_json_depth.py <device>[:port]

1. POST 2000 '[' to /mcp: expect HTTP 200 with JSON-RPC error -32700, and uptime keeps counting.
2. update_config with a patch nested 20 levels deep: the body is refused (-32700), nothing applied.
3. A request nested exactly 16 levels still parses (read-only tool with an ignored deep argument).
Nothing is changed in RAM or flash.
"""
from mcp import Check, post, status, target


def nested(levels):
    root = {}
    node = root
    for _ in range(levels):
        node["x"] = {}
        node = node["x"]
    return root


host, port = target()
ck = Check("H2 json depth")
up0 = status(host, port)["uptime_s"]

st, out = post(host, port, b"[" * 2000)
ck(st == 200 and out and out.get("error", {}).get("code") == -32700, "2000 '[' -> HTTP 200, -32700 (%s %r)" % (st, out))

st, out = post(host, port, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                            "params": {"name": "update_config",
                                       "arguments": {"section": "device", "patch": nested(20)}}})
ck(st == 200 and out and out.get("error", {}).get("code") == -32700, "20-level update_config body refused (%r)" % (out,))

# message 1, params 2, arguments 3, "x" 4 .. 16 -> nested(12) puts the innermost {} at level 16
st, out = post(host, port, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                            "params": {"name": "get_v3_engine", "arguments": {"x": nested(12)}}})
ck(st == 200 and out and "result" in out, "16-level request parsed (%s)" % ("result" if out and "result" in out else out))

st, out = post(host, port, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                            "params": {"name": "get_v3_engine", "arguments": {"x": nested(13)}}})
ck(st == 200 and out and out.get("error", {}).get("code") == -32700, "17-level request refused")

up1 = status(host, port)["uptime_s"]
ck(up1 >= up0, "no reset (uptime %s -> %s)" % (up0, up1))
ck.done()
