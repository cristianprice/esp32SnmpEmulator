"""M1 + M3: per-call time budget and per-request batch / flash limits.

  python3 m1_m3_limits.py <device>[:port] [--blackhole <unused-ip-on-the-lan>]

M1: send_trap with 50 inform receivers, retries 5, timeout_ms 10000 is refused at once with
    the worst-case figure; with --blackhole, an inform within the budget to an address that
    never answers returns in about its worst case (here 3 x 1.5 s) and get_status still answers.
M3: a batch of 21 messages gets one -32600 error and runs nothing; a batch of 20 get_status
    runs; [save_config, save_config] runs the first and refuses the second.
    save_config runs once (it writes flash only if there are unsaved changes).
"""
import sys
import time

from mcp import Check, post, target, timed_status, tool

host, port = target()
ck = Check("M1/M3 limits")

# ---- M1 ----
rcv = [{"host": "192.0.2.%d" % (i + 1), "version": "v2c", "inform": True} for i in range(50)]
t0 = time.monotonic()
err, res = tool(host, port, "send_trap", {"oid": "coldStart", "receivers": rcv, "timeout_ms": 10000, "retries": 5})
ck(err and "per-call limit" in res.get("error", "") and time.monotonic() - t0 < 5,
   "50 x 6 x 10 s informs refused immediately (%r)" % res.get("error", res))
if "--blackhole" in sys.argv:
    ip = sys.argv[sys.argv.index("--blackhole") + 1]
    t0 = time.monotonic()
    err, res = tool(host, port, "send_trap", {"oid": "coldStart", "receivers": [{"host": ip, "inform": True}]})
    dt = time.monotonic() - t0
    ck(not err and res["results"][0]["status"] == "timeout" and dt < 20, "inform to a black hole timed out in %.1f s" % dt)
dt, _ = timed_status(host, port)
ck(dt < 5, "get_status answers (%.1f s)" % dt)

# ---- M3 ----
def call(i, name):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": {}}}

st, out = post(host, port, [call(i, "get_status") for i in range(21)])
ck(st == 200 and isinstance(out, dict) and out.get("error", {}).get("code") == -32600, "batch of 21 -> one -32600")
st, out = post(host, port, [call(i, "get_status") for i in range(20)])
ck(st == 200 and isinstance(out, list) and len(out) == 20, "batch of 20 runs")
st, out = post(host, port, [call(1, "save_config"), call(2, "save_config")])
ok = (st == 200 and isinstance(out, list) and len(out) == 2 and not out[0]["result"]["isError"]
      and out[1]["result"]["isError"] and "flash" in out[1]["result"]["content"][0]["text"])
ck(ok, "second save_config in one request refused")
ck.done()
