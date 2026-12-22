"""M6 / M4: task stack high-water marks and internal heap in get_status.

  python3 m6_health.py <device>[:port] [--loops N]

Run it after (or while) loading the device: snmpwalk -v3 authPriv, an HTTPS GET, get_config,
a 5 s button factory reset, USB TLS provisioning. Every listed task must keep >= 1 KB of stack
free (sys_evt now has 3072 B), and the internal heap's largest block should stay >= 40 KB.
"""
import sys
import time

from mcp import Check, status, target

host, port = target()
loops = int(sys.argv[sys.argv.index("--loops") + 1]) if "--loops" in sys.argv else 1
ck = Check("M6 health")
st = None
for i in range(loops):
    st = status(host, port)
    if i + 1 < loops:
        time.sleep(5)
tasks = {t["name"]: t["stack_free_min"] for t in st.get("tasks", [])}
print("tasks:", tasks)
print("heap_internal:", st.get("heap_internal"))
for name in ("mcp_httpd", "sys_evt", "tiT", "snmp", "net", "ui"):
    ck(name in tasks, "task %s reported" % name)
for name, free in tasks.items():
    ck(free >= 1024, "%s stack_free_min %d >= 1024" % (name, free))
heap = st.get("heap_internal", {})
ck(heap.get("largest_block", 0) >= 40 * 1024, "internal largest block %s >= 40 KB" % heap.get("largest_block"))
ck.done()
