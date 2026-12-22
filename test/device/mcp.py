"""Shared helpers for the fix/robustness device checks (Python 3 standard library only).

Every script takes the device address as its first argument (IP or name, optional :port,
default port 8080) and exits non-zero when the check fails.
"""
import http.client
import json
import sys
import time


def target(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) < 2:
        sys.exit("usage: %s <device-ip>[:port] [options]" % argv[0])
    host, _, port = argv[1].partition(":")
    return host, int(port or 8080)


def post(host, port, body, timeout=60):
    """POST /mcp; body is bytes or a JSON-serialisable object. Returns (status, parsed JSON or None)."""
    if not isinstance(body, (bytes, bytearray)):
        body = json.dumps(body).encode()
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    c.request("POST", "/mcp", body, {"Content-Type": "application/json", "Accept": "application/json"})
    r = c.getresponse()
    data = r.read()
    c.close()
    try:
        return r.status, json.loads(data) if data else None
    except ValueError:
        return r.status, None


def tool(host, port, name, args=None, timeout=60):
    """tools/call; returns (is_error, structured result or error dict)."""
    st, out = post(host, port, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": args or {}}}, timeout)
    if st != 200 or not out or "result" not in out:
        raise RuntimeError("tools/call %s: HTTP %s %r" % (name, st, out))
    res = out["result"]
    body = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    return res.get("isError", False), body


def status(host, port, timeout=60):
    err, st = tool(host, port, "get_status", timeout=timeout)
    if err:
        raise RuntimeError("get_status failed: %r" % st)
    return st


def timed_status(host, port, timeout=120):
    t0 = time.monotonic()
    st = status(host, port, timeout)
    return time.monotonic() - t0, st


class Check:
    def __init__(self, name):
        self.name, self.failures = name, 0

    def __call__(self, cond, what):
        print("%s %s" % ("ok  " if cond else "FAIL", what))
        if not cond:
            self.failures += 1

    def done(self):
        print("%s: %s" % (self.name, "PASS" if not self.failures else "%d failure(s)" % self.failures))
        sys.exit(1 if self.failures else 0)
