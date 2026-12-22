#!/usr/bin/env python3
"""Security regression for branch fix/snmp-security (review C1, H1, H4, H6, M2, lessons 16, 32).

Sends crash and bypass frames to the emulator's SNMP agent as raw UDP datagrams and checks
over MCP (JSON-RPC on http://<dev>:<mcp_port>/mcp) that the device neither reboots nor grants
access. Needs the default config (communities public=ro / private=rw, scalar "status" rw at
1.3.6.1.4.1.99999.1.2.0, v3 users simuser/monitor).

    python3 test/device/malformed.py <device-ip> [--mcp-port 8080] [--reboot]

After each group it checks that the device still answers, that get_status.uptime_s kept
increasing and that snmpEngineBoots did not change (it is persisted and counts boots now), so
a crash that reboots within seconds is caught too. --reboot also reboots the device once and
checks that snmpEngineBoots increased by one (lesson 16). Prints PASS/FAIL/INFO, exits 1 on a
FAIL. Adapted from SimStation test/device/snmp/13_malformed.py."""
import argparse
import json
import os
import random
import socket
import struct
import sys
import threading
import time
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("device")
ap.add_argument("--mcp-port", type=int, default=8080)
ap.add_argument("--port", type=int, default=161)
ap.add_argument("--reboot", action="store_true")
args = ap.parse_args()
D, PORT = args.device, args.port
passn = failn = 0


def ok(cond, what):
    global passn, failn
    if cond:
        passn += 1
        print("PASS", what)
    else:
        failn += 1
        print("FAIL", what)


def info(what):
    print("INFO", what)


# ------------------------------------------------------------------ MCP

_rpc_id = 0


def mcp(tool, arguments=None, timeout=20):
    """tools/call; returns (structuredContent or None, error text or None)"""
    global _rpc_id
    _rpc_id += 1
    body = json.dumps({"jsonrpc": "2.0", "id": _rpc_id, "method": "tools/call",
                       "params": {"name": tool, "arguments": arguments or {}}}).encode()
    req = urllib.request.Request("http://%s:%d/mcp" % (D, args.mcp_port), body,
                                 {"Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        j = json.loads(r.read().decode())
    if "error" in j:
        return None, j["error"].get("message", str(j["error"]))
    res = j.get("result", {})
    if res.get("isError"):
        txt = " ".join(c.get("text", "") for c in res.get("content", []))
        return None, txt
    return res.get("structuredContent"), None


# ------------------------------------------------------------------ BER helpers

def length(n, form=0):
    """form 0 minimal, 2 = 0x82 hh ll, 4 = 0x84 00 00 hh ll (lwIP accepts all three)"""
    if form == 4:
        return b"\x84\x00\x00" + struct.pack(">H", n)
    if n < 0x80 and form != 2:
        return bytes([n])
    return b"\x82" + struct.pack(">H", n)


def tlv(tag, val, form=0):
    return bytes([tag]) + length(len(val), form) + val


def integer(v):
    return tlv(0x02, bytes([v]))


def octets(s):
    return tlv(0x04, s if isinstance(s, bytes) else s.encode())


SYSDESCR = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])
SYSUPTIME = bytes([0x2B, 6, 1, 2, 1, 1, 3, 0])
USMUSERTABLE = bytes([0x2B, 6, 1, 6, 3, 15, 1, 2, 2])
STATUS = bytes([0x2B, 6, 1, 4, 1, 0x86, 0x8D, 0x1F, 1, 2, 0])   # 1.3.6.1.4.1.99999.1.2.0


def pdu(tag, oid, value=None, reqid=0x1234, form=0):
    vb = tlv(0x30, tlv(0x06, oid, form) + (value if value is not None else b"\x05\x00"), form)
    body = tlv(0x02, struct.pack(">I", reqid)[1:]) + integer(0) + integer(0) + tlv(0x30, vb, form)
    return tlv(tag, body, form)


def v2c(community, oid=SYSDESCR, tag=0xA0, value=None, form=0, outer_form=None, version=1):
    msg = integer(version) + octets(community) + pdu(tag, oid, value, form=form)
    return tlv(0x30, msg, form if outer_form is None else outer_form)


def v3(eid=b"", user=b"", auth=b"", priv=b"", flags=0x04, gd_extra=0, ctx_name=b"", oid=SYSDESCR, form=0):
    gd = integer(42) + tlv(0x02, b"\x05\xdc") + tlv(0x04, bytes([flags])) + integer(3)
    gdt = tlv(0x30, gd, form)
    if gd_extra:   # declared length longer than the four fields (decoy-USM-block trick)
        gdt = bytes([0x30, len(gd) + gd_extra]) + gd
    usm = tlv(0x30, octets(eid) + integer(1) + integer(1) + octets(user) + octets(auth) + octets(priv), form)
    scoped = tlv(0x30, octets(eid) + octets(ctx_name) + pdu(0xA0, oid, form=form), form)
    return tlv(0x30, integer(3) + gdt + tlv(0x04, usm, form) + scoped, form)


def read_tl(b, i):
    tag = b[i]
    n = b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, n, i


def response(b):
    """(pdu tag, error-status) of a v1/v2c response, or ("v3", None)"""
    try:
        _, _, i = read_tl(b, 0)
        _, n, i = read_tl(b, i)
        ver = b[i]
        i += n
        if ver == 3:
            return ("v3", None)
        _, n, i = read_tl(b, i)
        i += n
        tag, _, i = read_tl(b, i)
        _, n, i = read_tl(b, i)
        i += n
        _, n, i = read_tl(b, i)
        return (tag, int.from_bytes(b[i:i + n], "big"))
    except IndexError:
        return ("short", None)


def first_vb(b):
    try:
        _, _, i = read_tl(b, 0)
        for _ in range(2):
            _, n, i = read_tl(b, i)
            i += n
        _, _, i = read_tl(b, i)
        for _ in range(3):
            _, n, i = read_tl(b, i)
            i += n
        _, _, i = read_tl(b, i)
        _, _, i = read_tl(b, i)
        _, n, i = read_tl(b, i)
        oid = b[i:i + n]
        i += n
        tag, n, i = read_tl(b, i)
        return oid, tag, b[i:i + n]
    except IndexError:
        return None


# ------------------------------------------------------------------ transport and health

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send(frame, wait=1.0, s=sock):
    s.settimeout(wait)
    s.sendto(frame, (D, PORT))
    try:
        data, _ = s.recvfrom(65535)
        return data
    except socket.timeout:
        return None


def drain():
    sock.settimeout(0.2)
    try:
        while True:
            sock.recvfrom(65535)
    except socket.timeout:
        pass


state = {}


def engine():
    e, err = mcp("get_v3_engine")
    return e or {}


def baseline():
    st, _ = mcp("get_status")
    e = engine()
    state["boots"] = e.get("engine_boots")
    state["eid"] = bytes.fromhex(e.get("engine_id", ""))
    state["up"] = st["uptime_s"]
    state["snmp"] = st.get("snmp", {})
    info("engine %s boots %s uptime %s s" % (e.get("engine_id"), state["boots"], state["up"]))
    return send(v2c("public"), 2.0) is not None


def healthy(what):
    drain()
    try:
        st, _ = mcp("get_status")
        up = st["uptime_s"]
        boots = engine().get("engine_boots")
    except Exception as e:   # noqa: BLE001
        ok(False, "%s: MCP failed: %s" % (what, e))
        return
    snmp_ok = send(v2c("public"), 2.0) is not None
    alive = snmp_ok and boots == state["boots"] and up >= state["up"]
    ok(alive, "%s: still answering, no reboot (boots %s, uptime %s -> %s s)" % (what, boots, state["up"], up))
    state["up"] = up


def no_reply(frame, what):
    r = send(frame, 1.5)
    ok(r is None, "%s: no reply%s" % (what, "" if r is None else " (got %r)" % (response(r),)))


# ------------------------------------------------------------------ tests

if not baseline():
    print("FAIL device %s does not answer v2c 'public' on UDP %d" % (D, PORT))
    sys.exit(1)
EID = state["eid"]
c0 = state["snmp"]

# C1: unauthenticated v3 frames with an oversize msgAuthenticationParameters (stack overflow
# in unpatched lwIP)
for n in (13, 100, 1000):
    no_reply(v3(EID, b"simuser", b"A" * n), "C1 auth params %d bytes, our engine ID" % n)
no_reply(v3(b"", b"nobody", b"A" * 1000), "C1 auth params 1000 bytes, empty engine ID")
for _ in range(50):
    send(v3(EID, b"", b"\x41" * 1200), 0.05)
healthy("C1 x50 oversize msgAuthenticationParameters")

# the other fixed-size v3 fields over their limit, and a datagram over 1500 bytes
no_reply(v3(EID, b"u", priv=b"P" * 9), "msgPrivacyParameters 9 bytes")
no_reply(v3(EID + b"X" * 30, b"u"), "msgAuthoritativeEngineID 41 bytes")
no_reply(v3(EID, b"U" * 32), "msgUserName 32 bytes")
r = send(v3(EID, b"u", ctx_name=b"C" * 33), 1.5)
ok(r is None or response(r)[0] == "v3", "contextName 33 bytes: no reply or a USM report only")
no_reply(v3(EID, b"", b"A" * 1600), "datagram over 1500 bytes")
healthy("oversize v3 fields")

# v3 discovery must still be answered (report), also with 0x84 long-form lengths
r = send(v3(), 2.0)
ok(r is not None and response(r)[0] == "v3", "v3 discovery still answered (report)")
r = send(v3(form=4), 2.0)
ok(r is not None and response(r)[0] == "v3", "v3 discovery with 0x84 lengths still answered")

# H1 variant A: the old internal placeholder communities are unknown communities now
for c in (b"\x01", b"\x01v3", b"\x01\x00public", b"public\x00x", b"", b"v3"):
    no_reply(v2c(c), "v2c GET with community %r" % c)
no_reply(v2c(b"\x01", tag=0xA5), "v2c GETBULK with community 0x01")
no_reply(v2c(b"\x01", version=0), "v1 GET with community 0x01")

# H1 variant B: 0x84 long-form outer length (the old pre-parse failed open on it)
r = send(v2c("public", outer_form=4), 2.0)
ok(r is not None and response(r) == (0xA2, 0), "v2c GET 'public' with 0x84 outer length: answered")
r = send(v2c("public", version=0), 2.0)
ok(r is not None and response(r) == (0xA2, 0), "v1 GET 'public': answered")
no_reply(v2c(b"\x01", outer_form=4), "v2c GET community 0x01 with 0x84 outer length")
no_reply(v2c(b"\x01", tag=0xA3, oid=STATUS, value=octets("pwned"), outer_form=4),
         "v2c SET community 0x01 with 0x84 outer length")
r = send(v2c("public", tag=0xA3, oid=STATUS, value=octets("pwned"), form=4), 2.0)
ok(r is not None and response(r)[0] == 0xA2 and response(r)[1] != 0,
   "v2c SET with ro community 'public' and 0x84 lengths: refused (error-status %s)" % (r and response(r)[1]))
v, err = mcp("get_value", {"ref": "status"})
ok(v is not None and "pwned" not in json.dumps(v), "scalar 'status' unchanged (%s)" % (v or err))

# H1 variant C: msgGlobalData declared longer than its fields (decoy security parameters)
no_reply(v3(EID, b"simuser", gd_extra=20), "v3 msgGlobalData length inflated by 20")
no_reply(v3(EID, b"simuser", gd_extra=1), "v3 msgGlobalData length inflated by 1")
no_reply(v2c("public", version=2), "version 2 (invalid) GET")
healthy("H1 bypass frames")

# H6: usmUserTable walk, and a user name one character over the limit
oid, rows = USMUSERTABLE, 0
for _ in range(200):
    r = send(v2c("public", oid, tag=0xA1), 2.0)
    vb = first_vb(r) if r else None
    if not vb or not vb[0].startswith(USMUSERTABLE) or vb[1] in (0x80, 0x81, 0x82):
        break
    oid = vb[0]
    rows += 1
info("usmUserTable walk: %d cells" % rows)
too_long = "abcdefghijklmnopqrstuvwxyz0123456789"[:max(1, 31 - len(EID))]
res, err = mcp("add_v3_user", {"name": too_long, "auth": "none", "access": "ro"})
ok(res is None and err and "at most" in err,
   "add_v3_user refuses a %d-char name with the %d-byte engine ID: %s" % (len(too_long), len(EID), err))
if res is not None:
    mcp("remove_v3_user", {"name": too_long})
fits = too_long[:-1]
res, err = mcp("add_v3_user", {"name": fits, "auth": "none", "access": "ro"})
ok(res is not None, "add_v3_user accepts a %d-char name: %s" % (len(fits), err))
oid, rows2 = USMUSERTABLE, 0
for _ in range(200):
    r = send(v2c("public", oid, tag=0xA1), 2.0)
    vb = first_vb(r) if r else None
    if not vb or not vb[0].startswith(USMUSERTABLE) or vb[1] in (0x80, 0x81, 0x82):
        break
    oid = vb[0]
    rows2 += 1
ok(rows2 > rows, "usmUserTable walk with the longest allowed name: %d cells" % rows2)
mcp("remove_v3_user", {"name": fits})
healthy("H6 usmUserTable walks")

# H4: sysUpTime overridden with a 255-byte octet string, then a trap (stack overflow before)
res, err = mcp("add_scalar", {"name": "upovr", "oid": "1.3.6.1.2.1.1.3", "type": "octet_string", "value": "U" * 255})
info("override sysUpTime as octet_string: %s" % (err or "ok"))
if res is not None:
    t, err = mcp("send_trap", {"oid": "coldStart", "receivers": [{"host": "192.0.2.1", "version": "v2c"}]}, timeout=30)
    ok(t is not None, "send_trap with an octet_string sysUpTime override: %s" % (err or "sent"))
    mcp("remove_scalar", {"name": "upovr"})
healthy("H4 send_trap")

# lesson 32: OID arcs over 32 bits are refused
res, err = mcp("add_scalar", {"name": "bigarc", "oid": "1.3.6.1.4.1.99999.4294967296", "type": "integer", "value": 1})
ok(res is None, "add_scalar with an arc of 2^32 refused: %s" % err)
if res is not None:
    mcp("remove_scalar", {"name": "bigarc"})

# M2: community edits must not stall SNMP (keys are not re-localized for unchanged users)
gaps, stop = [], threading.Event()


def poller():
    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    last = time.time()
    while not stop.is_set():
        if send(v2c("public"), 2.0, s2) is not None:
            now = time.time()
            gaps.append(now - last)
            last = now
        time.sleep(0.1)


th = threading.Thread(target=poller)
th.start()
for i in range(3):
    mcp("add_community", {"name": "tmp%d" % i, "access": "ro"})
    mcp("remove_community", {"name": "tmp%d" % i})
stop.set()
th.join()
ok(gaps and max(gaps) < 1.0, "SNMP GET gap during 6 community edits: max %.2f s" % (max(gaps) if gaps else -1))

# random garbage and mutations of valid frames
random.seed(13)
seeds = [v2c("public"), v2c("public", outer_form=4), v2c("public", version=0), v3(),
         v3(EID, b"simuser", b"A" * 12, b"B" * 8)]
for i in range(600):
    b = bytearray(random.choice(seeds))
    for _ in range(random.randint(1, 4)):
        b[random.randrange(len(b))] = random.randrange(256)
    send(bytes(b) if i % 3 else os.urandom(random.randint(1, 300)), 0.02)
healthy("600 mutated and random frames")

st, _ = mcp("get_status")
c1 = st.get("snmp", {})
info("counters: asn_parse_errs %s -> %s, bad_community %s -> %s, bad_versions %s -> %s" % (
    c0.get("asn_parse_errs"), c1.get("asn_parse_errs"), c0.get("bad_community"), c1.get("bad_community"),
    c0.get("bad_versions"), c1.get("bad_versions")))
ok(c1.get("asn_parse_errs", 0) > c0.get("asn_parse_errs", 0), "asn_parse_errs increased")
ok(c1.get("bad_community", 0) > c0.get("bad_community", 0), "bad_community increased")

# lesson 16: snmpEngineBoots is persisted and counts boots
if args.reboot:
    b0 = engine().get("engine_boots")
    mcp("reboot")
    time.sleep(3)
    b1 = None
    for _ in range(30):
        try:
            b1 = engine().get("engine_boots")
            break
        except Exception:   # noqa: BLE001
            time.sleep(2)
    ok(b0 is not None and b1 == b0 + 1, "snmpEngineBoots %s -> %s across a reboot" % (b0, b1))

print("---- malformed.py: %d passed, %d failed" % (passn, failn))
sys.exit(1 if failn else 0)
