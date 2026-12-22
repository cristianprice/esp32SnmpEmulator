"""H3 + L7: a slow client must not hold the MCP task past the deadline.

  python3 h3_l7_slow_client.py <device>[:port]

H3: send POST /mcp headers with Content-Length 16000 and then nothing. The server must close
    the socket within 30 s + 8 s (+ one 10 s receive timeout), and a get_status sent meanwhile
    must be answered by then (before the fix it waited until the client gave up).
L7: request a reply larger than lwIP's TCP send buffer (walk with max 200, ~16 KB) with a
    256-byte receive buffer and read one byte per second. The server must give up after
    30 s + 1 s per 2 KB of the reply (+ 10 s): get_status must answer and the slow socket
    must be closed by the device.
"""
import socket
import threading
import time

from mcp import Check, target, timed_status

host, port = target()
ck = Check("H3/L7 slow clients")
LIMIT_H3 = 30 + 16000 // 2048 + 10 + 5


def watch_close(sock, result):
    t0 = time.monotonic()
    sock.settimeout(LIMIT_H3 + 60)
    try:
        while sock.recv(1024):
            pass
    except OSError:
        pass
    result.append(time.monotonic() - t0)


# ---- H3: silent body ----
s = socket.create_connection((host, port))
s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 16000\r\n\r\n")
closed = []
th = threading.Thread(target=watch_close, args=(s, closed))
th.start()
time.sleep(1)
dt, _ = timed_status(host, port, timeout=LIMIT_H3 + 30)
ck(dt <= LIMIT_H3, "get_status during a silent 16000-byte body answered in %.1f s (limit %d)" % (dt, LIMIT_H3))
th.join()
ck(closed and closed[0] <= LIMIT_H3, "server closed the silent client after %.1f s" % (closed[0] if closed else -1))
s.close()

# ---- L7: slow reader ----
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
s.connect((host, port))
body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"walk","arguments":{"max":200}}}'
s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s"
          % (len(body), body))
data = bytearray()


def slow_read():
    s.settimeout(5)
    while True:
        try:
            b = s.recv(1)
        except socket.timeout:
            continue
        except OSError:
            return
        if not b:
            return
        data.extend(b)
        time.sleep(1)


th = threading.Thread(target=slow_read, daemon=True)
th.start()
time.sleep(2)
dt, _ = timed_status(host, port, timeout=180)
ck(dt <= 30 + 64 + 10, "get_status during a 1 B/s reader answered in %.1f s" % dt)
# The device has given up on the slow reader by now: drain fast and expect EOF/reset with
# fewer body bytes than the advertised Content-Length.
th.join(timeout=0)
s.settimeout(15)
try:
    while True:
        b = s.recv(4096)
        if not b:
            break
        data.extend(b)
except OSError:
    pass
CRLF = bytes([13, 10])
head, _, rest = bytes(data).partition(CRLF + CRLF)
length = None
for line in head.split(CRLF):
    if line.lower().startswith(b"content-length:"):
        length = int(line.split(b":", 1)[1])
ck(length is None or len(rest) < length,
   "device cut the slow reader off (%d of %s body bytes)" % (len(rest), length))
s.close()
ck.done()
