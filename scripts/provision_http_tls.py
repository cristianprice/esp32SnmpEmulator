#!/usr/bin/env python3
"""Send an HTTPS certificate and key to the emulator over local USB."""

import argparse
import json
from pathlib import Path
import time
from urllib.request import Request, urlopen


def arm(endpoint, replace):
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "arm_http_tls_usb", "arguments": {"replace": replace}},
    }).encode()
    with urlopen(Request(endpoint, data=body, headers={"Content-Type": "application/json"}), timeout=5) as response:
        message = json.load(response)
    result = message.get("result", {})
    if "error" in message or result.get("isError") or "structuredContent" not in result:
        raise RuntimeError("Device refused to arm USB provisioning")
    return result["structuredContent"]["timeout_s"]


def wait_for(port, expected, deadline):
    while time.monotonic() < deadline:
        line = port.readline(512).strip()
        if line == expected:
            return
        if line.startswith(b"HTTP_SIM_TLS ERROR "):
            raise RuntimeError(line.decode(errors="replace"))
    raise RuntimeError("Device did not acknowledge USB provisioning")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint", help="management URL, e.g. http://192.168.4.1:8080/mcp")
    parser.add_argument("port", help="native USB serial port, e.g. /dev/ttyACM0")
    parser.add_argument("certificate", type=Path, help="PEM certificate chain, leaf first")
    parser.add_argument("key", type=Path, help="unencrypted PEM private key")
    parser.add_argument("--replace", action="store_true", help="replace an existing identity")
    args = parser.parse_args()
    try:
        import serial
    except ImportError:
        parser.exit(1, "USB provisioning requires the pyserial package.\n")

    try:
        cert_size, key_size = args.certificate.stat().st_size, args.key.stat().st_size
        if not (0 < cert_size < 8192 and 0 < key_size < 4096):
            raise ValueError("PEM files must be below 8192 bytes for the chain and 4096 bytes for the key")
        cert, key = args.certificate.read_bytes(), args.key.read_bytes()
        with serial.Serial(args.port, 115200, timeout=0.25, write_timeout=5, exclusive=True) as port:
            port.reset_input_buffer()
            timeout = arm(args.endpoint, args.replace)
            deadline = time.monotonic() + timeout
            wait_for(port, b"HTTP_SIM_TLS READY", deadline)
            port.write(f"HTTP_SIM_TLS {len(cert)} {len(key)}\n".encode())
            port.write(cert)
            port.write(key)
            port.flush()
            wait_for(port, b"HTTP_SIM_TLS OK", deadline)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f"{exc}\n")
    print("HTTPS identity stored.")


if __name__ == "__main__":
    main()
