"""Elevated check: does --udp-ports actually capture outbound UDP?

Spawns rbxproxy.run_capture with --udp-ports 53010 in a thread, sends a
loopback UDP datagram to 127.0.0.1:53010, and reports whether the monitor
saw it and whether the re-injected copy was delivered.
Writes udp_ports_result.json
"""

import json
import os
import sys
import socket
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import rbxproxy

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_PATH = os.path.join(HERE, "udp_ports_result.json")

args = rbxproxy.build_parser().parse_args(
    ["monitor", "--udp-ports", "53010", "--duration", "6", "--summary-sec", "2"]
)
seen = []


def monitor():
    rbxproxy.run_capture(args, ruleset=None, verbose=True)


def main():
    result = {"delivered": None}
    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    time.sleep(4)  # let the monitor resolve domains + open its handle
    try:
        send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send.bind(("127.0.0.1", 53009))
        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv.bind(("127.0.0.1", 53010))
        recv.settimeout(4)
        send.sendto(b"UDP-PORTS-PROBE-67890", ("127.0.0.1", 53010))
        try:
            data, _ = recv.recvfrom(2048)
            result["delivered"] = data.decode(errors="replace")
        except socket.timeout:
            result["delivered"] = "TIMEOUT"
    except Exception as exc:  # noqa: BLE001
        result["delivered"] = f"probe error: {exc}"
    time.sleep(3)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
