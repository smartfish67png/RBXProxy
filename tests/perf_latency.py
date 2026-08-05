"""Elevated latency check: sequential round-trips through the relay.

Sends one UDP datagram, waits for its re-injected copy, repeats.  Reports
per-packet round-trip latency (p50/max) - isolates per-packet pipeline cost
without burst/queue effects.  Writes perf_latency.json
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
OUT_PATH = os.path.join(HERE, "perf_latency.json")

N = 60
PACKET = b"L" * 64

args = rbxproxy.build_parser().parse_args(
    ["monitor", "--udp-ports", "53010", "--duration", "60", "--quiet"]
)


def monitor():
    rbxproxy.run_capture(args, ruleset=None, verbose=False)


def main():
    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    time.sleep(4)

    recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    recv.bind(("127.0.0.1", 53010))
    recv.settimeout(10)
    send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    send.bind(("127.0.0.1", 53009))

    lat = []
    failed = 0
    for _ in range(N):
        t0 = time.perf_counter()
        send.sendto(PACKET, ("127.0.0.1", 53010))
        try:
            recv.recvfrom(2048)
            lat.append(time.perf_counter() - t0)
        except socket.timeout:
            failed += 1

    lat.sort()
    result = {
        "roundtrips": len(lat),
        "timeouts": failed,
        "min_ms": round(lat[0] * 1000, 2) if lat else None,
        "p50_ms": round(lat[len(lat) // 2] * 1000, 2) if lat else None,
        "p95_ms": round(lat[int(len(lat) * 0.95)] * 1000, 2) if lat else None,
        "max_ms": round(lat[-1] * 1000, 2) if lat else None,
        "mean_ms": round(sum(lat) / len(lat) * 1000, 2) if lat else None,
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
