"""Elevated throughput check: how fast does the proxy relay packets?

Runs rbxproxy.run_capture with --udp-ports 53010 in a thread, blasts N
loopback UDP datagrams to 127.0.0.1:53010, and times how long it takes for
all of them to be re-injected and delivered to the receiving socket.
Writes perf_result.json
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
OUT_PATH = os.path.join(HERE, "perf_result.json")

N = 3000
PACKET = b"X" * 100

args = rbxproxy.build_parser().parse_args(
    ["monitor", "--udp-ports", "53010", "--duration", "30", "--quiet"]
)


def monitor():
    rbxproxy.run_capture(args, ruleset=None, verbose=False)


def main():
    result = {}
    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    time.sleep(4)  # let the monitor resolve domains + open its handle

    recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    recv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    recv.bind(("127.0.0.1", 53010))
    recv.settimeout(20)
    send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    send.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    send.bind(("127.0.0.1", 53009))

    got = 0
    recv_first, recv_last = None, None
    buckets = [0] * 60
    t0 = time.perf_counter()
    for _ in range(N):
        send.sendto(PACKET, ("127.0.0.1", 53010))
    t_sent = time.perf_counter()
    burst_off = t_sent  # offset for all receiver timestamps
    try:
        while got < N:
            recv.recvfrom(2048)
            now = time.perf_counter()
            if recv_first is None:
                recv_first = now - burst_off
            recv_last = now - burst_off
            i = int((now - t0) * 10)
            if 0 <= i < len(buckets):
                buckets[i] += 1
            got += 1
    except socket.timeout:
        result["timeout"] = True
    t1 = time.perf_counter()

    result["sent"] = N
    result["received"] = got
    result["send_burst_s"] = round(t_sent - t0, 3)
    result["relay_total_s"] = round(t1 - t0, 3)
    result["throughput_pps"] = round(got / max(1e-6, t1 - t0), 1)
    result["timeout"] = result.get("timeout", False)
    result["recv_first_s"] = round(recv_first, 3) if recv_first else None
    result["recv_last_s"] = round(recv_last, 3) if recv_last else None
    result["recv_buckets_100ms"] = buckets[:20]

    t.join(timeout=40)  # let the monitor finish so its perf dump prints

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
