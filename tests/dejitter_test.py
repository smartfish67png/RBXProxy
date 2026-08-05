"""Elevated check: --dejitter paces outbound UDP game traffic but still
delivers it.  Sends a loopback UDP probe to 53010 (inside the game-port
range), while the capture loop runs with --dejitter 200.
Writes dejitter_result.json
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

OUT_PATH = os.path.join(HERE, "dejitter_result.json")

args = rbxproxy.build_parser().parse_args(
    ["monitor", "--udp-ports", "53010", "--dejitter", "200",
     "--duration", "6", "--summary-sec", "1"]
)


def monitor():
    rbxproxy.run_capture(args, ruleset=None, verbose=True)


def main():
    result = {"received": [], "first_latency_s": None}
    t = threading.Thread(target=monitor, daemon=True)
    t.start()
    time.sleep(4)
    try:
        send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send.bind(("127.0.0.1", 53009))
        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv.bind(("127.0.0.1", 53010))
        recv.settimeout(0.2)
        send.sendto(b"DEJITTER-PROBE-11111", ("127.0.0.1", 53010))
        t0 = time.time()
        deadline = t0 + 1.5
        while time.time() < deadline:
            try:
                data, _ = recv.recvfrom(2048)
                result["received"].append(
                    {"data": data.decode(errors="replace"),
                     "lat_s": round(time.time() - t0, 3)}
                )
            except socket.timeout:
                pass
        if result["received"]:
            result["first_latency_s"] = result["received"][0]["lat_s"]
    except Exception as exc:  # noqa: BLE001
        result["received"] = [f"probe error: {exc}"]
    time.sleep(3)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
