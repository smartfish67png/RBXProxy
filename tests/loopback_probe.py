"""Admin-only probe: does a `true` WinDivert filter capture loopback UDP?

Compares a `true` handle against an explicit `loopback and udp` handle.
Writes loopback_probe_result.json.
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

from win_divert import WinDivert, parse_packet, WINDIVERT_LAYER_NETWORK

OUT_PATH = os.path.join(HERE, "loopback_probe_result.json")


def probe(filter_text):
    seen = []
    try:
        with WinDivert(filter_text, layer=WINDIVERT_LAYER_NETWORK) as wd:
            def cap():
                deadline = time.time() + 4
                while time.time() < deadline:
                    n = wd.recv(timeout_ms=300)
                    if n is None:
                        continue
                    p = parse_packet(wd.buffer, n)
                    payload = bytes(wd.buffer[p.data_offset:p.data_offset+p.data_len])
                    if b"PROBE" in payload:
                        seen.append(payload[:32])
                    wd.send(wd.buffer, n)
            t = threading.Thread(target=cap)
            t.start()
            recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            recv.bind(("127.0.0.1", 53011))
            recv.settimeout(2)
            send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send.bind(("127.0.0.1", 53010))
            send.sendto(b"PROBE-12345", ("127.0.0.1", 53011))
            try:
                data, _ = recv.recvfrom(2048)
                delivered = data.decode(errors="replace")
            except socket.timeout:
                delivered = "TIMEOUT"
            time.sleep(1.5)
            t.join(timeout=2)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"seen": [s.decode(errors="replace") for s in seen], "delivered": delivered}


def main():
    result = {
        "true_filter": probe("true"),
        "loopback_filter": probe("loopback and udp"),
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
