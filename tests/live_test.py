"""End-to-end live test for the WinDivert driver (REQUIRES ADMIN).

Uses loopback UDP traffic to prove the full pipeline against the real kernel
driver: open -> recv -> parse -> payload modify -> recalc checksums -> re-inject
-> delivery to the receiving socket.

Run elevated:
    python live_test.py
(or via the powershell helper below).  Results are written to
live_test_result.json.
"""

import ctypes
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

import win_divert
from win_divert import (
    WinDivert,
    parse_packet,
    calc_checksums,
    WINDIVERT_LAYER_NETWORK,
)

OUT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_test_result.json")

LOCAL_PORT = 53000
PEER_PORT = 53001
SEND_PAYLOAD = b"RBXPROXY-LIVETEST-12345"
EXPECTED = "RBXPROXY-MODIFIED-12345"


def run():
    result = {"ok": False, "errors": [], "received": None, "modified_triggered": False}
    try:
        with WinDivert(
            "loopback and udp and "
            f"(udp.SrcPort == {LOCAL_PORT} or udp.DstPort == {LOCAL_PORT} "
            f"or udp.SrcPort == {PEER_PORT} or udp.DstPort == {PEER_PORT})",
            layer=WINDIVERT_LAYER_NETWORK,
        ) as wd:
            stop = [False]
            modified = [False]

            def capture():
                while not stop[0]:
                    n = wd.recv(timeout_ms=250)
                    if n is None:
                        continue
                    p = parse_packet(wd.buffer, n)
                    if p.udp is None:
                        wd.send(wd.buffer, n)
                        continue
                    payload = bytes(wd.buffer[p.data_offset : p.data_offset + p.data_len])
                    sport = socket.ntohs(p.udp.SrcPort)
                    dport = socket.ntohs(p.udp.DstPort)
                    if (
                        sport == LOCAL_PORT
                        and dport == PEER_PORT
                        and b"LIVETEST" in payload
                        and not modified[0]
                    ):
                        idx = payload.index(b"LIVETEST")
                        ctypes.memmove(
                            ctypes.addressof(wd.buffer) + p.data_offset + idx,
                            b"MODIFIED",
                            8,
                        )
                        calc_checksums(wd.buffer, n)
                        modified[0] = True
                    wd.send(wd.buffer, n)

            thread = threading.Thread(target=capture)
            thread.start()

            recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            recv.bind(("127.0.0.1", PEER_PORT))
            recv.settimeout(5)

            send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send.bind(("127.0.0.1", LOCAL_PORT))
            send.sendto(SEND_PAYLOAD, ("127.0.0.1", PEER_PORT))

            try:
                data, _ = recv.recvfrom(2048)
                result["received"] = data.decode(errors="replace")
            except socket.timeout:
                result["errors"].append(
                    "no datagram received within 5s (packet was not re-injected)"
                )

            time.sleep(1)
            stop[0] = True
            thread.join(timeout=3)
            result["modified_triggered"] = bool(modified[0])

            ok = (
                result["received"] == EXPECTED
                and result["modified_triggered"]
                and not result["errors"]
            )
            result["ok"] = ok

            if ok:
                print(f"PASS: {result['received']} (captured, modified, re-injected)")
            else:
                print("FAIL:", json.dumps(result))
    except Exception as exc:  # noqa: BLE001
        result["errors"].append(f"{type(exc).__name__}: {exc}")
        print("FAIL:", exc)

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    return result["ok"]


if __name__ == "__main__":
    raise SystemExit(0 if run() else 1)
