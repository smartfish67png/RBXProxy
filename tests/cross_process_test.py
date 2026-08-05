"""Admin-only cross-process loopback test.

Parent starts a child process that opens a `true` WinDivert handle, then the
parent sends a loopback UDP probe.  Checks whether the child captures it and
whether the parent's receiver gets the re-injected datagram.
Writes cross_process_result.json
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

OUT_PATH = os.path.join(HERE, "cross_process_result.json")
CHILD_LOG = os.path.join(HERE, "cross_process_child.json")

CHILD = r"""
import json, os, socket, sys, threading, time
sys.path.insert(0, r"ROOT_PLACEHOLDER")
from win_divert import WinDivert, parse_packet, WINDIVERT_LAYER_NETWORK
CHILD_LOG = os.path.join(os.getcwd(), "cross_process_child.json")
seen = []""".replace("ROOT_PLACEHOLDER", ROOT)
CAPTURED = [0]
def dump():
    with open(CHILD_LOG, "w") as fh:
        json.dump({"seen": [s.decode(errors="replace") for s in seen],
                   "captured_total": CAPTURED[0]}, fh)
with open(CHILD_LOG, "w") as fh:
    json.dump({"started": True}, fh)
def worker():
    try:
        with WinDivert("true", layer=WINDIVERT_LAYER_NETWORK) as wd:
            deadline = time.time() + 9
            while time.time() < deadline:
                n = wd.recv(timeout_ms=300)
                if n is None:
                    continue
                CAPTURED[0] += 1
                p = parse_packet(wd.buffer, n)
                payload = bytes(wd.buffer[p.data_offset:p.data_offset+p.data_len])
                if b"PROBE" in payload:
                    seen.append(payload[:40])
                wd.send(wd.buffer, n)
    except Exception as exc:
        with open(CHILD_LOG, "a") as fh:
            fh.write("ERR: %r\n" % (exc,))
t = threading.Thread(target=worker, daemon=True)
t.start()
for _ in range(10):
    time.sleep(1)
    dump()
t.join(timeout=10)
dump()
"""


def main():
    result = {"parent_received": None, "child_seen": []}
    proc = subprocess.Popen(
        [sys.executable, "-c", CHILD], cwd=HERE,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(4)
        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv.bind(("127.0.0.1", 53021))
        recv.settimeout(4)
        send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send.bind(("127.0.0.1", 53020))
        send.sendto(b"PROBE-CROSS-12345", ("127.0.0.1", 53021))
        try:
            data, _ = recv.recvfrom(2048)
            result["parent_received"] = data.decode(errors="replace")
        except socket.timeout:
            result["parent_received"] = "TIMEOUT"
        proc.wait(timeout=15)
        out, _ = proc.communicate(timeout=5)
        result["child_output"] = out
        if os.path.exists(CHILD_LOG):
            with open(CHILD_LOG) as fh:
                cdata = json.load(fh)
            result["child_seen"] = cdata.get("seen", [])
            result["child_captured_total"] = cdata.get("captured_total", None)
            result["child_started"] = cdata.get("started", None)
    finally:
        if proc.poll() is None:
            proc.kill()
        with open(OUT_PATH, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
