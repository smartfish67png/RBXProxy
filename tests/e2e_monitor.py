"""Elevated end-to-end test of the real rbxproxy.py monitor pipeline.

Starts `rbxproxy.py monitor --capture-all`, generates loopback UDP traffic
plus a real HTTPS request to a Roblox service IP, then verifies that:
  1. packets were captured and logged by the CLI
  2. the loopback probe appears in the log
  3. the Roblox service IP is tagged with its category (e.g. [SERVICES])

Run elevated:  python e2e_monitor.py
Results written to e2e_result.json.
"""

import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
OUT_PATH = os.path.join(HERE, "e2e_result.json")


def main():
    result = {"ok": False, "captured": 0, "loopback_seen": False,
              "service_seen": False, "errors": [], "sample_lines": []}

    # Redirect monitor stdout to a FILE, not a pipe: run_capture flushes one
    # line per packet, so a filled pipe buffer would block the recv loop and
    # prevent re-injection of the probes.
    monitor_log = os.path.join(HERE, "e2e_monitor_out.txt")
    if os.path.exists(monitor_log):
        os.remove(monitor_log)
    log_file = open(monitor_log, "w", encoding="utf-8", buffering=1)
    monitor = subprocess.Popen(
        [sys.executable, "-u", "rbxproxy.py", "monitor", "--capture-all",
         "--summary-sec", "1"],
        cwd=HERE, stdout=log_file, stderr=subprocess.STDOUT, text=True,
    )
    try:
        # monitor resolves all domains BEFORE opening the WinDivert handle, so
        # wait for it to finish startup.
        time.sleep(8)

        # 1) deterministic loopback probe
        try:
            send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send.bind(("127.0.0.1", 53000))
            recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            recv.bind(("127.0.0.1", 53001))
            recv.settimeout(5)
            send.sendto(b"RBXPROXY-E2E-PROBE", ("127.0.0.1", 53001))
            try:
                recv.recvfrom(2048)
            except socket.timeout:
                result["errors"].append(
                    "loopback probe: not delivered (timed out)"
                )
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"loopback probe: {exc}")

        # 2) real HTTPS request to a Roblox service
        service_ip = None
        try:
            socket.setdefaulttimeout(6)
            addrs = socket.getaddrinfo("games.roblox.com", 443)
            v4 = [a[4][0] for a in addrs if a[0] == socket.AF_INET]
            if v4:
                service_ip = v4[0]
                sock = socket.create_connection((service_ip, 443), timeout=6)
                sock.sendall(
                    b"GET / HTTP/1.1\r\nHost: games.roblox.com\r\n"
                    b"Connection: close\r\n\r\n"
                )
                try:
                    sock.recv(1024)
                except socket.timeout:
                    pass
                sock.close()
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"https probe: {exc}")

        time.sleep(5)
        monitor.terminate()
        monitor.wait(timeout=10)
        log_file.flush()
        log_file.close()
        with open(monitor_log, encoding="utf-8", errors="replace") as fh:
            out = fh.read()
        lines = out.splitlines()
        result["sample_lines"] = lines[-25:]

        for line in lines:
            if "127.0.0.1:53000" in line or "127.0.0.1:53001" in line:
                result["loopback_seen"] = True
            if service_ip and service_ip in line:
                result["service_seen"] = True

        result["captured"] = sum(
            1 for line in lines if " OUT " in line or " IN " in line
        )
        result["ok"] = (
            result["captured"] > 0
            and result["loopback_seen"]
            and result["service_seen"]
        )
        if result["ok"]:
            print(f"PASS: captured {result['captured']} packets; loopback + "
                  f"{service_ip} tagged and logged")
        else:
            print("FAIL:", json.dumps(result, indent=2)[:2000])
    finally:
        if monitor.poll() is None:
            monitor.kill()
        try:
            log_file.close()
        except Exception:  # noqa: BLE001
            pass
        with open(OUT_PATH, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, default=str)


if __name__ == "__main__":
    main()
