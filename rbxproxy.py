"""RBXProxy - a WinDivert-based transparent proxy for Roblox traffic.

Capture is scoped to the hostnames in the ROBLOX_*.txt domain lists (plus
optional direct game-server IPs).  Every captured packet can be logged,
dropped, allowed, or have its payload modified according to rules.json, then
is re-injected onto the network stack.

Run with an ADMINISTRATOR console:
    python rbxproxy.py resolve          # show resolved IPs + kernel filter
    python rbxproxy.py self-test        # no-admin functional self tests
    python rbxproxy.py status           # check WinDivert.dll + driver
    python rbxproxy.py monitor          # capture + log Roblox traffic
    python rbxproxy.py proxy            # apply rules.json to live traffic
"""

import argparse
import contextlib
import ctypes
import heapq
import ipaddress
import json
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from typing import List

import domains
import rules
import win_divert
from win_divert import (
    WinDivert,
    WinDivertError,
    WINDIVERT_LAYER_NETWORK,
    WINDIVERT_ADDRESS,
    parse_packet,
    calc_checksums,
    IPPROTO_TCP,
    IPPROTO_UDP,
)

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}

WINDIVERT_URL = (
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/"
    "WinDivert-2.2.2-A.zip"
)

HERE = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# setup / status / resolve
# ---------------------------------------------------------------------------


def cmd_setup(args):
    os.makedirs(os.path.join(HERE, "bin"), exist_ok=True)
    os.makedirs(os.path.join(HERE, "tools"), exist_ok=True)

    dll = os.path.join(HERE, "bin", "WinDivert.dll")
    if os.path.exists(dll) and os.path.getsize(dll) > 0:
        print("WinDivert binaries already present in 'bin'.")
        return

    print("Downloading WinDivert 2.2.2 ...")
    req = urllib.request.Request(WINDIVERT_URL, headers={"User-Agent": "rbxproxy"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(
        os.path.join(HERE, "tools", "WinDivert-2.2.2-A.zip"), "wb"
    ) as out:
        out.write(resp.read())

    with zipfile.ZipFile(os.path.join(HERE, "tools", "WinDivert-2.2.2-A.zip")) as z:
        for member in z.namelist():
            z.extract(member, os.path.join(HERE, "tools"))

    src = os.path.join(HERE, "tools", "WinDivert-2.2.2-A", "x64")
    for name in ("WinDivert.dll", "WinDivert.lib", "WinDivert64.sys"):
        if os.path.exists(os.path.join(src, name)):
            shutil_copy(os.path.join(src, name), os.path.join(HERE, "bin", name))
    # WinDivert.dll also looks for the driver under the plain name.
    sysfile = os.path.join(HERE, "bin", "WinDivert64.sys")
    if os.path.exists(sysfile) and not os.path.exists(os.path.join(HERE, "bin", "WinDivert.sys")):
        shutil_copy(sysfile, os.path.join(HERE, "bin", "WinDivert.sys"))
    print("Done. Binaries are in 'bin'.")


def shutil_copy(src, dst):
    import shutil

    shutil.copyfile(src, dst)


def cmd_status(args):
    print("WinDivert.dll : OK (loaded, x64)")
    print("layer         : network (0)")
    try:
        with WinDivert("false", layer=WINDIVERT_LAYER_NETWORK) as wd:
            major = wd.get_param(win_divert.WINDIVERT_PARAM_VERSION_MAJOR)
            minor = wd.get_param(win_divert.WINDIVERT_PARAM_VERSION_MINOR)
            print("driver        : OK")
            print(f"driver version: {major}.{minor}")
    except WinDivertError as exc:
        print(f"driver        : FAILED - {exc}")
        print(
            "note: an elevated console is required. If you are already elevated, "
            "the WinDivert.sys driver may be blocked (Memory Integrity / vulnerable "
            "driver blocklist)."
        )


def cmd_resolve(args):
    ds = domains.DomainSet().resolve(args.domains, dns=args.dns)
    for host, category in ds.hosts:
        ips = sorted(ds.host_ips4.get(host, set()) | ds.host_ips6.get(host, set()))
        print(f"[{category}] {host} -> {', '.join(ips) if ips else 'NO DNS'}")

    if ds.resolve_errors:
        print("\nunresolvable hosts (check the lists / connectivity):")
        for entry in ds.resolve_errors:
            print("  " + entry)

    game_ips = collect_game_ips(args)
    if game_ips:
        print("\ngame-server IPs (from running Roblox processes):")
        for ip in sorted(game_ips):
            print("  " + ip)

    filters = build_full_filters(ds, game_ips, args)
    print(f"\nWinDivert filters ({len(filters)} handle(s)):")
    for f in filters:
        print("  " + f)
    for f in filters:
        win_divert.compile_filter(f)
    print("\nfilter compiles OK")


def cmd_apply_hosts(args):
    print("Resolving Roblox hostnames via DoH and writing to hosts file...")
    try:
        count, path = domains.apply_hosts(args.domains, dns=args.dns)
        print(f"Success: written {count} host entries to {path}")
        print("Your browser/OS can now resolve all Roblox CDN/service domains!")
    except PermissionError:
        print(f"error: Permission denied when writing to {domains.HOSTS_PATH}.", file=sys.stderr)
        print("Please run this command from an ELEVATED (Administrator) console.", file=sys.stderr)
        sys.exit(1)


def cmd_remove_hosts(args):
    try:
        removed = domains.remove_hosts()
        if removed:
            print(f"Success: removed RBXProxy entries from {domains.HOSTS_PATH}")
        else:
            print("No RBXProxy entries found in hosts file.")
    except PermissionError:
        print(f"error: Permission denied when modifying {domains.HOSTS_PATH}.", file=sys.stderr)
        print("Please run this command from an ELEVATED (Administrator) console.", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# game process / endpoint discovery
# ---------------------------------------------------------------------------


def roblox_pids():
    """PIDs of running Roblox processes, discovered via tasklist."""
    try:
        out = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    pids = set()
    for line in out.splitlines():
        parts = line.strip().split(",")
        if len(parts) < 2:
            continue
        name = parts[0].strip().strip('"').lower()
        if "roblox" in name:
            try:
                pids.add(int(parts[1].strip().strip('"')))
            except ValueError:
                pass
    return pids


def collect_game_ips(args):
    """Direct game-server IPs: explicit --game-ip values plus remote endpoints
    of running Roblox processes from netstat."""
    game = set(args.game_ip)

    if not args.game:
        return game

    pids = roblox_pids()
    if not pids:
        print("note: no running Roblox process found; using --game-ip only")
        return game

    try:
        netstat = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True, timeout=30
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return game

    for line in netstat.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[-1])
        except ValueError:
            continue
        if pid not in pids:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        remote = parts[2] if proto == "TCP" else (parts[2] if len(parts) >= 5 else "*:*")
        host = remote.rsplit(":", 1)[0].strip("[]")
        if host and host not in ("*", "0.0.0.0", "::", "127.0.0.1"):
            game.add(host)
    return game


# WinDivert limits the source filter string (~8 KB) and the compiled object
# (~4 KB).  Keep a safety margin on both so DNS churn never breaks capture.
FILTER_SOURCE_MAX = 7000
FILTER_OBJECT_MAX = 3600

# Max exact-IP blocks per filter chunk; keeps every chunk well under the
# WinDivert source/object limits when the IP set is split across handles.
MAX_BLOCKS_PER_CHUNK = 40


def _fits(filter_str: str) -> bool:
    if len(filter_str) > FILTER_SOURCE_MAX:
        return False
    try:
        obj = win_divert.compile_filter(filter_str)
    except WinDivertError:
        return False
    return len(obj) <= FILTER_OBJECT_MAX


def _build_v4_cidr_filter(ds, game_ips: set, min_prefix: int = 24) -> str:
    """Fallback: merge IPv4 addresses into CIDR blocks of at least
    ``min_prefix`` (wider capture, much smaller filter, and immune to CDN
    IP rotation inside the covered subnets)."""
    ip4 = set(ds.all_ips4) | {i for i in game_ips if ":" not in i}
    out_terms, inn_terms = [], []
    for net, prefix in domains._to_cidrs(ip4, 4, min_prefix):
        span = 1 << (32 - prefix)
        lo = int(ipaddress.ip_address(net))
        term = domains._range_term("ip.DstAddr", lo, lo + span - 1, 32)
        out_terms.append(term)
        inn_terms.append(term.replace("ip.DstAddr", "ip.SrcAddr"))
    if not out_terms:
        return "false"
    return "((outbound) and ({})) or ((inbound) and ({}))".format(
        " or ".join(out_terms), " or ".join(inn_terms)
    )


def build_full_filters(ds, game_ips, args) -> List[str]:
    """Build the WinDivert filter list for capture.

    Returns a LIST of mutually-exclusive filter strings, one per handle.
    Splitting is required because the resolved Roblox IP set (every host
    unioned with its system-DNS answers) far exceeds the ~8 KB source /
    ~4 KB compiled-object limits of a single WinDivert filter.  Each chunk
    holds a subset of the IPs (plus optional extra port terms), and every
    packet matches exactly one chunk, so no packet is ever re-injected
    twice.

    When --all-https is on, the domain IP chunks are subsumed by the 443
    catch-all and are skipped; the game/udp port terms live in a separate
    chunk without the 443 overlap.
    """
    if args.capture_all:
        return ["true"]

    # Port-based capture terms (never overlapping the IP chunks below).
    port_terms = []
    if args.all_udp_gameports:
        if args.all_https:
            # 443 (QUIC) is already covered by the all-https chunk.
            port_terms.append(
                "(outbound and udp and "
                "(udp.DstPort >= 49152 and udp.DstPort <= 65535))"
            )
        else:
            port_terms.append(
                "(outbound and udp and "
                "(udp.DstPort == 443 or "
                "(udp.DstPort >= 49152 and udp.DstPort <= 65535)))"
            )
    if args.udp_ports:
        ports = [p for p in args.udp_ports if not (args.all_https and p == 443)]
        if ports:
            port_terms.append(
                "(outbound and udp and ("
                + " or ".join(f"udp.DstPort == {p}" for p in ports)
                + "))"
            )

    if args.all_https:
        chunks = [
            "((outbound and (tcp.DstPort == 443 or udp.DstPort == 443)) or "
            "(inbound and (tcp.SrcPort == 443 or udp.SrcPort == 443)))"
        ] + port_terms
        return chunks if chunks else ["false"]

    def ip_terms(blocks, field):
        terms = []
        for net, prefix in blocks:
            span = 1 << (32 - prefix)
            lo = int(ipaddress.ip_address(net))
            terms.append(domains._range_term(field, lo, lo + span - 1, 32))
        return " or ".join(terms)

    def ip_chunk(blocks4):
        out = ip_terms(blocks4, "ip.DstAddr")
        inn = ip_terms(blocks4, "ip.SrcAddr")
        if not out:
            return None
        return f"((outbound) and ({out})) or ((inbound) and ({inn}))"

    ip4 = set(ds.all_ips4) | {i for i in game_ips if ":" not in i}
    ip6 = set(ds.all_ips6) | {i for i in game_ips if ":" in i}

    chunks = []
    if ip4:
        blocks4 = domains._to_cidrs(ip4, 4, 32)
        # ~40 exact blocks per chunk keeps source < ~4 KB and object < ~3 KB
        for i in range(0, len(blocks4), MAX_BLOCKS_PER_CHUNK):
            c = ip_chunk(blocks4[i : i + MAX_BLOCKS_PER_CHUNK])
            if c and _fits(c):
                chunks.append(c)

    if ip6:
        blocks6 = domains._to_cidrs(ip6, 6, 128)
        terms6 = []
        for net, prefix in blocks6:
            span = 1 << (128 - prefix)
            lo = int(ipaddress.ip_address(net))
            terms6.append(domains._range_term("ipv6.DstAddr", lo, lo + span - 1, 128))
        out6 = " or ".join(terms6)
        if out6:
            c6 = (
                f"((outbound) and ({out6})) or "
                f"((inbound) and ({out6.replace('ipv6.DstAddr', 'ipv6.SrcAddr')}))"
            )
            if _fits(c6):
                chunks.append(c6)
            else:
                print(
                    "note: dropped IPv6 terms to fit the WinDivert filter "
                    "size limit",
                    file=sys.stderr,
                )

    if port_terms:
        chunks.append(" or ".join(port_terms))

    if not chunks:
        raise SystemExit(
            "no Roblox IPs resolved and no game endpoints found - nothing to "
            "capture. Run 'python rbxproxy.py resolve' to debug."
        )
    return chunks


# ---------------------------------------------------------------------------
# packet processing
# ---------------------------------------------------------------------------


def hexdump(data: bytes, limit: int = 128) -> str:
    data = data[:limit]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        hx = hx.ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hx}  {asc}")
    return "\n".join(lines)


def build_view(p, addr, buffer, length, ds):
    proto_num = p.protocol
    proto = PROTO_NAMES.get(proto_num, str(proto_num))
    src_ip = p.src_addr()
    dst_ip = p.dst_addr()
    tcp = p.tcp
    udp = p.udp
    sport = (
        socket.ntohs(tcp.SrcPort)
        if tcp else (socket.ntohs(udp.SrcPort) if udp else None)
    )
    dport = (
        socket.ntohs(tcp.DstPort)
        if tcp else (socket.ntohs(udp.DstPort) if udp else None)
    )
    payload = bytes(buffer[p.data_offset : p.data_offset + p.data_len])

    cats = set(ds.categories_for(src_ip)) | set(ds.categories_for(dst_ip))
    view = rules.PacketView(
        outbound=bool(addr.Outbound),
        ipv6=p.is_ipv6,
        protocol=proto,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=sport,
        dst_port=dport,
        payload=payload,
        categories=sorted(cats),
        length=length,
    )
    return view, payload


def is_game_udp(view) -> bool:
    """True for outbound UDP packets to game ports (443 = QUIC/HTTP3 and the
    49152-65535 game protocol range).  These are the packets the --dejitter
    jitter buffer smooths."""
    if not view.outbound or view.protocol != "udp":
        return False
    port = view.dst_port
    return port == 443 or (port is not None and 49152 <= port <= 65535)


def apply_modify(p, buffer, length, spec, warn):
    """Apply a payload-modification spec.  Returns (buffer, new_length)."""
    mtype = spec.get("type", "replace")
    data_off = p.data_offset
    if data_off is None or data_off < 0 or data_off > length:
        warn("modify skipped: no payload offset")
        return buffer, length

    old = bytes(buffer[data_off:length])

    if mtype == "write":
        off = int(spec.get("offset", 0))
        data = bytes.fromhex(spec.get("hex", ""))
        if off < 0:
            off = max(0, len(old) + off)
        new = old[:off] + data + old[off + len(data) :]

    elif mtype == "xor":
        key = bytes.fromhex(spec.get("key_hex", "01"))
        limit = int(spec.get("limit", len(old)))
        if not key:
            key = b"\x01"
        new = bytes(b ^ key[i % len(key)] for i, b in enumerate(old[:limit])) + old[limit:]

    else:  # replace
        search = bytes.fromhex(spec.get("search_hex", ""))
        replace = bytes.fromhex(spec.get("replace_hex", ""))
        limit = int(spec.get("limit", 1))
        new = old
        for _ in range(limit):
            idx = new.find(search)
            if idx < 0:
                break
            new = new[:idx] + replace + new[idx + len(search) :]

    if new == old:
        return buffer, length

    if len(new) == len(old):
        ctypes.memmove(ctypes.addressof(buffer) + data_off, new, len(new))
        calc_checksums(buffer, length)
        return buffer, length

    # Length changed: rebuild the packet and fix the length fields.
    if p.tcp is not None:
        warn(
            "length-changing modification on a TCP segment can desync the "
            "stream; prefer equal-length replaces"
        )
    prefix = bytearray(buffer[:data_off])
    if p.ipv4 is not None:
        prefix[2:4] = (data_off + len(new)).to_bytes(2, "big")
    if p.ipv6 is not None:
        prefix[4:6] = ((data_off - 40) + len(new)).to_bytes(2, "big")
    if p.udp is not None and data_off >= 8:
        transport_off = data_off - 8
        prefix[transport_off + 4 : transport_off + 6] = (8 + len(new)).to_bytes(2, "big")

    rebuilt = bytes(prefix) + new
    buf = ctypes.create_string_buffer(rebuilt)
    calc_checksums(buf, len(rebuilt))
    return buf, len(rebuilt)


# ---------------------------------------------------------------------------
# capture loop
# ---------------------------------------------------------------------------


class Stats:
    def __init__(self):
        self.per_cat = {}
        self.per_action = {}
        self.total = 0
        self.dropped = 0
        self.modified = 0
        self.paced = 0
        self.start = time.time()

    def add(self, view, action):
        self.total += 1
        self.per_action[action] = self.per_action.get(action, 0) + 1
        for cat in view.categories or ["?"]:
            entry = self.per_cat.setdefault(cat, [0, 0])
            entry[0] += 1
            entry[1] += view.length
        if action == "drop":
            self.dropped += 1
        if action == "modify":
            self.modified += 1

    def line(self):
        cats = "  ".join(
            f"{c}:{n[0]}/{n[1]}B" for c, n in sorted(self.per_cat.items())
        )
        acts = "  ".join(f"{a}:{n}" for a, n in sorted(self.per_action.items()))
        paced = f"pace={self.paced} " if self.paced else ""
        return (
            f"[{time.time() - self.start:5.0f}s] total={self.total} "
            f"drop={self.dropped} mod={self.modified} {paced}| {acts} | {cats}"
        )


DNS_WATCH_FILTER = (
    "(outbound and udp and udp.DstPort == 53) or "
    "(inbound and udp and udp.SrcPort == 53)"
)


def _dns_query_name(buf, n, off=0):
    """Extract the QNAME from a plain-DNS query, or None if the packet is
    not a well-formed query (responses, truncated frames, compression
    pointers in the question section are all rejected).

    ``off`` is the DNS message offset within ``buf`` (0 for a bare DNS
    message; 28 for an IPv4+UDP packet, 48 for IPv6+UDP)."""
    def byte_at(i):
        v = buf[i]
        return v if isinstance(v, int) else v[0]

    if n - off < 12:
        return None
    if byte_at(off + 2) & 0x80:  # QR bit set -> response, not a query
        return None
    if struct.unpack(">H", buf[off + 4 : off + 6])[0] < 1:  # no questions
        return None
    end = n
    i = off + 12
    parts = []
    while i < end:
        ln = byte_at(i)
        if ln == 0:
            return ".".join(parts) if parts else None
        if ln & 0xC0:  # compression pointers are not allowed in a QNAME
            return None
        i += 1
        if i + ln > end:
            return None
        parts.append(buf[i : i + ln].decode("ascii", "ignore"))
        i += ln
    return None


class DnsLearner(threading.Thread):
    """Adaptive filter & DNS override: watches plain-DNS queries on UDP/53,
    resolves Roblox hostnames via DoH/DoT, feeds new IPs back to the capture
    loop, and synthesizes clean DNS responses to eliminate ERR_NAME_NOT_RESOLVED."""

    RELEARN_INTERVAL = 30.0  # seconds between re-resolving the same name

    def __init__(self, suffixes, dns_mode="auto", dns_override=True):
        super().__init__(name="dns-learner", daemon=True)
        self.suffixes = sorted(suffixes)
        self.dns_mode = dns_mode
        self.dns_override = dns_override
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._learned = set()       # every IP the learner has resolved
        self._reported = set()      # IPs the capture loop has already seen
        self._last_resolved = {}    # hostname -> (timestamp, ips4, ips6)
        self.failed = False

    def stop(self):
        self._stop_event.set()

    def poll_new_ips(self):
        with self._lock:
            new = sorted(self._learned - self._reported)
            self._reported |= set(new)
        return new

    def _matches(self, name):
        return any(
            name == s or name.endswith("." + s) for s in self.suffixes
        )

    def run(self):
        try:
            with WinDivert(DNS_WATCH_FILTER, layer=WINDIVERT_LAYER_NETWORK) as wd:
                while not self._stop_event.is_set():
                    n = wd.recv(timeout_ms=500)
                    if n is None:
                        continue
                    p = parse_packet(wd.buffer, n)
                    name = None
                    if p.udp is not None and p.data_offset:
                        name = _dns_query_name(wd.buffer, n, p.data_offset)
                    if not name or not self._matches(name):
                        try:
                            wd.send(wd.buffer, n, wd.addr)
                        except WinDivertError:
                            pass
                        continue

                    now = time.time()
                    cached = self._last_resolved.get(name)
                    if not cached or (now - cached[0] >= self.RELEARN_INTERVAL):
                        try:
                            ips4, ips6 = domains._resolve_many([name], self.dns_mode)[name]
                        except Exception:  # noqa: BLE001
                            ips4, ips6 = set(), set()
                        self._last_resolved[name] = (now, ips4, ips6)
                        if ips4:
                            with self._lock:
                                self._learned |= ips4
                    else:
                        _, ips4, ips6 = cached

                    handled_dns = False
                    if self.dns_override and (ips4 or ips6):
                        resp = win_divert.build_dns_response_packet(
                            wd.buffer, n, p, ips4, ips6
                        )
                        if resp:
                            try:
                                resp_buf = ctypes.create_string_buffer(resp, len(resp))
                                in_addr = WINDIVERT_ADDRESS()
                                in_addr.Outbound = 0
                                in_addr.IPChecksum = 1
                                in_addr.UDPChecksum = 1
                                wd.send(resp_buf, len(resp), in_addr)
                                handled_dns = True
                            except WinDivertError:
                                pass

                    if not handled_dns:
                        try:
                            wd.send(wd.buffer, n, wd.addr)
                        except WinDivertError:
                            pass
        except WinDivertError:
            self.failed = True
            print(
                "warning: DNS learner could not open its handle - "
                "adaptive filtering disabled",
                file=sys.stderr,
            )
        except Exception:  # noqa: BLE001 - never take the capture loop down
            self.failed = True
            print(
                "warning: DNS learner crashed - adaptive filtering disabled",
                file=sys.stderr,
            )
            raise


def run_capture(args, ruleset, verbose=False):
    ds = domains.DomainSet().resolve(args.domains, dns=args.dns)
    game_ips = collect_game_ips(args)
    for ip in game_ips:
        ds.ip_categories.setdefault(ip, set()).add("GAME")
        ds.ip_hosts.setdefault(ip, set()).add("game-server")

    filters = build_full_filters(ds, game_ips, args)
    for f in filters:
        win_divert.compile_filter(f)
    print(f"resolved {len(ds.hosts)} hosts, {len(game_ips)} game IPs")
    print(f"filter: {len(filters)} handle(s) - " + " OR ".join(filters))

    if ds.resolve_errors:
        print(
            f"warning: {len(ds.resolve_errors)} host(s) did not resolve - "
            "run 'rbxproxy.py resolve' to list them",
            file=sys.stderr,
        )

    log_handle = None
    if args.log:
        log_handle = open(args.log, "w", encoding="utf-8")

    learner = None
    if getattr(args, "adaptive", False) and not args.capture_all:
        suffixes = set()
        for path in domains.find_domain_files(args.domains).values():
            for line in domains.load_domains(path):
                base = line[2:] if line.startswith("*.") else line
                suffixes.add(base)
        learner = DnsLearner(sorted(suffixes), dns_mode=args.dns)
        learner.start()
        print(
            f"adaptive: watching UDP/53 for {len(learner.suffixes)} "
            "Roblox domain suffixes"
        )

    stats = Stats()
    warnings = [0]

    def warn(msg):
        warnings[0] += 1
        if warnings[0] <= 5:
            print(f"warning: {msg}", file=sys.stderr)

    # One capture thread per handle: each blocks in its own recv (no shared
    # polling timeout), snapshots the packet, and hands it to the single
    # processing thread via a bounded queue.  Before this, the handles were
    # polled round-robin and every idle handle burned its full split of the
    # 250ms budget - with traffic on one IP chunk and 5 handles that cost
    # ~150ms of wasted waits per packet (~4 pps).
    capture_stop = threading.Event()
    packet_q = queue.Queue(maxsize=2048)

    def spawn_handles(filters2):
        hs = [
            WinDivert(f, layer=WINDIVERT_LAYER_NETWORK) for f in filters2
        ]

        def capture_loop(h):
            while not capture_stop.is_set():
                n = h.recv(timeout_ms=250)
                if n is None:
                    continue
                # buffer/addr are reused by the next recv - snapshot now
                raw = bytes(h.buffer[:n])
                addr = WINDIVERT_ADDRESS()
                ctypes.memmove(
                    ctypes.addressof(addr),
                    ctypes.addressof(h.addr),
                    ctypes.sizeof(WINDIVERT_ADDRESS),
                )
                packet_q.put((h, raw, n, addr))

        ts = []
        for h in hs:
            t = threading.Thread(
                target=capture_loop, args=(h,),
                name="capture-handle", daemon=True,
            )
            t.start()
            ts.append(t)
        return hs, ts

    try:
        handles, recv_threads = spawn_handles(filters)
        last_summary = time.time()
        last_refresh = time.time()
        loop_start = time.time()

        # --dejitter jitter buffer: (deadline, seq, packet, length, addr)
        pace_queue = []
        pace_seq = [0]
        pace_delay = getattr(args, "dejitter", 0) / 1000.0

        def drain_pace():
            while pace_queue:
                _, _, buf, ln, addr = heapq.heappop(pace_queue)
                try:
                    handles[0].send(buf, ln, addr)
                except WinDivertError:
                    pass

        def reopen(filters2):
            nonlocal handles, recv_threads
            capture_stop.set()
            for t in recv_threads:
                t.join(timeout=2)
            for h in handles:
                h.close()
            while not packet_q.empty():
                try:
                    packet_q.get_nowait()
                except queue.Empty:
                    break
            capture_stop.clear()
            handles, recv_threads = spawn_handles(filters2)

        try:
            while True:
                if (
                    getattr(args, "duration", 0)
                    and time.time() - loop_start >= args.duration
                ):
                    print(
                        f"\nstopping after {args.duration:.0f}s (--duration)",
                        flush=True,
                    )
                    break
                now = time.time()
                while pace_queue and pace_queue[0][0] <= now:
                    _, _, buf, ln, addr = heapq.heappop(pace_queue)
                    try:
                        handles[0].send(buf, ln, addr)
                    except WinDivertError:
                        pass
                wait = 250
                if pace_queue:
                    wait = max(
                        1,
                        min(wait, int((pace_queue[0][0] - now) * 1000) + 1),
                    )
                try:
                    h, raw, n, addr = packet_q.get(timeout=wait / 1000.0)
                except queue.Empty:
                    pass
                else:
                    buf = ctypes.create_string_buffer(raw)
                    p = parse_packet(buf, n)
                    view, payload = build_view(p, addr, buf, n, ds)

                    if ruleset is not None:
                        action, rule = ruleset.decide(view)
                    else:
                        action, rule = "allow", None

                    if verbose:
                        cats = ",".join(view.categories) or "-"
                        rule_tag = f"/{rule.name}" if rule is not None else ""
                        print(
                            f"{time.strftime('%H:%M:%S')} "
                            f"{'OUT' if view.outbound else 'IN '} {view.protocol:4s} "
                            f"{view.src_ip}:{view.src_port} -> {view.dst_ip}:{view.dst_port} "
                            f"[{cats}] {view.length}B {action}{rule_tag}",
                            flush=True,
                        )
                        if getattr(args, "hexdump", False) and payload:
                            print(hexdump(payload))

                    if action == "drop":
                        stats.add(view, "drop")
                        if log_handle:
                            emit_log(log_handle, view, action, rule)
                        continue

                    try:
                        if action == "modify" and rule is not None and rule.modify:
                            new_buf, new_len = apply_modify(
                                p, buf, n, rule.modify, warn
                            )
                            h.send(new_buf, new_len, addr)
                            stats.add(view, "modify")
                            if log_handle or verbose:
                                emit_log(log_handle, view, "modify", rule, payload)
                            continue

                        if pace_delay and is_game_udp(view):
                            # schedule the paced re-inject; `buf`/`addr` are our
                            # private copies and stay alive via the heap entry
                            heapq.heappush(
                                pace_queue,
                                (
                                    time.time() + pace_delay,
                                    pace_seq[0],
                                    buf,
                                    n,
                                    addr,
                                ),
                            )
                            pace_seq[0] += 1
                            stats.paced += 1
                        else:
                            h.send(buf, n, addr)
                        stats.add(view, action)
                        if log_handle or (rule is not None and rule.log):
                            emit_log(log_handle, view, action, rule, payload)
                    except WinDivertError:
                        pass

                now = time.time()

                if args.summary_sec and now - last_summary >= args.summary_sec:
                    last_summary = now
                    sys.stderr.write("\r" + stats.line() + "   ")
                    sys.stderr.flush()

                if args.refresh and now - last_refresh >= args.refresh:
                    last_refresh = now
                    ds2 = domains.DomainSet().resolve(args.domains, dns=args.dns)
                    game2 = collect_game_ips(args)
                    for ip in game2:
                        ds2.ip_categories.setdefault(ip, set()).add("GAME")
                    filters2 = build_full_filters(ds2, game2, args)
                    if filters2 != filters:
                        print("\nIP set changed - reopening handles")
                        reopen(filters2)
                        filters = filters2
                        ds = ds2
                        game_ips = game2

                if learner is not None:
                    if learner.failed:
                        learner = None
                    else:
                        learned = learner.poll_new_ips()
                        if learned:
                            for ip in learned:
                                ds.ip_categories.setdefault(ip, set()).add("LEARNED")
                                ds.ip_hosts.setdefault(ip, set()).add("dns-learned")
                            ds.host_ips4.setdefault("dns-learned", set()).update(
                                learned
                            )
                            filters2 = build_full_filters(ds, game_ips, args)
                            if filters2 != filters:
                                print(
                                    f"\nlearned {len(learned)} new Roblox "
                                    "IP(s) from DNS - reopening handles",
                                    flush=True,
                                )
                                reopen(filters2)
                                filters = filters2

        finally:
            # flush any still-buffered paced packets before the handles
            # close, so --dejitter never drops traffic on shutdown
            drain_pace()

    except KeyboardInterrupt:
        print("\nstopped by user")

    finally:
        capture_stop.set()
        for t in recv_threads:
            t.join(timeout=2)
        for h in handles:
            h.close()
        if learner is not None:
            learner.stop()
            learner.join(timeout=5)
        if log_handle:
            log_handle.close()
        print(stats.line())


def emit_log(log_handle, view, action, rule, payload=None):
    if log_handle:
        rec = {
            "ts": time.time(),
            "action": action,
            "dir": "outbound" if view.outbound else "inbound",
            "proto": view.protocol,
            "src": f"{view.src_ip}:{view.src_port}",
            "dst": f"{view.dst_ip}:{view.dst_port}",
            "categories": view.categories,
            "len": view.length,
            "rule": rule.name if rule else None,
            "payload_hex": payload.hex() if payload else None,
        }
        log_handle.write(json.dumps(rec) + "\n")
        log_handle.flush()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_ports(value: str):
    """argparse type: '443,8443,49152' -> [443, 8443, 49152]."""
    ports = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port: {part!r}")
        if not (1 <= port <= 65535):
            raise argparse.ArgumentTypeError(f"port out of range: {port}")
        ports.append(port)
    return ports


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rbxproxy",
        description="WinDivert-based transparent proxy for Roblox traffic.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--domains", action="append", default=None, metavar="FILE",
        help="domain list file (repeatable). Defaults to the ROBLOX_*.txt files.",
    )
    common.add_argument(
        "--game", action="store_true",
        help="also capture direct game-server IPs from running Roblox processes",
    )
    common.add_argument(
        "--game-ip", action="append", default=[], metavar="IP",
        help="add an explicit game-server IP to capture (repeatable)",
    )
    common.add_argument(
        "--all-udp-gameports", action="store_true",
        help="also capture outbound UDP on game ports: 443 (QUIC/HTTP3) and "
             "49152-65535 (game protocol)",
    )
    common.add_argument(
        "--dejitter", type=float, default=0, metavar="MS",
        help="jitter buffer for outbound UDP game traffic: hold packets for "
             "this many milliseconds and release them at a steady rate to "
             "smooth bursts (0 = off). Adds latency equal to MS.",
    )
    common.add_argument(
        "--udp-ports", type=parse_ports, default=[], metavar="PORTS",
        help="also capture outbound UDP to these destination ports "
             "(comma-separated, e.g. 443 for QUIC/HTTP3)",
    )
    common.add_argument(
        "--all-https", action="store_true",
        help="also relay ALL HTTPS (TCP and UDP port 443, both directions) in "
             "addition to the resolved Roblox IPs. Any image/CDN host - even "
             "IPs that rotate or were never resolved - gets the same "
             "capture/re-inject treatment that keeps Roblox working. This is "
             "the most complete DPI bypass possible without a tunnel or a "
             "MITM certificate. Pair with --quiet to avoid verbose spam.",
    )
    common.add_argument(
        "--adaptive", action="store_true",
        help="adaptive filter: watch the machine's DNS queries (UDP/53) and "
             "auto-learn IPs for any hostname under the Roblox domains, "
             "reopening the capture filter on the fly. CDN IP rotation and "
             "new subdomains are picked up without a restart, so the filter "
             "always covers what the game is actually connecting to.",
    )
    common.add_argument(
        "--dns",
        choices=("system", "doh", "cloudflare", "google", "cleanbrowsing",
                 "opendns", "dot", "auto"),
        default="auto",
        help="how to resolve the domain lists: system DNS, DoH "
             "(cloudflare-dns.com, dns.google, doh.cleanbrowsing.org or "
             "doh.opendns.com), or DoT (1.1.1.1, 8.8.8.8, 185.228.168.9 or "
             "208.67.222.222). 'cloudflare' is an alias for 'doh'. 'auto' "
             "(default) tries CleanBrowsing DoH first - it returns the most "
             "loadable image CDN answers - then OpenDNS DoH, Cloudflare DoH, "
             "Google DoH, and system DNS.",
    )
    common.add_argument(
        "--capture-all", action="store_true",
        help="capture ALL outbound/inbound traffic (debug/wide monitor)",
    )
    common.add_argument("--refresh", type=float, default=0, metavar="SEC",
                        help="periodically re-resolve domains and reopen the handle")
    common.add_argument("--duration", type=float, default=0, metavar="SEC",
                        help="stop automatically after this many seconds "
                             "(0 = run until Ctrl+C)")

    monitor = sub.add_parser(
        "monitor", parents=[common],
        help="capture + log Roblox-domain traffic (pass-through, nothing blocked)",
    )
    monitor.add_argument("--hexdump", action="store_true", help="print payload hex")
    monitor.add_argument("--log", metavar="FILE", help="write JSONL packet log")
    monitor.add_argument("--summary-sec", type=float, default=3.0)
    monitor.add_argument("--quiet", action="store_true")

    proxy = sub.add_parser(
        "proxy", parents=[common],
        help="full proxy: apply rules.json (allow/drop/modify) to live traffic",
    )
    proxy.add_argument("--rules", default=rules.DEFAULT_RULES_PATH, metavar="FILE")
    proxy.add_argument("--log", metavar="FILE", help="write JSONL packet log")
    proxy.add_argument("--summary-sec", type=float, default=3.0)
    proxy.add_argument("--quiet", action="store_true")

    sub.add_parser("setup", help="download + install the WinDivert binaries")
    sub.add_parser("status", help="check WinDivert.dll + kernel driver")
    sub.add_parser(
        "resolve", parents=[common],
        help="resolve domain lists to IPs and print the kernel filter",
    )
    sub.add_parser(
        "apply-hosts", parents=[common],
        help="resolve Roblox hostnames via DoH and write to Windows hosts file",
    )
    sub.add_parser(
        "remove-hosts",
        help="remove RBXProxy entries from Windows hosts file",
    )
    sub.add_parser("self-test", help="run no-admin functional self tests")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "setup":
        cmd_setup(args)
    elif args.cmd == "status":
        cmd_status(args)
    elif args.cmd == "resolve":
        cmd_resolve(args)
    elif args.cmd == "apply-hosts":
        cmd_apply_hosts(args)
    elif args.cmd == "remove-hosts":
        cmd_remove_hosts(args)
    elif args.cmd == "self-test":
        import self_test

        raise SystemExit(self_test.run())
    elif args.cmd == "monitor":
        run_capture(args, ruleset=None, verbose=True)
    elif args.cmd == "proxy":
        rs = rules.RuleSet.load(args.rules)
        print(
            f"loaded {len(rs.rules)} rule(s) from {args.rules} "
            f"(default: {rs.default_action})"
        )
        run_capture(args, ruleset=rs, verbose=False)
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except WinDivertError as exc:
        print(f"windivert error: {exc}", file=sys.stderr)
        sys.exit(1)
