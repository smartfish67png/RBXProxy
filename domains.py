"""Load the ROBLOX_*.txt domain lists, resolve them to IPs and build the
WinDivert kernel filter that scopes capture to those hosts (per category).
"""

import base64
import concurrent.futures
import http.client
import ipaddress
import json
import os
import socket
import ssl
import struct
import urllib.parse
from typing import Dict, List, Set, Tuple

# Some bare Windows Python installs have no local CA store, which makes the
# verified DoH/DoT TLS handshake fail.  When that happens we fall back to a
# (still-encrypted) unverified connection for the rest of the run.
_SSL_VERIFY = True

DEFAULT_DIR = "domains"


def find_domain_files(paths: List[str]) -> Dict[str, str]:
    """Map category name -> file path. Automatically discovers ROBLOX_*.txt files
    in the domains/ directory or project root unless explicit --domains are given."""
    out: Dict[str, str] = {}
    if paths:
        for p in paths:
            base = os.path.splitext(os.path.basename(p))[0]
            if base.upper().startswith("ROBLOX_"):
                cat = base[7:].upper()
            else:
                cat = base.upper()
            out[cat] = p
        return out

    import sys
    if getattr(sys, "frozen", False):
        here = os.path.dirname(sys.executable)
        meipass = getattr(sys, "_MEIPASS", here)
        search_dirs = [
            os.path.join(here, DEFAULT_DIR),
            here,
            os.path.join(meipass, DEFAULT_DIR),
            meipass,
        ]
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        search_dirs = [os.path.join(here, DEFAULT_DIR), here]

    for sdir in search_dirs:
        if os.path.isdir(sdir):
            for fname in sorted(os.listdir(sdir)):
                if fname.upper().startswith("ROBLOX_") and fname.endswith(".txt"):
                    cat = fname[7:-4].upper()
                    if cat not in out:
                        out[cat] = os.path.join(sdir, fname)
    return out


def load_domains(path: str) -> List[str]:
    domains: List[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip().lower()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            if line.startswith("["):
                continue
            domains.append(line)
    return domains


def _resolve(host: str, timeout: float = 4.0):
    ips4: Set[str] = set()
    ips6: Set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return ips4, ips6
    for fam, _, _, _, sockaddr in infos:
        if fam == socket.AF_INET:
            ips4.add(sockaddr[0])
        elif fam == socket.AF_INET6:
            ips6.add(sockaddr[0].split("%")[0])
    return ips4, ips6


def _doh_lookup(conn, host: str, rtype: int, path: str = "/dns-query"):
    """One DoH query (application/dns-json).  ``path`` is the endpoint prefix
    ("/dns-query" for Cloudflare, "/resolve" for Google).  Returns the parsed
    JSON dict, or None on transport/protocol failure."""
    conn.request(
        "GET",
        f"{path}?name={urllib.parse.quote(host)}&type={rtype}",
        headers={"Accept": "application/dns-json", "User-Agent": "rbxproxy"},
    )
    resp = conn.getresponse()
    if resp.status != 200:
        return None
    try:
        return json.loads(resp.read().decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None


def _connect_doh(host: str, timeout: float):
    global _SSL_VERIFY
    if _SSL_VERIFY:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return http.client.HTTPSConnection(host, timeout=timeout, context=ctx)


def _resolve_doh(host: str, doh_host: str, path: str, timeout: float = 6.0):
    """Resolve a host via DoH over a single keep-alive HTTPS connection.
    Returns (set(ipv4), set(ipv6)); empty sets on any failure.  Only answers
    with Status == NOERROR and a valid address are kept, so CNAME chained
    answers and NXDOMAIN yield empty sets."""
    global _SSL_VERIFY
    for _ in range(2):
        ips4, ips6 = set(), set()
        conn = None
        try:
            conn = _connect_doh(doh_host, timeout)
            for rtype, bucket in ((1, ips4), (28, ips6)):
                data = _doh_lookup(conn, host, rtype, path)
                if not data or data.get("Status") != 0:
                    continue
                for ans in data.get("Answer") or []:
                    if ans.get("type") != rtype:
                        continue
                    try:
                        bucket.add(str(ipaddress.ip_address(ans.get("data", ""))))
                    except (ValueError, ipaddress.AddressValueError):
                        continue
            return ips4, ips6
        except ssl.SSLCertVerificationError:
            _SSL_VERIFY = False
        except OSError:
            return ips4, ips6
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
    return ips4, ips6


def _resolve_cloudflare(host: str, timeout: float = 6.0):
    """Resolve a host via Cloudflare DoH (https://cloudflare-dns.com/dns-query)."""
    return _resolve_doh(host, "cloudflare-dns.com", "/dns-query", timeout)


def _resolve_google(host: str, timeout: float = 6.0):
    """Resolve a host via Google DoH (https://dns.google/resolve).  Uses the
    same JSON schema as Cloudflare, so answers are parsed identically."""
    return _resolve_doh(host, "dns.google", "/resolve", timeout)


def _dot_context(timeout: float):
    global _SSL_VERIFY
    ctx = ssl.create_default_context()
    if not _SSL_VERIFY:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _build_dns_query(host: str, rtype: int, qid: int) -> bytes:
    """Classic DNS query (RD set), length-prefixed framing handled by caller."""
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in host.split("."):
        b = label.encode("ascii", "ignore")
        if b:
            q += bytes([len(b)]) + b
    q += b"\x00"
    q += struct.pack(">HH", rtype, 1)
    return q


def _skip_dns_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        b = data[offset]
        if b == 0:
            return offset + 1
        if b & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + b
    return offset


def _parse_dns_response(data: bytes, want_type: int) -> Set[str]:
    """Extract A (1) / AAAA (28) answer records from a DNS response."""
    if len(data) < 12 or (data[3] & 0x0F) != 0:  # RCODE must be NOERROR
        return set()
    qd, an = struct.unpack(">HH", data[4:8])
    offset = 12
    for _ in range(qd):
        offset = _skip_dns_name(data, offset)
        offset += 4
    ips: Set[str] = set()
    for _ in range(an):
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        if rtype == want_type and (
            (want_type == 1 and rdlen == 4) or (want_type == 28 and rdlen == 16)
        ):
            try:
                ips.add(str(ipaddress.ip_address(rdata)))
            except (ValueError, ipaddress.AddressValueError):
                continue
    return ips


def _recv_exact(sock, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return out


def _resolve_dot_server(
    host: str, server: str, sni: str, timeout: float = 6.0
):
    """Resolve a host via DNS-over-TLS to ``server:853`` with SNI ``sni``.
    One TLS connection per host carries both the A and AAAA queries.
    Returns (set(ipv4), set(ipv6)); empty sets on any failure."""
    global _SSL_VERIFY
    for _ in range(2):
        ips4, ips6 = set(), set()
        try:
            ctx = _dot_context(timeout)
            with socket.create_connection((server, 853), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                    for rtype, bucket in ((1, ips4), (28, ips6)):
                        qid = int.from_bytes(os.urandom(2), "big")
                        q = _build_dns_query(host, rtype, qid)
                        tls.sendall(struct.pack(">H", len(q)) + q)
                        hdr = _recv_exact(tls, 2)
                        if len(hdr) < 2:
                            continue
                        (ln,) = struct.unpack(">H", hdr)
                        resp = _recv_exact(tls, ln)
                        if len(resp) < ln:
                            continue
                        bucket.update(_parse_dns_response(resp, rtype))
            return ips4, ips6
        except ssl.SSLCertVerificationError:
            _SSL_VERIFY = False
        except OSError:
            return ips4, ips6
    return ips4, ips6


def _resolve_dot(host: str, timeout: float = 6.0):
    """Resolve a host via DNS-over-TLS to Cloudflare 1.1.1.1:853."""
    return _resolve_dot_server(host, "1.1.1.1", "cloudflare-dns.com", timeout)


def _resolve_dot_google(host: str, timeout: float = 6.0):
    """Resolve a host via DNS-over-TLS to Google 8.8.8.8:853 (falling back
    to 8.8.4.4:853), with SNI dns.google."""
    for server in ("8.8.8.8", "8.8.4.4"):
        ips4, ips6 = _resolve_dot_server(host, server, "dns.google", timeout)
        if ips4 or ips6:
            return ips4, ips6
    return set(), set()


def _resolve_doh_wire(
    host: str, doh_host: str, path: str, timeout: float = 6.0
):
    """Resolve a host via RFC 8484 wire-format DoH (application/dns-message).
    Used by providers that do not offer the dns-json API (CleanBrowsing,
    OpenDNS).  Returns (set(ipv4), set(ipv6)); empty sets on any failure."""
    global _SSL_VERIFY
    for _ in range(2):
        ips4, ips6 = set(), set()
        conn = None
        try:
            conn = _connect_doh(doh_host, timeout)
            for rtype, bucket in ((1, ips4), (28, ips6)):
                qid = int.from_bytes(os.urandom(2), "big")
                q = _build_dns_query(host, rtype, qid)
                b64 = base64.urlsafe_b64encode(q).decode("ascii").rstrip("=")
                conn.request(
                    "GET",
                    f"{path}?dns={b64}",
                    headers={
                        "Accept": "application/dns-message",
                        "User-Agent": "rbxproxy",
                    },
                )
                resp = conn.getresponse()
                if resp.status != 200:
                    continue
                bucket.update(_parse_dns_response(resp.read(), rtype))
            return ips4, ips6
        except ssl.SSLCertVerificationError:
            _SSL_VERIFY = False
        except OSError:
            return ips4, ips6
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
    return ips4, ips6


def _resolve_cleanbrowsing(host: str, timeout: float = 6.0):
    """Resolve a host via CleanBrowsing DoH (security filter),
    https://doh.cleanbrowsing.org/doh/security-filter/."""
    return _resolve_doh_wire(
        host, "doh.cleanbrowsing.org", "/doh/security-filter/", timeout
    )


def _resolve_opendns(host: str, timeout: float = 6.0):
    """Resolve a host via OpenDNS DoH (https://doh.opendns.com/dns-query)."""
    return _resolve_doh_wire(host, "doh.opendns.com", "/dns-query", timeout)


def _resolve_cleanbrowsing_dot(host: str, timeout: float = 6.0):
    """Resolve a host via CleanBrowsing DoT (security filter),
    185.228.168.9:853 (falling back to 185.228.169.9:853), with SNI
    security-filter-dns.cleanbrowsing.org."""
    for server in ("185.228.168.9", "185.228.169.9"):
        ips4, ips6 = _resolve_dot_server(
            host, server, "security-filter-dns.cleanbrowsing.org", timeout
        )
        if ips4 or ips6:
            return ips4, ips6
    return set(), set()


def _resolve_opendns_dot(host: str, timeout: float = 6.0):
    """Resolve a host via OpenDNS DoT 208.67.222.222:853 (falling back to
    208.67.220.220:853), with SNI dns.opendns.com."""
    for server in ("208.67.222.222", "208.67.220.220"):
        ips4, ips6 = _resolve_dot_server(
            host, server, "dns.opendns.com", timeout
        )
        if ips4 or ips6:
            return ips4, ips6
    return set(), set()


# Provider chains: each host is tried with every provider in order until one
# returns addresses, so a dead resolver never kills resolution for the run.
# CleanBrowsing sits first in "auto" because it is the one that actually
# returns loadable image CDN answers on this network; OpenDNS is next
# because it works too.
_CHAINS = {
    "auto": ("opendns_doh", "opendns_dot", "cleanbrowsing_doh",
             "cloudflare_doh", "google_doh", "system"),
    "doh": ("opendns_doh", "cloudflare_doh", "system"),
    "cloudflare": ("cloudflare_doh", "system"),
    "google": ("google_doh", "system"),
    "cleanbrowsing": ("cleanbrowsing_doh", "cleanbrowsing_dot", "system"),
    "opendns": ("opendns_doh", "opendns_dot", "system"),
    "dot": ("opendns_dot", "cleanbrowsing_dot", "cloudflare_dot",
            "google_dot", "system"),
}

_RESOLVERS = {
    "cleanbrowsing_doh": _resolve_cleanbrowsing,
    "cleanbrowsing_dot": _resolve_cleanbrowsing_dot,
    "opendns_doh": _resolve_opendns,
    "opendns_dot": _resolve_opendns_dot,
    "cloudflare_doh": _resolve_cloudflare,
    "google_doh": _resolve_google,
    "cloudflare_dot": _resolve_dot,
    "google_dot": _resolve_dot_google,
    "system": _resolve,
}


def _chain_resolve(host: str, chain, timeout: float = 6.0):
    for name in chain:
        try:
            ips4, ips6 = _RESOLVERS[name](host, timeout)
        except Exception:  # noqa: BLE001 - never let DNS kill the loop
            ips4, ips6 = set(), set()
        if ips4 or ips6:
            return ips4, ips6
    return set(), set()


def _resolve_many(hosts: List[str], dns: str):
    """Resolve a batch of hosts.  ``dns`` selects the provider chain:
    "auto" tries CleanBrowsing DoH first, then OpenDNS DoH, Cloudflare DoH,
    Google DoH, and finally system DNS; explicit providers ("doh", "google",
    "dot", "cleanbrowsing", "opendns", ...) chain to system DNS as a last
    resort.  System DNS is serial; DoH/DoT providers are parallelised so a
    few dozen hosts stay fast.

    IMPORTANT: whatever the chain answers, the system DNS answers are ALWAYS
    merged in as well.  The game and the browser resolve hosts through the
    OS, not through our DoH chain - if the filter only contained DoH IPs
    (e.g. CleanBrowsing's Akamai edges), the clients' actual connections to
    different edges (CloudFront/AWS) would pass by unreayed and get
    DPI-blocked.  Merging system answers guarantees the filter covers the
    IPs the local clients really use."""
    if dns in ("system", None):
        return {h: _resolve(h) for h in hosts}
    chain = _CHAINS.get(dns, ("system",))
    out: Dict[str, Tuple[Set[str], Set[str]]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futures = {ex.submit(_chain_resolve, h, chain): h for h in hosts}
        for fut in concurrent.futures.as_completed(futures):
            host = futures[fut]
            try:
                chain4, chain6 = fut.result()
            except Exception:  # noqa: BLE001 - never let DNS kill the loop
                chain4, chain6 = set(), set()
            sys4, sys6 = _resolve(host)
            out[host] = (chain4 | sys4, chain6 | sys6)
    return out


class DomainSet:
    """Resolved IPs grouped by category, plus reverse hostname lookup."""

    def __init__(self):
        self.hosts: List[Tuple[str, str]] = []        # (host, category)
        self.host_ips4: Dict[str, Set[str]] = {}
        self.host_ips6: Dict[str, Set[str]] = {}
        self.ip_categories: Dict[str, Set[str]] = {}
        self.ip_hosts: Dict[str, Set[str]] = {}
        self.resolve_errors: List[str] = []

    def resolve(self, file_paths: List[str], dns: str = "auto") -> "DomainSet":
        files = find_domain_files(file_paths)
        seen_hosts: Set[str] = set()
        host_list: List[Tuple[str, str]] = []
        for category, path in files.items():
            for host in load_domains(path):
                if host.startswith("*."):
                    host = host[2:]
                if host in seen_hosts:
                    continue
                seen_hosts.add(host)
                host_list.append((host, category))

        resolved = _resolve_many([h for h, _ in host_list], dns)

        for host, category in host_list:
            ips4, ips6 = resolved.get(host, (set(), set()))
            if not ips4 and not ips6:
                self.resolve_errors.append(f"{category}: {host}")
                continue
            self.hosts.append((host, category))
            self.host_ips4.setdefault(host, set()).update(ips4)
            self.host_ips6.setdefault(host, set()).update(ips6)
            for ip in ips4:
                self.ip_categories.setdefault(ip, set()).add(category)
                self.ip_hosts.setdefault(ip, set()).add(host)
            for ip in ips6:
                self.ip_categories.setdefault(ip, set()).add(category)
                self.ip_hosts.setdefault(ip, set()).add(host)
        return self

    @property
    def all_ips4(self) -> List[str]:
        seen: Set[str] = set()
        out = []
        for ips in self.host_ips4.values():
            for ip in ips:
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
        return out

    @property
    def all_ips6(self) -> List[str]:
        seen: Set[str] = set()
        out = []
        for ips in self.host_ips6.values():
            for ip in ips:
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
        return out

    def categories_for(self, ip: str) -> List[str]:
        return sorted(self.ip_categories.get(ip, []))


# ---------------------------------------------------------------------------
# CIDR merging (helps keep the kernel filter well under the ~4 KB object limit)
# ---------------------------------------------------------------------------


def _to_cidrs(ips: Set[str], family: int, min_prefix: int = 32) -> List[Tuple[str, int]]:
    """Merge a set of IPs into CIDR blocks.  ``min_prefix`` pads every
    address up to a coarser block (e.g. 24 = whole /24s) before merging,
    which shrinks the filter dramatically and makes it immune to CDN IP
    rotation inside the covered subnets."""
    if not ips:
        return []
    bits = 32 if family == 4 else 128
    blocks = [
        (int(ipaddress.ip_address(ip)), bits) for ip in ips
    ]
    if min_prefix < bits:
        mask = ~((1 << (bits - min_prefix)) - 1)
        blocks = [(s & mask, min_prefix) for s, _ in blocks]
    changed = True
    while changed:
        changed = False
        blocks.sort()
        merged: List[Tuple[int, int]] = []
        i, n = 0, len(blocks)
        while i < n:
            if i + 1 < n:
                s1, p1 = blocks[i]
                s2, p2 = blocks[i + 1]
                if p1 == p2 and p1 > 0:
                    step = 1 << (bits - p1)
                    if (s1 & (step * 2 - 1)) == 0 and s2 == s1 + step:
                        merged.append((s1, p1 - 1))
                        changed = True
                        i += 2
                        continue
            merged.append(blocks[i])
            i += 1
        blocks = merged
    if family == 4:
        return [(str(ipaddress.IPv4Address(s)), p) for s, p in blocks]
    return [(str(ipaddress.IPv6Address(s)), p) for s, p in blocks]


def _to_ranges(ips: Set[str], family: int) -> List[Tuple[int, int]]:
    """Merge a set of IPs into the smallest set of contiguous integer ranges.

    WinDivert 2.2.2 has no bitmask operators, so CIDRs are expressed as
    `field >= lo and field <= hi` ranges instead.
    """
    if not ips:
        return []
    bits = 32 if family == 4 else 128
    ints = sorted(int(ipaddress.ip_address(ip)) for ip in ips)
    ranges: List[Tuple[int, int]] = []
    start = prev = ints[0]
    for ip in ints[1:]:
        if ip == prev + 1:
            prev = ip
            continue
        ranges.append((start, prev))
        start = prev = ip
    ranges.append((start, prev))
    return ranges


def _range_term(field: str, lo: int, hi: int, bits: int) -> str:
    """Format an IP range comparison for the WinDivert filter language.

    WinDivert 2.2.2 compares IPv4 addresses with dotted-quad literals
    (hex literals do not match) and IPv6 addresses with colon notation.
    """
    if bits == 32:
        lo_s = str(ipaddress.IPv4Address(lo))
        hi_s = str(ipaddress.IPv4Address(hi))
    else:
        lo_s = str(ipaddress.IPv6Address(lo))
        hi_s = str(ipaddress.IPv6Address(hi))
    if lo == hi:
        return f"{field} == {lo_s}"
    return f"({field} >= {lo_s} and {field} <= {hi_s})"


def build_filter(
    domain_set: DomainSet,
    game_ips: Set[str] = None,
    include_ipv6: bool = True,
    min_prefix: int = 32,
) -> str:
    """Build a WinDivert filter string matching outbound (dst) and inbound
    (src) traffic for the resolved Roblox IPs.  ``game_ips`` is an optional
    extra set of direct game-server IPs to include.  ``include_ipv6`` may be
    set to False to shrink the filter (WinDivert limits its size).
    ``min_prefix`` pads the IPv4 set to coarser blocks (e.g. 24) to shrink
    the filter and ride out CDN IP rotation."""
    game_ips = game_ips or set()

    ip4 = set(domain_set.all_ips4) | {i for i in game_ips if ":" not in i}
    ip6 = set(domain_set.all_ips6) | {i for i in game_ips if ":" in i}

    out_terms: List[str] = []
    inn_terms: List[str] = []

    for net, prefix in _to_cidrs(ip4, 4, min_prefix):
        span = 1 << (32 - prefix)
        lo = int(ipaddress.ip_address(net))
        term = _range_term("ip.DstAddr", lo, lo + span - 1, 32)
        out_terms.append(term)
        inn_terms.append(term.replace("ip.DstAddr", "ip.SrcAddr"))

    if include_ipv6:
        for lo, hi in _to_ranges(ip6, 6):
            term = _range_term("ipv6.DstAddr", lo, hi, 128)
            out_terms.append(term)
            inn_terms.append(term.replace("ipv6.DstAddr", "ipv6.SrcAddr"))

    if not out_terms:
        return "false"

    out = " or ".join(out_terms)
    inn = " or ".join(inn_terms)
    return f"((outbound) and ({out})) or ((inbound) and ({inn}))"


HOSTS_PATH = os.path.expandvars(r"%SystemRoot%\System32\drivers\etc\hosts")
BEGIN_HOSTS_TAG = "# BEGIN RBXPROXY BLOCK"
END_HOSTS_TAG = "# END RBXPROXY BLOCK"


def apply_hosts(domain_file_paths: List[str] = None, dns: str = "auto") -> Tuple[int, str]:
    """Resolve all Roblox domains via DoH and write entries into System32/drivers/etc/hosts."""
    ds = DomainSet().resolve(domain_file_paths or [], dns=dns)
    entries: List[str] = [BEGIN_HOSTS_TAG, "# Auto-generated by RBXProxy - DoH Resolved Roblox Edge IPs"]
    count = 0
    for host, _cat in sorted(ds.hosts):
        ips = sorted(ds.host_ips4.get(host, set()))
        if ips:
            entries.append(f"{ips[0]:<18} {host}")
            count += 1
    entries.append(END_HOSTS_TAG)

    content = ""
    if os.path.exists(HOSTS_PATH):
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()

    if BEGIN_HOSTS_TAG in content and END_HOSTS_TAG in content:
        pre = content.split(BEGIN_HOSTS_TAG)[0].rstrip()
        post = content.split(END_HOSTS_TAG)[1].lstrip()
        base = pre + ("\n\n" if pre else "") + post
        new_content = base.rstrip() + "\n\n"
    else:
        new_content = content.rstrip() + "\n\n"

    new_content += "\n".join(entries) + "\n"
    with open(HOSTS_PATH, "w", encoding="utf-8") as fh:
        fh.write(new_content)
    return count, HOSTS_PATH


def remove_hosts() -> bool:
    """Remove RBXProxy block from System32/drivers/etc/hosts."""
    if not os.path.exists(HOSTS_PATH):
        return False
    with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    if BEGIN_HOSTS_TAG not in content:
        return False
    pre = content.split(BEGIN_HOSTS_TAG)[0].rstrip()
    post = content.split(END_HOSTS_TAG)[1].lstrip()
    new_content = pre + ("\n\n" if pre and post else "") + post
    with open(HOSTS_PATH, "w", encoding="utf-8") as fh:
        fh.write(new_content.strip() + "\n")
    return True
