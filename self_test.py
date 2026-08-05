"""No-admin functional self tests for rbxproxy.

Only the WinDivert helper API is used (parse / checksum / compile / eval),
so this runs without a kernel driver or administrator rights.

Run:  python rbxproxy.py self-test   (or: python self_test.py)
"""

import ctypes
import socket
import struct
import sys

import win_divert
from win_divert import (
    WINDIVERT_ADDRESS,
    WINDIVERT_IPHDR,
    WINDIVERT_IPV6HDR,
    WINDIVERT_TCPHDR,
    WINDIVERT_UDPHDR,
    WINDIVERT_ICMPHDR,
    WINDIVERT_LAYER_NETWORK,
    parse_packet,
    calc_checksums,
    compile_filter,
    format_filter,
    eval_filter,
    sizeof,
    ipv4_str,
)
import domains
import rules

TESTS = []


def test(name):
    def deco(fn):
        TESTS.append((name, fn))
        return fn

    return deco


def ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip_checksum(header: bytes) -> int:
    return ones_complement_checksum(header)


def udp_checksum_v4(src: str, dst: str, udp_whole: bytes) -> int:
    pseudo = (
        socket.inet_aton(src)
        + socket.inet_aton(dst)
        + struct.pack("!BBH", 0, 17, len(udp_whole))
    )
    return ones_complement_checksum(pseudo + udp_whole)


SRC = "192.168.1.50"
DST = "104.22.55.60"
PAYLOAD = b"hello roblox! test"


def build_udp_packet(payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", 5000, 49152, udp_len, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(udp), 0x1234, 0, 64, 17, 0,
        socket.inet_aton(SRC), socket.inet_aton(DST),
    )
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    return ip + udp


# ---------------------------------------------------------------------------
@test("struct sizes match windivert.h")
def t_struct_sizes():
    assert sizeof(WINDIVERT_IPHDR) == 20, sizeof(WINDIVERT_IPHDR)
    assert sizeof(WINDIVERT_IPV6HDR) == 40, sizeof(WINDIVERT_IPV6HDR)
    assert sizeof(WINDIVERT_TCPHDR) == 20, sizeof(WINDIVERT_TCPHDR)
    assert sizeof(WINDIVERT_UDPHDR) == 8, sizeof(WINDIVERT_UDPHDR)
    assert sizeof(WINDIVERT_ICMPHDR) == 8, sizeof(WINDIVERT_ICMPHDR)
    assert sizeof(WINDIVERT_ADDRESS) == 80, sizeof(WINDIVERT_ADDRESS)


@test("byte-order helpers")
def t_byte_order():
    assert win_divert.WinDivertHelperNtohs(0x1234) == 0x3412
    assert win_divert.WinDivertHelperHtons(0x1234) == 0x3412
    assert win_divert.WinDivertHelperNtohl(0x11223344) == 0x44332211
    assert win_divert.WinDivertHelperHtonll(0x0102030405060708) == 0x0807060504030201


@test("IPv4 address helpers")
def t_addr_helpers():
    addr_out = ctypes.c_uint32()
    ok = win_divert.WinDivertHelperParseIPv4Address(b"104.22.55.60", ctypes.byref(addr_out))
    assert ok == 1
    # ParseIPv4Address returns the address in network byte order.
    assert socket.inet_ntoa(struct.pack(">I", addr_out.value)) == "104.22.55.60"
    buf = ctypes.create_string_buffer(32)
    ok = win_divert.WinDivertHelperFormatIPv4Address(addr_out.value, buf, sizeof(buf))
    assert ok == 1 and buf.value == b"104.22.55.60"
    assert ipv4_str(struct.unpack("<I", socket.inet_aton(DST))[0]) == DST


@test("parse crafted IPv4+UDP packet")
def t_parse_udp():
    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))

    assert p.ipv4 is not None and p.ipv6 is None
    assert p.ipv4.Version == 4 and p.ipv4.HdrLength == 5
    assert p.ipv4.Protocol == 17
    assert socket.ntohs(p.ipv4.Length) == len(pkt)
    assert p.src_addr() == SRC and p.dst_addr() == DST
    assert p.udp is not None
    assert socket.ntohs(p.udp.SrcPort) == 5000
    assert socket.ntohs(p.udp.DstPort) == 49152
    assert socket.ntohs(p.udp.Length) == 8 + len(PAYLOAD)
    assert p.data_offset == 28
    assert p.data_len == len(PAYLOAD)
    assert bytes(buf[p.data_offset : p.data_offset + p.data_len]) == PAYLOAD
    assert p.protocol == 17


@test("checksums computed by WinDivert are correct")
def t_checksums():
    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))
    calc_checksums(buf, len(pkt))
    hdr0 = bytearray(pkt[:20])
    hdr0[10:12] = b"\x00\x00"
    assert socket.ntohs(p.ipv4.Checksum) == ip_checksum(bytes(hdr0))
    udp_hdr = struct.pack("!HHHH", 5000, 49152, 8 + len(PAYLOAD), 0)
    assert socket.ntohs(p.udp.Checksum) == udp_checksum_v4(SRC, DST, udp_hdr + PAYLOAD)


@test("parse crafted TCP header + flags bitfields")
def t_parse_tcp():
    tcp = struct.pack("!HHIIHHHH", 49152, 443, 100, 0, 0x5002, 0xFFFF, 0, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp), 0x7777, 0, 64, 6, 0,
        socket.inet_aton(SRC), socket.inet_aton(DST),
    )
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    pkt = ip + tcp
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))
    assert p.tcp is not None
    assert p.tcp.Syn == 1 and p.tcp.Ack == 0 and p.tcp.Rst == 0
    assert p.tcp.HdrLength == 5 and p.tcp.Reserved1 == 0
    assert bytes(buf[32:34]) == b"\x50\x02"
    assert socket.ntohs(p.tcp.SrcPort) == 49152
    assert socket.ntohs(p.tcp.DstPort) == 443


@test("filter compile / format / eval")
def t_filter():
    obj = compile_filter("udp and udp.DstPort == 49152", WINDIVERT_LAYER_NETWORK)
    assert len(obj) > 0
    formatted = format_filter("udp and udp.DstPort == 49152", WINDIVERT_LAYER_NETWORK)
    assert "udp" in formatted and "49152" in formatted

    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    addr = WINDIVERT_ADDRESS()
    addr.Outbound = 1
    assert eval_filter("udp and udp.DstPort == 49152", buf, len(pkt), addr) is True
    assert eval_filter("ip.DstAddr == 104.22.55.60", buf, len(pkt), addr) is True
    assert eval_filter("tcp", buf, len(pkt), addr) is False

    bad = False
    try:
        compile_filter("this !!! is not a filter", WINDIVERT_LAYER_NETWORK)
    except win_divert.WinDivertError:
        bad = True
    assert bad, "invalid filter should raise WinDivertError"


@test("WINDIVERT_ADDRESS bitfields round-trip")
def t_address_bits():
    addr = WINDIVERT_ADDRESS()
    addr.Outbound = 1
    assert addr.Outbound == 1
    addr.Outbound = 0
    addr.IPv6 = 1
    assert addr.IPv6 == 1 and addr.Outbound == 0
    addr.IPv6 = 0


@test("domain list auto-discovery")
def t_find_domain_files():
    files = domains.find_domain_files([])
    assert "SERVICES" in files, files
    assert "CDNS" in files, files
    assert "ANALYTICS" in files, files
    assert "CHINA" in files, files


@test("CIDR merging")
def t_cidr():
    out = domains._to_cidrs({"10.0.0.0", "10.0.0.1"}, 4)
    assert out == [("10.0.0.0", 31)], out
    out = domains._to_cidrs({"10.0.0.0", "10.0.0.1", "10.0.0.2"}, 4)
    assert ("10.0.0.0", 31) in out and ("10.0.0.2", 32) in out, out
    assert domains._to_cidrs(set(), 4) == []


@test("filter builder for domain sets")
def t_build_filter():
    ds = domains.DomainSet()
    ds.host_ips4["test.roblox.com"] = {"10.0.0.1"}
    ds.ip_categories["10.0.0.1"] = {"SERVICES"}
    f = domains.build_filter(ds)
    assert "ip.DstAddr == 10.0.0.1" in f, f
    assert "ip.SrcAddr == 10.0.0.1" in f, f
    assert "outbound" in f and "inbound" in f
    win_divert.compile_filter(f)

    ds2 = domains.DomainSet()
    ds2.host_ips4["a.roblox.com"] = {"10.0.0.0", "10.0.0.1"}
    f2 = domains.build_filter(ds2)
    assert "(ip.DstAddr >= 10.0.0.0 and ip.DstAddr <= 10.0.0.1)" in f2, f2
    win_divert.compile_filter(f2)


@test("rules engine matching")
def t_rules():
    spec = {
        "name": "drop-analytics-udp",
        "categories": ["ANALYTICS"],
        "protocol": "udp",
        "direction": "outbound",
        "action": "drop",
        "log": True,
    }
    rs = rules.RuleSet([rules.Rule(spec)])

    view = rules.PacketView(
        outbound=True, protocol="udp", src_ip="1.1.1.1", dst_ip="2.2.2.2",
        categories=["ANALYTICS"], src_port=1, dst_port=2, payload=b"x", length=3,
    )
    action, rule = rs.decide(view)
    assert action == "drop" and rule is not None

    view2 = rules.PacketView(
        outbound=True, protocol="udp", src_ip="1.1.1.1", dst_ip="2.2.2.2",
        categories=["CDNS"], src_port=1, dst_port=2, payload=b"x", length=3,
    )
    assert rs.decide(view2)[0] == "allow"

    view3 = rules.PacketView(
        outbound=True, protocol="tcp", src_ip="1.1.1.1", dst_ip="2.2.2.2",
        categories=["ANALYTICS"], src_port=1, dst_port=2, payload=b"x", length=3,
    )
    assert rs.decide(view3)[0] == "allow"


@test("payload modify: equal-length replace")
def t_modify_replace():
    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))
    spec = {
        "type": "replace",
        "search_hex": "68656c6c6f",       # hello
        "replace_hex": "48454c4c4f",      # HELLO
        "limit": 1,
    }
    out_buf, new_len = rbxproxy_apply_modify(p, buf, len(pkt), spec)
    assert new_len == len(pkt)
    new_payload = bytes(out_buf[28:new_len])
    assert new_payload == b"HELLO roblox! test", new_payload

    p2 = parse_packet(out_buf, new_len)
    udp_hdr = struct.pack("!HHHH", 5000, 49152, 8 + len(PAYLOAD), 0)
    assert socket.ntohs(p2.udp.Checksum) == udp_checksum_v4(SRC, DST, udp_hdr + new_payload)
    hdr0 = bytearray(pkt[:20])
    hdr0[10:12] = b"\x00\x00"
    assert socket.ntohs(p2.ipv4.Checksum) == ip_checksum(bytes(hdr0))


@test("payload modify: length-changing rebuild (UDP)")
def t_modify_rebuild():
    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))
    spec = {
        "type": "replace",
        "search_hex": "68656c6c6f",
        "replace_hex": "48454c4c4f2d574f524c442121",  # "HELLO-WORLD!!" longer
        "limit": 1,
    }
    out_buf, new_len = rbxproxy_apply_modify(p, buf, len(pkt), spec)
    new_payload = bytes(out_buf[28:new_len])
    assert new_len == len(pkt) + 8, (new_len, len(pkt))
    assert b"HELLO-WORLD!!" in new_payload

    p2 = parse_packet(out_buf, new_len)
    assert socket.ntohs(p2.ipv4.Length) == 28 + len(new_payload)
    assert socket.ntohs(p2.udp.Length) == 8 + len(new_payload)
    udp_hdr = struct.pack("!HHHH", 5000, 49152, 8 + len(new_payload), 0)
    assert socket.ntohs(p2.udp.Checksum) == udp_checksum_v4(SRC, DST, udp_hdr + new_payload)
    hdr = bytearray(bytes(out_buf[:20]))
    hdr[10:12] = b"\x00\x00"
    assert socket.ntohs(p2.ipv4.Checksum) == ip_checksum(bytes(hdr))


def rbxproxy_apply_modify(p, buf, length, spec):
    from rbxproxy import apply_modify

    return apply_modify(p, buf, length, spec, warn=lambda m: None)


@test("write-at-offset modify")
def t_modify_write():
    pkt = build_udp_packet(PAYLOAD)
    buf = ctypes.create_string_buffer(pkt)
    p = parse_packet(buf, len(pkt))
    spec = {"type": "write", "offset": 0, "hex": "58414d50"}  # XAMP
    out_buf, new_len = rbxproxy_apply_modify(p, buf, len(pkt), spec)
    assert bytes(out_buf[28:32]) == b"XAMP"
    assert new_len == len(pkt)


def _dns_message(qname, flags=0x0100, with_edns=False):
    """Bare DNS query bytes for a dotted ``qname``."""
    out = bytearray(struct.pack(">HHHHHH", 0x1234, flags, 1, 0, 0, 0))
    for part in qname.split("."):
        out.append(len(part))
        out += part.encode()
    out.append(0)
    out += struct.pack(">HH", 1, 1)  # A / IN
    if with_edns:
        out += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)  # OPT
    return bytes(out)


def _wrap_ipv4_udp(dns_payload, dport=53, sport=40000):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(dns_payload), 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(dns_payload),
        0x1111, 0x4000, 64, 17, 0, socket.inet_aton("192.168.0.5"),
        socket.inet_aton("192.168.0.1"),
    )
    return ip + udp + dns_payload


def _wrap_ipv6_udp(dns_payload, dport=53, sport=40000):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(dns_payload), 0)
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, src, dst)
    return ip6 + udp + dns_payload


@test("DNS QNAME parse: full IPv4/IPv6 packets, queries only")
def t_dns_qname():
    from rbxproxy import _dns_query_name

    cases = [
        ("t9.rbxcdn.com", _wrap_ipv4_udp(_dns_message("t9.rbxcdn.com"))),
        ("t9.rbxcdn.com", _wrap_ipv6_udp(_dns_message("t9.rbxcdn.com"))),
        ("a.b.c.roblox.com", _wrap_ipv4_udp(_dns_message("a.b.c.roblox.com"))),
        (None, _wrap_ipv4_udp(_dns_message("t9.rbxcdn.com", flags=0x8180))),  # response
        (None, _wrap_ipv4_udp(_dns_message("t9.rbxcdn.com")[:-8])),           # trunc
        (None, b"\x45\x00" + b"\x00" * 10),                                   # garbage
        (None, b""),
    ]
    for want, pkt in cases:
        buf = ctypes.create_string_buffer(pkt)
        off = 48 if len(pkt) > 28 and pkt[0] >> 4 == 6 else 28
        got = _dns_query_name(buf, len(pkt), off)
        assert got == want, (want, got)

    # bare-message form (offset 0) must still work
    buf = ctypes.create_string_buffer(_dns_message("evil.com"))
    assert _dns_query_name(buf, len(buf)) == "evil.com"
    assert _dns_query_name(buf, len(buf), 0) == "evil.com"


@test("DNS QNAME suffix matching")
def t_dns_suffix():
    from rbxproxy import DnsLearner

    suffixes = ["roblox.com", "rbxcdn.com", "robloxsupport.com"]
    l = DnsLearner(suffixes)
    assert l._matches("t9.rbxcdn.com")
    assert l._matches("assetdelivery.roblox.com")
    assert l._matches("roblox.com")
    assert l._matches("www.robloxsupport.com")
    assert not l._matches("evil.com")
    assert not l._matches("ev3.roblox.com.evil.com")
    assert not l._matches("roblox.evil.com")


@test("DNS response synthesis")
def t_dns_build_response():
    req_pkt = _wrap_ipv4_udp(_dns_message("tr.rbxcdn.com"))
    buf = ctypes.create_string_buffer(req_pkt)
    p = parse_packet(buf, len(req_pkt))
    resp = win_divert.build_dns_response_packet(buf, len(req_pkt), p, {"1.2.3.4"})
    assert resp is not None
    resp_p = parse_packet(ctypes.create_string_buffer(resp), len(resp))
    assert resp_p.ipv4 is not None and resp_p.udp is not None
    # IP/UDP header swap check
    assert socket.inet_ntoa(struct.pack("!I", resp_p.ipv4.SrcAddr)) == "192.168.0.1"
    assert socket.inet_ntoa(struct.pack("!I", resp_p.ipv4.DstAddr)) == "192.168.0.5"
    assert socket.ntohs(resp_p.udp.SrcPort) == 53
    assert socket.ntohs(resp_p.udp.DstPort) == 40000


@test("hosts file block formatting")
def t_hosts_formatting():
    import os
    import tempfile
    old_hosts = domains.HOSTS_PATH
    with tempfile.NamedTemporaryFile("w+", delete=False) as tmp:
        tmp.write("127.0.0.1 localhost\n")
        tmp_path = tmp.name
    try:
        domains.HOSTS_PATH = tmp_path
        domains.apply_hosts([], dns=None)
        with open(tmp_path, "r", encoding="utf-8") as fh:
            txt = fh.read()
        assert domains.BEGIN_HOSTS_TAG in txt
        assert domains.END_HOSTS_TAG in txt
        assert "127.0.0.1 localhost" in txt

        domains.remove_hosts()
        with open(tmp_path, "r", encoding="utf-8") as fh:
            txt_after = fh.read()
        assert domains.BEGIN_HOSTS_TAG not in txt_after
        assert "127.0.0.1 localhost" in txt_after.strip()
    finally:
        domains.HOSTS_PATH = old_hosts
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


# ---------------------------------------------------------------------------


def run():
    failed = 0
    for name, fn in TESTS:
        try:
            fn()
            print(f"PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {name}: {type(exc).__name__}: {exc}")
    print(f"\n{len(TESTS) - failed}/{len(TESTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run())
