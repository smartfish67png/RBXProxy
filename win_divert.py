"""ctypes bindings for the 64-bit WinDivert user-mode library.

The *helper* functions (parse, checksum, compile, eval, format, ...) all work
without elevated privileges.  Opening a capture handle (WinDivertOpen) requires
an Administrator console plus a loadable WinDivert.sys driver.

Layout and constants below mirror include/windivert.h from the official
WinDivert 2.2.2 release.
"""

import ctypes
import ctypes.wintypes as wt
import os
import socket
import struct
from dataclasses import dataclass
from typing import Optional, Union

from ctypes import (
    POINTER,
    Structure,
    byref,
    c_int,
    c_ubyte,
    c_ushort,
    c_uint,
    c_uint32,
    c_uint64,
    c_int16,
    c_int64,
    c_char_p,
    c_void_p,
    create_string_buffer,
    sizeof,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_NETWORK_FORWARD = 1
WINDIVERT_LAYER_FLOW = 2
WINDIVERT_LAYER_SOCKET = 3
WINDIVERT_LAYER_REFLECT = 4

WINDIVERT_FLAG_SNIFF = 0x0001
WINDIVERT_FLAG_DROP = 0x0002
WINDIVERT_FLAG_RECV_ONLY = 0x0004
WINDIVERT_FLAG_SEND_ONLY = 0x0008
WINDIVERT_FLAG_NO_INSTALL = 0x0010
WINDIVERT_FLAG_FRAGMENTS = 0x0020

WINDIVERT_PARAM_QUEUE_LENGTH = 0
WINDIVERT_PARAM_QUEUE_TIME = 1
WINDIVERT_PARAM_QUEUE_SIZE = 2
WINDIVERT_PARAM_VERSION_MAJOR = 3
WINDIVERT_PARAM_VERSION_MINOR = 4

WINDIVERT_SHUTDOWN_RECV = 0x1
WINDIVERT_SHUTDOWN_SEND = 0x2
WINDIVERT_SHUTDOWN_BOTH = 0x3

WINDIVERT_PRIORITY_HIGHEST = 30000
WINDIVERT_PRIORITY_LOWEST = -30000

WINDIVERT_MTU_MAX = 40 + 0xFFFF

WINDIVERT_HELPER_NO_IP_CHECKSUM = 1
WINDIVERT_HELPER_NO_ICMP_CHECKSUM = 2
WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM = 4
WINDIVERT_HELPER_NO_TCP_CHECKSUM = 8
WINDIVERT_HELPER_NO_UDP_CHECKSUM = 16

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMPV6 = 58

# win32 error codes we care about
ERROR_IO_PENDING = 997
ERROR_OPERATION_ABORTED = 995
WAIT_TIMEOUT = 0x00000102
WAIT_OBJECT_0 = 0x00000000
INVALID_HANDLE_VALUE = 0xFFFFFFFFFFFFFFFF

# ---------------------------------------------------------------------------
# Structure definitions (field order/widths match windivert.h exactly)
# ---------------------------------------------------------------------------


class WINDIVERT_IPHDR(Structure):
    _fields_ = [
        ("HdrLength", c_ubyte, 4),
        ("Version", c_ubyte, 4),
        ("TOS", c_ubyte),
        ("Length", c_ushort),
        ("Id", c_ushort),
        ("FragOff0", c_ushort),
        ("TTL", c_ubyte),
        ("Protocol", c_ubyte),
        ("Checksum", c_ushort),
        ("SrcAddr", c_uint32),
        ("DstAddr", c_uint32),
    ]


class WINDIVERT_IPV6HDR(Structure):
    _fields_ = [
        ("TrafficClass0", c_ubyte, 4),
        ("Version", c_ubyte, 4),
        ("FlowLabel0", c_ubyte, 4),
        ("TrafficClass1", c_ubyte, 4),
        ("FlowLabel1", c_ushort),
        ("Length", c_ushort),
        ("NextHdr", c_ubyte),
        ("HopLimit", c_ubyte),
        ("SrcAddr", c_uint32 * 4),
        ("DstAddr", c_uint32 * 4),
    ]


class WINDIVERT_ICMPHDR(Structure):
    _fields_ = [
        ("Type", c_ubyte),
        ("Code", c_ubyte),
        ("Checksum", c_ushort),
        ("Body", c_uint32),
    ]


class WINDIVERT_ICMPV6HDR(Structure):
    _fields_ = [
        ("Type", c_ubyte),
        ("Code", c_ubyte),
        ("Checksum", c_ushort),
        ("Body", c_uint32),
    ]


class WINDIVERT_TCPHDR(Structure):
    _fields_ = [
        ("SrcPort", c_ushort),
        ("DstPort", c_ushort),
        ("SeqNum", c_uint32),
        ("AckNum", c_uint32),
        ("Reserved1", c_ubyte, 4),
        ("HdrLength", c_ubyte, 4),
        ("Fin", c_ubyte, 1),
        ("Syn", c_ubyte, 1),
        ("Rst", c_ubyte, 1),
        ("Psh", c_ubyte, 1),
        ("Ack", c_ubyte, 1),
        ("Urg", c_ubyte, 1),
        ("Reserved2", c_ubyte, 2),
        ("Window", c_ushort),
        ("Checksum", c_ushort),
        ("UrgPtr", c_ushort),
    ]


class WINDIVERT_UDPHDR(Structure):
    _fields_ = [
        ("SrcPort", c_ushort),
        ("DstPort", c_ushort),
        ("Length", c_ushort),
        ("Checksum", c_ushort),
    ]


class WINDIVERT_ADDRESS(Structure):
    _fields_ = [
        ("Timestamp", c_int64),
        ("Layer", c_uint32, 8),
        ("Event", c_uint32, 8),
        ("Sniffed", c_uint32, 1),
        ("Outbound", c_uint32, 1),
        ("Loopback", c_uint32, 1),
        ("Impostor", c_uint32, 1),
        ("IPv6", c_uint32, 1),
        ("IPChecksum", c_uint32, 1),
        ("TCPChecksum", c_uint32, 1),
        ("UDPChecksum", c_uint32, 1),
        ("Reserved1", c_uint32, 8),
        ("Reserved2", c_uint32),
        ("Reserved3", c_ubyte * 64),
    ]


class OVERLAPPED(Structure):
    _fields_ = [
        ("Internal", c_void_p),
        ("InternalHigh", c_void_p),
        ("Offset", c_uint),
        ("OffsetHigh", c_uint),
        ("hEvent", c_void_p),
    ]


# ---------------------------------------------------------------------------
# DLL loading
# ---------------------------------------------------------------------------


def _candidate_dll_paths():
    import sys
    if getattr(sys, "frozen", False):
        here = os.path.dirname(sys.executable)
        meipass = getattr(sys, "_MEIPASS", here)
        return [
            os.path.join(meipass, "bin", "WinDivert.dll"),
            os.path.join(meipass, "WinDivert.dll"),
            os.path.join(here, "bin", "WinDivert.dll"),
            os.path.join(here, "WinDivert.dll"),
        ]
    here = os.path.dirname(os.path.abspath(__file__))
    names = ("WinDivert.dll",)
    return [
        os.path.join(here, "bin", n)
        for n in names
    ] + [os.path.join(here, n) for n in names]


def _load():
    if struct.calcsize("P") != 8:
        raise RuntimeError(
            "rbxproxy requires 64-bit Python (this interpreter is 32-bit). "
            "Install the 64-bit build of Python 3.11."
        )
    path = None
    for candidate in _candidate_dll_paths():
        if os.path.exists(candidate):
            path = candidate
            break
    if path is None:
        raise RuntimeError(
            "WinDivert.dll not found. Run 'setup.ps1' (or 'python rbxproxy.py setup') "
            "to download the WinDivert binaries into the 'bin' folder."
        )
    try:
        return ctypes.WinDLL(path, use_last_error=True)
    except OSError as exc:
        raise RuntimeError(f"could not load {path}: {exc}") from exc


_dll = _load()


class _Fn:
    """Binds a WinDivert.dll export with the requested ctypes signature."""

    def __init__(self, name, argtypes, restype):
        fn = getattr(_dll, name)
        fn.argtypes = argtypes
        fn.restype = restype
        self._fn = fn
        self.name = name

    def __call__(self, *args):
        return self._fn(*args)


INVALID = c_void_p(INVALID_HANDLE_VALUE).value

WinDivertOpen = _Fn(
    "WinDivertOpen",
    [c_char_p, c_int, c_int16, c_uint64],
    c_void_p,
)
WinDivertRecv = _Fn(
    "WinDivertRecv",
    [c_void_p, c_void_p, c_uint, POINTER(c_uint), POINTER(WINDIVERT_ADDRESS)],
    c_int,
)
WinDivertRecvEx = _Fn(
    "WinDivertRecvEx",
    [c_void_p, c_void_p, c_uint, POINTER(c_uint), c_uint64,
     POINTER(WINDIVERT_ADDRESS), POINTER(c_uint), POINTER(OVERLAPPED)],
    c_int,
)
WinDivertSend = _Fn(
    "WinDivertSend",
    [c_void_p, c_void_p, c_uint, POINTER(c_uint), POINTER(WINDIVERT_ADDRESS)],
    c_int,
)
WinDivertSendEx = _Fn(
    "WinDivertSendEx",
    [c_void_p, c_void_p, c_uint, POINTER(c_uint), c_uint64,
     POINTER(WINDIVERT_ADDRESS), c_uint, POINTER(OVERLAPPED)],
    c_int,
)
WinDivertShutdown = _Fn(
    "WinDivertShutdown", [c_void_p, c_int], c_int
)
WinDivertClose = _Fn("WinDivertClose", [c_void_p], c_int)
WinDivertGetParam = _Fn(
    "WinDivertGetParam", [c_void_p, c_int, POINTER(c_uint64)], c_int
)
WinDivertSetParam = _Fn(
    "WinDivertSetParam", [c_void_p, c_int, c_uint64], c_int
)

# helper API ----------------------------------------------------------------

WinDivertHelperParsePacket = _Fn(
    "WinDivertHelperParsePacket",
    [
        c_void_p,
        c_uint,
        POINTER(POINTER(WINDIVERT_IPHDR)),
        POINTER(POINTER(WINDIVERT_IPV6HDR)),
        POINTER(c_ubyte),
        POINTER(POINTER(WINDIVERT_ICMPHDR)),
        POINTER(POINTER(WINDIVERT_ICMPV6HDR)),
        POINTER(POINTER(WINDIVERT_TCPHDR)),
        POINTER(POINTER(WINDIVERT_UDPHDR)),
        POINTER(c_void_p),
        POINTER(c_uint),
        POINTER(c_void_p),
        POINTER(c_uint),
    ],
    c_int,
)
WinDivertHelperCalcChecksums = _Fn(
    "WinDivertHelperCalcChecksums",
    [c_void_p, c_uint, POINTER(WINDIVERT_ADDRESS), c_uint64],
    c_int,
)
WinDivertHelperDecrementTTL = _Fn(
    "WinDivertHelperDecrementTTL", [c_void_p, c_uint], c_int
)
WinDivertHelperHashPacket = _Fn(
    "WinDivertHelperHashPacket", [c_void_p, c_uint, c_uint64], c_uint64
)
WinDivertHelperCompileFilter = _Fn(
    "WinDivertHelperCompileFilter",
    [c_char_p, c_int, c_void_p, c_uint, POINTER(c_char_p), POINTER(c_uint)],
    c_int,
)
WinDivertHelperEvalFilter = _Fn(
    "WinDivertHelperEvalFilter",
    [c_char_p, c_void_p, c_uint, POINTER(WINDIVERT_ADDRESS)],
    c_int,
)
WinDivertHelperFormatFilter = _Fn(
    "WinDivertHelperFormatFilter",
    [c_char_p, c_int, c_void_p, c_uint],
    c_int,
)
WinDivertHelperParseIPv4Address = _Fn(
    "WinDivertHelperParseIPv4Address", [c_char_p, POINTER(c_uint32)], c_int
)
WinDivertHelperFormatIPv4Address = _Fn(
    "WinDivertHelperFormatIPv4Address", [c_uint32, c_char_p, c_uint], c_int
)
WinDivertHelperNtohs = _Fn("WinDivertHelperNtohs", [c_ushort], c_ushort)
WinDivertHelperHtons = _Fn("WinDivertHelperHtons", [c_ushort], c_ushort)
WinDivertHelperNtohl = _Fn("WinDivertHelperNtohl", [c_uint32], c_uint32)
WinDivertHelperHtonl = _Fn("WinDivertHelperHtonl", [c_uint32], c_uint32)
WinDivertHelperNtohll = _Fn("WinDivertHelperNtohll", [c_uint64], c_uint64)
WinDivertHelperHtonll = _Fn("WinDivertHelperHtonll", [c_uint64], c_uint64)


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_kernel32.CreateEventW.restype = c_void_p
_kernel32.CreateEventW.argtypes = [c_void_p, c_int, c_int, c_char_p]
_kernel32.WaitForSingleObject.restype = c_uint
_kernel32.WaitForSingleObject.argtypes = [c_void_p, c_uint32]
_kernel32.CancelIoEx.restype = c_int
_kernel32.CancelIoEx.argtypes = [c_void_p, c_void_p]
_kernel32.GetOverlappedResult.restype = c_int
_kernel32.GetOverlappedResult.argtypes = [
    c_void_p, POINTER(OVERLAPPED), POINTER(c_uint), c_int,
]
_kernel32.CloseHandle.restype = c_int
_kernel32.CloseHandle.argtypes = [c_void_p]

# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def ipv4_str(value: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", value & 0xFFFFFFFF))


def ipv6_str(words) -> str:
    return socket.inet_ntop(socket.AF_INET6, struct.pack("<4I", *words))


@dataclass
class ParsedPacket:
    ipv4: Optional[WINDIVERT_IPHDR]
    ipv6: Optional[WINDIVERT_IPV6HDR]
    protocol: Optional[int]
    icmp: Optional[WINDIVERT_ICMPHDR]
    icmpv6: Optional[WINDIVERT_ICMPV6HDR]
    tcp: Optional[WINDIVERT_TCPHDR]
    udp: Optional[WINDIVERT_UDPHDR]
    data_offset: int
    data_len: int
    next_offset: int
    next_len: int

    @property
    def is_ipv6(self) -> bool:
        return self.ipv6 is not None

    def src_addr(self) -> str:
        if self.ipv4 is not None:
            return ipv4_str(self.ipv4.SrcAddr)
        if self.ipv6 is not None:
            return ipv6_str(list(self.ipv6.SrcAddr))
        return "?"

    def dst_addr(self) -> str:
        if self.ipv4 is not None:
            return ipv4_str(self.ipv4.DstAddr)
        if self.ipv6 is not None:
            return ipv6_str(list(self.ipv6.DstAddr))
        return "?"


def parse_packet(buffer, length: int) -> ParsedPacket:
    """Parse IPv4/IPv6/ICMP/TCP/UDP headers out of a raw captured packet.

    Returns structs that are *views* into ``buffer``; keep the buffer alive
    while you use them.
    """
    ipv4_p, ipv6_p, icmp_p, icmpv6_p, tcp_p, udp_p = (
        POINTER(WINDIVERT_IPHDR)(),
        POINTER(WINDIVERT_IPV6HDR)(),
        POINTER(WINDIVERT_ICMPHDR)(),
        POINTER(WINDIVERT_ICMPV6HDR)(),
        POINTER(WINDIVERT_TCPHDR)(),
        POINTER(WINDIVERT_UDPHDR)(),
    )
    protocol = c_ubyte()
    data = c_void_p()
    data_len = c_uint()
    nxt = c_void_p()
    nxt_len = c_uint()

    ok = WinDivertHelperParsePacket(
        buffer, length,
        byref(ipv4_p), byref(ipv6_p), byref(protocol),
        byref(icmp_p), byref(icmpv6_p),
        byref(tcp_p), byref(udp_p),
        byref(data), byref(data_len),
        byref(nxt), byref(nxt_len),
    )
    if not ok:
        raise WinDivertError(
            "WinDivertHelperParsePacket failed", ctypes.get_last_error()
        )

    base = address_of(buffer)
    return ParsedPacket(
        ipv4=ipv4_p.contents if ipv4_p else None,
        ipv6=ipv6_p.contents if ipv6_p else None,
        protocol=protocol.value if protocol.value else None,
        icmp=icmp_p.contents if icmp_p else None,
        icmpv6=icmpv6_p.contents if icmpv6_p else None,
        tcp=tcp_p.contents if tcp_p else None,
        udp=udp_p.contents if udp_p else None,
        data_offset=int(data.value) - base if data.value else 0,
        data_len=data_len.value,
        next_offset=int(nxt.value) - base if nxt.value else 0,
        next_len=nxt_len.value,
    )


def calc_checksums(buffer, length: int, flags: int = 0) -> None:
    ok = WinDivertHelperCalcChecksums(buffer, length, None, flags)
    if not ok:
        raise WinDivertError(
            "WinDivertHelperCalcChecksums failed", ctypes.get_last_error()
        )


def compile_filter(
    filter_text: str, layer: int = WINDIVERT_LAYER_NETWORK, max_object: int = 1 << 20
):
    """Compile a filter; raises WinDivertError with a useful message on failure.

    The compiled object buffer grows automatically: WinDivert's helper reports
    ERROR_INSUFFICIENT_BUFFER (122) if the object would exceed the given size,
    so we double until it fits (up to ``max_object`` bytes).
    """
    size = 4096
    while size <= max_object:
        obj = create_string_buffer(size)
        error_str = c_char_p()
        error_pos = c_uint()
        ok = WinDivertHelperCompileFilter(
            filter_text.encode("utf-8"), layer, obj, sizeof(obj),
            byref(error_str), byref(error_pos),
        )
        if ok:
            return obj.raw[: len(obj.raw.rstrip(b"\x00"))]
        msg = error_str.value.decode("utf-8", "replace") if error_str.value else "?"
        err = ctypes.get_last_error()
        if err == 122 and msg == "Filter object buffer is too short":
            size *= 4
            continue
        raise WinDivertError(
            f"bad filter at position {error_pos.value}: {msg}", err
        )
    raise WinDivertError("filter too large to compile", 122)


def format_filter(filter_text: str, layer: int = WINDIVERT_LAYER_NETWORK) -> str:
    buf = create_string_buffer(4096)
    ok = WinDivertHelperFormatFilter(filter_text.encode("utf-8"), layer, buf, sizeof(buf))
    if not ok:
        raise WinDivertError(
            "WinDivertHelperFormatFilter failed", ctypes.get_last_error()
        )
    return buf.value.decode("utf-8", "replace")


def eval_filter(filter_text: str, buffer, length: int, addr) -> bool:
    """Return True if ``filter_text`` matches the packet.  A non-match is not
    an error (WinDivert returns FALSE with no error set)."""
    ok = WinDivertHelperEvalFilter(
        filter_text.encode("utf-8"), buffer, length, byref(addr)
    )
    if not ok:
        err = ctypes.get_last_error()
        if err not in (0,):
            raise WinDivertError(
                f"WinDivertHelperEvalFilter failed (error {err})", err
            )
    return bool(ok)


def address_of(obj) -> int:
    return ctypes.addressof(obj)


# ---------------------------------------------------------------------------
# Handle wrapper
# ---------------------------------------------------------------------------


class WinDivertError(OSError):
    """Raised when a WinDivert call fails."""


def _describe_open_error(err: int) -> str:
    if err == 5:
        return (
            "access denied (error 5) - you must run this from an ELEVATED "
            "(Administrator) console"
        )
    if err in (2, 3):
        return (
            "driver not found (error %d) - make sure WinDivert.sys sits next to "
            "WinDivert.dll in the 'bin' folder" % err
        )
    if err == 50:
        return (
            "driver failed to load (error 50) - try disabling Memory Integrity "
            "(Core Isolation) / the Vulnerable Driver Blocklist, or re-running "
            "setup.ps1"
        )
    return f"WinDivertOpen failed (error {err})"


class WinDivert:
    """A WinDivert capture handle with blocking RecvEx + timeout support."""

    def __init__(
        self,
        filter_text: str,
        layer: int = WINDIVERT_LAYER_NETWORK,
        priority: int = 0,
        flags: int = 0,
        max_packet: int = WINDIVERT_MTU_MAX,
    ):
        self.layer = layer
        self.flags = flags
        self.max_packet = max_packet
        self.buffer = create_string_buffer(max_packet)
        self.addr = WINDIVERT_ADDRESS()
        self._recv_len = c_uint()
        self._addr_len = c_uint(sizeof(WINDIVERT_ADDRESS))
        self._send_len = c_uint()
        self._ov_event = _kernel32.CreateEventW(None, False, False, None)
        if not self._ov_event:
            raise WinDivertError(
                "CreateEventW failed", ctypes.get_last_error()
            )
        self._ov = OVERLAPPED()
        self._ov.hEvent = self._ov_event

        self.handle = WinDivertOpen(
            filter_text.encode("utf-8"), layer, priority, flags
        )
        if self.handle is None or self.handle in (0, -1, INVALID):
            err = ctypes.get_last_error() or 0
            raise WinDivertError(_describe_open_error(err), err)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def set_param(self, param: int, value: int) -> None:
        if not WinDivertSetParam(self.handle, param, value):
            raise WinDivertError(
                "WinDivertSetParam failed", ctypes.get_last_error()
            )

    def get_param(self, param: int) -> int:
        out = c_uint64()
        if not WinDivertGetParam(self.handle, param, byref(out)):
            raise WinDivertError(
                "WinDivertGetParam failed", ctypes.get_last_error()
            )
        return out.value

    def recv(self, timeout_ms: Optional[int] = None) -> Optional[int]:
        """Receive one packet into ``self.buffer``.

        Returns the received length, or None on timeout.  Raises on error.
        """
        self._recv_len.value = 0
        self._addr_len.value = sizeof(WINDIVERT_ADDRESS)
        # reset the event for the fresh pending IO
        _kernel32.WaitForSingleObject(self._ov_event, 0)

        ok = WinDivertRecvEx(
            self.handle, self.buffer, self.max_packet,
            byref(self._recv_len), 0,
            byref(self.addr), byref(self._addr_len),
            byref(self._ov),
        )
        if ok:
            return self._recv_len.value

        err = ctypes.get_last_error()
        if err == ERROR_IO_PENDING:
            wait_ms = ctypes.c_uint32(timeout_ms if timeout_ms is not None else 0xFFFFFFFF)
            res = _kernel32.WaitForSingleObject(self._ov_event, wait_ms)
            if res == WAIT_OBJECT_0:
                transferred = c_uint()
                if not _kernel32.GetOverlappedResult(
                    self.handle, byref(self._ov), byref(transferred), False
                ):
                    err = ctypes.get_last_error()
                    if err == ERROR_OPERATION_ABORTED:
                        return None
                    raise WinDivertError(
                        "GetOverlappedResult failed", err
                    )
                return transferred.value
            if res == WAIT_TIMEOUT:
                # cancel the pending recv so it does not leak
                _kernel32.CancelIoEx(self.handle, byref(self._ov))
                return None
            raise WinDivertError(
                f"WaitForSingleObject returned {res}", ctypes.get_last_error()
            )

        if err == ERROR_OPERATION_ABORTED:
            return None
        raise WinDivertError(
            "WinDivertRecvEx failed", err
        )

    def send(self, buffer, length: int, addr: Optional[WINDIVERT_ADDRESS] = None):
        """Re-inject (forward) a packet back onto the network stack."""
        if addr is None:
            addr = self.addr
        ok = WinDivertSend(
            self.handle, buffer, length, byref(self._send_len), byref(addr)
        )
        if not ok:
            raise WinDivertError(
                "WinDivertSend failed", ctypes.get_last_error()
            )
        return self._send_len.value

    def shutdown(self, how: int = WINDIVERT_SHUTDOWN_BOTH) -> None:
        if self.handle not in (None, 0, -1, INVALID):
            WinDivertShutdown(self.handle, how)

    def close(self) -> None:
        if self.handle not in (None, 0, -1, INVALID):
            WinDivertClose(self.handle)
            self.handle = None
        if self._ov_event:
            _kernel32.CloseHandle(self._ov_event)
            self._ov_event = None


def build_dns_response_packet(
    req_buf, req_len: int, p: ParsedPacket, ips4: set, ips6: set = None
) -> Optional[bytes]:
    """Construct a full raw DNS response packet (IP + UDP + DNS payload)
    synthesizing answers for a captured DNS query packet ``p``."""
    if not p or not p.udp or not p.data_offset or p.data_len < 12:
        return None

    dns_raw = bytes(req_buf[p.data_offset : p.data_offset + p.data_len])
    if len(dns_raw) < 12:
        return None

    txid, flags, qdcount, _an, _ns, _ar = struct.unpack(">HHHHHH", dns_raw[:12])
    if flags & 0x8000:
        return None

    offset = 12
    while offset < len(dns_raw):
        b = dns_raw[offset]
        if b == 0:
            offset += 1
            break
        if b & 0xC0 == 0xC0:
            offset += 2
            break
        offset += 1 + b
    if offset + 4 > len(dns_raw):
        return None

    qtype, _qclass = struct.unpack(">HH", dns_raw[offset : offset + 4])
    offset += 4
    qsection = dns_raw[12:offset]

    ips4_list = sorted(ips4 or [])
    ips6_list = sorted(ips6 or [])

    ans_bytes = bytearray()
    an_count = 0

    if qtype in (1, 255) and ips4_list:
        for ip in ips4_list:
            try:
                raw_ip = socket.inet_aton(ip)
                ans_bytes += struct.pack(">HHHIH4s", 0xC00C, 1, 1, 300, 4, raw_ip)
                an_count += 1
            except OSError:
                continue

    if qtype in (28, 255) and ips6_list:
        for ip in ips6_list:
            try:
                raw_ip = socket.inet_pton(socket.AF_INET6, ip)
                ans_bytes += struct.pack(">HHHIH16s", 0xC00C, 28, 1, 300, 16, raw_ip)
                an_count += 1
            except OSError:
                continue

    if not an_count:
        return None

    dns_resp_hdr = struct.pack(">HHHHHH", txid, 0x8180, qdcount, an_count, 0, 0)
    dns_resp_payload = dns_resp_hdr + qsection + bytes(ans_bytes)

    udp_len = 8 + len(dns_resp_payload)
    src_port = socket.ntohs(p.udp.DstPort)
    dst_port = socket.ntohs(p.udp.SrcPort)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)

    if p.ipv4:
        ip_len = 20 + udp_len
        src_ip = p.ipv4.DstAddr
        dst_ip = p.ipv4.SrcAddr
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, ip_len,
            int.from_bytes(os.urandom(2), "big"), 0x4000, 128, IPPROTO_UDP, 0,
            struct.pack("!I", src_ip), struct.pack("!I", dst_ip)
        )
        raw_pkt = bytearray(ip_hdr + udp_hdr + dns_resp_payload)
        out_buf = create_string_buffer(bytes(raw_pkt), len(raw_pkt))
        calc_checksums(out_buf, len(raw_pkt))
        return bytes(out_buf)
    elif p.ipv6:
        src_ip6 = bytes(p.ipv6.DstAddr)
        dst_ip6 = bytes(p.ipv6.SrcAddr)
        ip6_hdr = struct.pack(
            "!IHBB16s16s",
            6 << 28, udp_len, IPPROTO_UDP, 128,
            src_ip6, dst_ip6
        )
        raw_pkt = bytearray(ip6_hdr + udp_hdr + dns_resp_payload)
        out_buf = create_string_buffer(bytes(raw_pkt), len(raw_pkt))
        calc_checksums(out_buf, len(raw_pkt))
        return bytes(out_buf)

    return None
