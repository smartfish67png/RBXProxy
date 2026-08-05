"""Rule engine: decide what to do with each captured packet.

Rules are loaded from a JSON file.  Each rule can match on category (which of
the ROBLOX_*.txt lists the peer IP belongs to), direction, protocol, IPs,
ports and payload bytes, then apply one action: allow / drop / log / modify.
"""

import ipaddress
import json
from typing import Any, Dict, List, Optional

from domains import DomainSet

DEFAULT_RULES_PATH = "rules.json"

ACTIONS = {"allow", "drop", "log", "modify"}


class PacketView:
    """Facts about a captured packet used for rule matching (no WinDivert
    structs involved - plain Python values)."""

    __slots__ = (
        "outbound", "ipv6", "protocol", "src_ip", "dst_ip",
        "src_port", "dst_port", "payload", "categories", "length",
    )

    def __init__(self, **kw):
        for name in self.__slots__:
            setattr(self, name, kw.get(name))


def _as_set(value) -> Optional[set]:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return {str(v).lower() for v in value}
    return {str(value).lower()}


def _port_match(spec, port: Optional[int]) -> bool:
    if spec is None or port is None:
        return spec is None
    if isinstance(spec, (int, str)):
        return int(spec) == port
    if isinstance(spec, list):
        try:
            return port in {int(p) for p in spec}
        except (TypeError, ValueError):
            return False
    if isinstance(spec, dict):
        lo = int(spec.get("min", 0))
        hi = int(spec.get("max", 65535))
        return lo <= port <= hi
    return False


def _ip_match(spec, ip: str) -> bool:
    if spec is None:
        return True
    try:
        net = ipaddress.ip_network(spec, strict=False)
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return str(spec).lower() == ip.lower()


class Rule:
    def __init__(self, spec: Dict[str, Any]):
        self.name = spec.get("name") or "unnamed"
        self.action = spec.get("action", "allow")
        if self.action not in ACTIONS:
            raise ValueError(f"rule '{self.name}': unknown action {self.action!r}")
        self.categories = _as_set(spec.get("categories"))
        self.protocol = _as_set(spec.get("protocol"))
        self.direction = _as_set(spec.get("direction"))
        self.src_ip = spec.get("src_ip")
        self.dst_ip = spec.get("dst_ip")
        self.src_port = spec.get("src_port")
        self.dst_port = spec.get("dst_port")
        self.payload_contains = spec.get("payload_contains")
        self.payload_hex = spec.get("payload_hex")
        self.modify = spec.get("modify")
        self.log = bool(spec.get("log", False))

    def matches(self, pkt: PacketView) -> bool:
        if self.categories is not None:
            pkt_cats = {c.lower() for c in (pkt.categories or [])}
            if not (self.categories & pkt_cats):
                return False
        if self.protocol is not None:
            proto = {pkt.protocol.lower()}
            if not (self.protocol & proto):
                return False
        if self.direction is not None:
            direction = "outbound" if pkt.outbound else "inbound"
            if direction not in self.direction:
                return False
        if self.src_ip is not None and not _ip_match(self.src_ip, pkt.src_ip):
            return False
        if self.dst_ip is not None and not _ip_match(self.dst_ip, pkt.dst_ip):
            return False
        if not _port_match(self.src_port, pkt.src_port):
            return False
        if not _port_match(self.dst_port, pkt.dst_port):
            return False
        if self.payload_contains and self.payload_contains not in pkt.payload:
            return False
        if self.payload_hex:
            try:
                needle = bytes.fromhex(self.payload_hex)
            except ValueError:
                needle = b""
            if needle and needle not in pkt.payload:
                return False
        return True

    def __repr__(self):
        return f"<Rule {self.name} -> {self.action}>"


class RuleSet:
    def __init__(self, rules: List[Rule], default_action: str = "allow"):
        self.rules = rules
        self.default_action = default_action if default_action in ACTIONS else "allow"
        self.match_counts = {r.name: 0 for r in rules}

    @classmethod
    def load(cls, path: Optional[str]) -> "RuleSet":
        if not path or not __import__("os").path.exists(path):
            return cls([])
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        rules = [Rule(spec) for spec in data.get("rules", [])]
        return cls(rules, data.get("default_action", "allow"))

    def decide(self, pkt: PacketView):
        """Return (action, rule) for a packet.  First matching rule wins."""
        for rule in self.rules:
            if rule.matches(pkt):
                self.match_counts[rule.name] += 1
                return rule.action, rule
        return self.default_action, None
