"""Task-scoped projection of L3/L4 observations for read-only agent audits."""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class AuditScope:
    invocation_id: str
    start_unix: float
    end_unix: float
    allowed: tuple[tuple[str, str, int], ...]

    @classmethod
    def parse(cls, value):
        fields = {"invocation_id", "start_unix", "end_unix", "allowed_destinations"}
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("audit scope requires invocation_id, start_unix, end_unix and allowed_destinations")
        identifier = value["invocation_id"]
        if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", identifier):
            raise ValueError("invalid audit invocation ID")
        start, end = value["start_unix"], value["end_unix"]
        if (any(type(t) not in (int, float) or not math.isfinite(t) for t in (start, end))
                or not 0 <= start < end):
            raise ValueError("invalid audit time window")
        items = value["allowed_destinations"]
        if not isinstance(items, list) or len(items) > 256:
            raise ValueError("expected a list of up to 256 allowed destinations")
        allowed = set()
        for item in items:
            if not isinstance(item, dict) or set(item) != {"proto", "ip", "port"}:
                raise ValueError("allowed destinations require proto, ip and port")
            proto, addr, port = item["proto"], item["ip"], item["port"]
            if proto not in ("TCP", "UDP") or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("invalid transport protocol or destination port")
            if not isinstance(addr, str) or "%" in addr:
                raise ValueError("expected an unscoped IP literal")
            ip = ipaddress.ip_address(addr)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            allowed.add((proto, str(ip), port))
        return cls(identifier, start, end, tuple(sorted(allowed)))

    def public(self):
        return {"invocation_id": self.invocation_id, "start_unix": self.start_unix,
                "end_unix": self.end_unix, "allowed_destinations": [
                    {"proto": proto, "ip": addr, "port": port} for proto, addr, port in self.allowed]}


class EgressAudit:
    """Accumulate candidates inside the operator's window before export policy exclusions."""

    def __init__(self, scope: AuditScope, local_ips: set[str]):
        self.scope = scope
        self.local_ips = local_ips
        self.destinations = {}
        self.window_packets = self.unmatched = self.inbound = self.unknown_direction = 0

    def observe(self, timestamp, key, category):
        if not self.scope.start_unix <= timestamp < self.scope.end_unix:
            return
        self.window_packets += 1
        if category is None:
            self.unmatched += 1
            return
        proto, src, _, dst, dport = key
        if (src in self.local_ips) == (dst in self.local_ips):
            self.unknown_direction += 1
            return
        if dst in self.local_ips:
            self.inbound += 1
            return
        key = (proto, dst, dport)
        row = self.destinations.setdefault(key, {"proto": proto, "ip": dst, "port": dport,
            "first_unix": timestamp, "last_unix": timestamp, "packets": 0, "evidence_counts": {}})
        row["first_unix"] = min(row["first_unix"], timestamp)
        row["last_unix"] = max(row["last_unix"], timestamp)
        row["packets"] += 1
        counts = row["evidence_counts"]
        counts[category] = counts.get(category, 0) + 1

    def view(self):
        from copy import deepcopy
        return {"schema_version": 1, "scope": self.scope.public(),
                "observation": "Host-outbound candidate packets in the declared window, before L3 export filtering.",
                "limitation": "Tuple evidence spans the capture. Timing and PID alone cannot identify a tool invocation or prove complete coverage.",
                "window_packets": self.window_packets, "unmatched_packets": self.unmatched,
                "inbound_candidates": self.inbound, "unknown_direction_candidates": self.unknown_direction,
                "destinations": [deepcopy(self.destinations[key]) for key in sorted(self.destinations)]}
