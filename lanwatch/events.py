"""The two event types that every source produces and every detector reads."""
from typing import NamedTuple


class Conn(NamedTuple):
    """The outcome of one connection attempt."""
    ts: float
    src: str
    dst: str
    dport: int
    proto: str      # "tcp" or "udp"
    ok: bool        # answered (packets) or allowed (firewall log)


class Dns(NamedTuple):
    """One DNS question sent by a client."""
    ts: float
    client: str
    qname: str
    qtype: int


class Alert(NamedTuple):
    ts: float
    kind: str       # port_scan, lateral_movement, dns_tunnel
    severity: str   # medium, high
    src: str
    summary: str
    evidence: dict
    key: str        # alerts with the same key are grouped during the cooldown
