"""Firewall log parsing: Linux (ufw, iptables, nftables) and pfSense/OPNsense."""
import ipaddress
import re
import time
from datetime import datetime

from .events import Conn

FIELD = re.compile(r"\b(SRC|DST|PROTO|DPT)=(\S+)")
DENIED = re.compile(r"\b(BLOCK|DROP|REJECT|DENY|DENIED|BLOCKED|DROPPED)", re.I)
ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d+)?)(Z|[+-]\d\d:?\d\d)?")
UNIX = re.compile(r"^(\d{9,11}(?:\.\d+)?)\s")
BSD = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)")


def timestamp(line, now=None):
    now = now or time.time()
    try:
        if m := ISO.match(line):
            return datetime.fromisoformat(m[1].replace(",", ".") + (m[2] or "")).timestamp()
        if m := UNIX.match(line):
            return float(m[1])
        if m := BSD.match(line):                # has no year, so use the latest that fits
            year = datetime.fromtimestamp(now).year
            for y in (year, year - 1):
                t = datetime.strptime(f"{y} {m[1]}", "%Y %b %d %H:%M:%S").timestamp()
                if t <= now + 86400:
                    return t
    except ValueError:
        pass
    return now


def parse_line(line, now=None):
    """Return a Conn for a new TCP or UDP connection, or None."""
    e = _parse(line, now)
    try:                                        # log text is not trusted; accept real addresses only
        return e and e._replace(src=str(ipaddress.ip_address(e.src)), dst=str(ipaddress.ip_address(e.dst)))
    except ValueError:
        return None


def _parse(line, now):
    if "filterlog" in line:
        return _pfsense(line, now)
    f = dict(FIELD.findall(line))
    if len(f) < 4 or not f["DPT"].isdigit():
        return None
    proto = f["PROTO"].lower()
    words = line.split()
    if proto == "tcp" and ("SYN" not in words or "ACK" in words):
        return None         # late packets of old connections say nothing about scanning
    if proto not in ("tcp", "udp"):
        return None
    prefix = line.split("IN=", 1)[0]
    return Conn(timestamp(line, now), f["SRC"], f["DST"], int(f["DPT"]), proto,
                not DENIED.search(prefix))


def _pfsense(line, now):
    head, _, body = line.partition("filterlog")
    m = re.search(r"\s(\d+,.*)$", body.rstrip())     # works for both syslog formats
    if not m:
        return None
    c = m[1].split(",")
    try:
        action, version = c[6], c[8]
        if version == "4":
            proto, src, dst, dport, flags = c[16], c[18], c[19], c[21], c[23:24]
        else:
            proto, src, dst, dport, flags = c[12], c[15], c[16], c[18], c[20:21]
        proto = proto.lower()
        if proto not in ("tcp", "udp") or (proto == "tcp" and flags != ["S"]):
            return None
        head = re.sub(r"^<\d+>1 ", "", head)
        return Conn(timestamp(head, now), src, dst, int(dport), proto, action == "pass")
    except (IndexError, ValueError):
        return None
