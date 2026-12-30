"""Packet decoding, live capture (AF_PACKET) and pcap reading. No dependencies."""
import ctypes
import socket
import struct
from collections import OrderedDict

from .events import Conn, Dns

FIN, SYN, RST, ACK = 1, 2, 4, 16


def parse_question(p):
    """Return (qname, qtype) for a DNS query, or None for anything else."""
    if len(p) < 17 or p[2] & 0x80 or p[4:6] != b"\0\1":
        return None
    labels, i, total = [], 12, 0
    while i < len(p):
        n = p[i]
        if n == 0:
            if i + 5 > len(p) or not labels:
                return None
            return ".".join(labels), struct.unpack_from("!H", p, i + 1)[0]
        total += n + 1
        if n > 63 or total > 255 or i + 1 + n > len(p):
            return None
        labels.append(p[i + 1:i + 1 + n].decode("latin-1").lower())
        i += n + 1
    return None


class Decoder:
    """Turns IP packets into Conn and Dns events.

    A SYN opens a pending attempt. SYN-ACK makes it a success. RST, or no
    answer within `timeout` seconds of traffic time, makes it a failure.
    """

    def __init__(self, timeout=5.0, max_pending=50_000):
        self.timeout, self.max_pending = timeout, max_pending
        self.pending = OrderedDict()
        self.packets = self.overflow = 0

    def expire(self, now):
        out = []
        while self.pending:
            key, ts = next(iter(self.pending.items()))
            if now - ts < self.timeout:
                break
            del self.pending[key]
            src, _, dst, dport = key
            out.append(Conn(ts, src, dst, dport, "tcp", False))
        return out

    def feed(self, ts, ip):
        self.packets += 1
        out = self.expire(ts)
        try:
            self._packet(ts, ip, out)
        except (struct.error, IndexError, ValueError, OSError):
            pass    # truncated or malformed; never let a packet stop the capture
        return out

    def _packet(self, ts, ip, out):
        version = ip[0] >> 4
        if version == 4:
            if struct.unpack_from("!H", ip, 6)[0] & 0x1FFF:
                return          # later fragment, has no port numbers
            proto, off = ip[9], (ip[0] & 15) * 4
            src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        elif version == 6:
            proto, off = ip[6], 40
            src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
            dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
        else:
            return
        sport, dport = struct.unpack_from("!HH", ip, off)
        if proto == 6:
            flags = ip[off + 13]
            if flags & SYN and not flags & ACK:
                key = (src, sport, dst, dport)
                if key not in self.pending:
                    if len(self.pending) >= self.max_pending:
                        self.pending.popitem(last=False)
                        self.overflow += 1
                    self.pending[key] = ts
            elif flags & (SYN | RST):
                key = (dst, dport, src, sport)
                if self.pending.pop(key, None) is not None:
                    out.append(Conn(ts, dst, src, sport, "tcp", not flags & RST))
        elif proto == 17 and dport == 53:
            q = parse_question(ip[off + 8:])
            if q:
                out.append(Dns(ts, src, *q))


# ---------------------------------------------------------------- live capture

def assemble(prog):
    """Assemble classic BPF. Each row is (label, opcode, k, jump_true, jump_false)."""
    at = {row[0]: i for i, row in enumerate(prog) if row[0]}
    rel = lambda i, name: at[name] - i - 1 if name else 0
    return b"".join(struct.pack("HBBI", op, rel(i, t), rel(i, f), k)
                    for i, (_, op, k, t, f) in enumerate(prog))


LDB, LDH, LDXMSH, LDBX, LDHX = 0x30, 0x28, 0xB1, 0x50, 0x48
JEQ, JSET, AND, RET = 0x15, 0x45, 0x54, 0x06

# Runs in the kernel. Only TCP SYN/RST packets and UDP port 53 reach Python,
# so bulk traffic such as backups and video costs almost nothing.
FILTER = [
    ("", LDB, 0, "", ""), ("", AND, 0xF0, "", ""),
    ("", JEQ, 0x40, "v4", "try6"),
    ("try6", JEQ, 0x60, "v6", "drop"),
    ("v4", LDH, 6, "", ""), ("", JSET, 0x1FFF, "drop", "first"),
    ("first", LDXMSH, 0, "", ""), ("", LDB, 9, "", ""),
    ("", JEQ, 6, "tcp4", "not_tcp4"), ("not_tcp4", JEQ, 17, "udp4", "drop"),
    ("tcp4", LDBX, 13, "", ""), ("", JSET, SYN | RST, "keep", "drop"),
    ("udp4", LDHX, 2, "", ""), ("", JEQ, 53, "keep", "drop"),
    ("v6", LDB, 6, "", ""),
    ("", JEQ, 6, "tcp6", "not_tcp6"), ("not_tcp6", JEQ, 17, "udp6", "drop"),
    ("tcp6", LDB, 53, "", ""), ("", JSET, SYN | RST, "keep", "drop"),
    ("udp6", LDH, 42, "", ""), ("", JEQ, 53, "keep", "drop"),
    ("drop", RET, 0, "", ""), ("keep", RET, 0xFFFF, "", ""),
]


class LiveCapture:
    """Passive capture on one interface. Needs CAP_NET_RAW."""

    def __init__(self, iface, promiscuous=True):
        # SOCK_DGRAM strips the link header, so Ethernet, WireGuard and PPP all work.
        self.sock = s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        code = assemble(FILTER)
        self._buf = ctypes.create_string_buffer(code, len(code))
        s.setsockopt(socket.SOL_SOCKET, 26,     # SO_ATTACH_FILTER
                     struct.pack("HP", len(FILTER), ctypes.addressof(self._buf)))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind((iface, 3))                      # ETH_P_ALL
        if promiscuous:
            s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(iface), 1, 0, b""))
        self.loopback = iface == "lo"

    def fileno(self):
        return self.sock.fileno()

    def read(self):
        data, addr = self.sock.recvfrom(65535)
        if self.loopback and addr[2] == socket.PACKET_OUTGOING:
            return None                         # loopback shows every packet twice
        return data

    def drops(self):
        """Packets the kernel dropped since the last call."""
        return struct.unpack("II", self.sock.getsockopt(263, 6, 8))[1]


# ---------------------------------------------------------------- pcap files

def read_pcap(path):
    """Yield (timestamp, ip_packet) from a classic pcap file."""
    with open(path, "rb") as f:
        head = f.read(24)
        magic = head[:4]
        end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        if magic not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1",
                         b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            raise ValueError("not a pcap file (convert pcapng with: tcpdump -r in.pcapng -w out.pcap)")
        scale = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        link = struct.unpack(end + "I", head[20:24])[0] & 0xFFFF
        if link not in (1, 101, 113, 276):
            raise ValueError(f"unsupported pcap link type {link}")
        while len(h := f.read(16)) == 16:
            sec, frac, size, _ = struct.unpack(end + "IIII", h)
            data = f.read(size)
            if link == 1:
                off = 14
                while data[off - 2:off] in (b"\x81\x00", b"\x88\xa8"):
                    off += 4                    # VLAN tag
                if data[off - 2:off] not in (b"\x08\x00", b"\x86\xdd"):
                    continue
                data = data[off:]
            elif link == 113:
                data = data[16:]
            elif link == 276:
                data = data[20:]
            if data:
                yield sec + frac / scale, data
