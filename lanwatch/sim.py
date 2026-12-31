"""Simulated home network traffic, for the demo and the evaluation."""
import random
import socket
import struct

HOUR = 3600.0


def ip4(src, dst, proto, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head + payload


def tcp(src, sport, dst, dport, flags):
    return ip4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 64240, 0, 0))


def dns(src, dst, name, qtype=1):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    data = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + q
    return ip4(src, dst, 17, struct.pack("!HHHH", 40000, 53, 8 + len(data), 0) + data)


class Home:
    """Builds a list of (timestamp, ip_packet)."""

    ROUTER, NAS, SERVER, PI = "192.168.1.1", "192.168.1.10", "192.168.1.20", "192.168.1.30"
    LAPTOPS = ["192.168.1.101", "192.168.1.102", "192.168.1.103"]
    GADGETS = ["192.168.1.150", "192.168.1.151", "192.168.1.152"]
    SITES = ["google.com", "github.com", "icloud.com", "netflix.com", "reddit.com", "bbc.co.uk",
             "spotify.com", "ubuntu.com", "wikipedia.org", "discord.com", "steampowered.com", "amazon.com"]
    SUBS = ["www", "api", "cdn", "static", "img", "login", "events", "edge-01", "assets", ""]

    def __init__(self, seed, start=1_767_600_000.0):
        self.r, self.t0, self.out = random.Random(seed), start, []

    def connect(self, t, src, dst, port, answer="ok"):
        sport = self.r.randint(32768, 60999)
        self.out.append((t, tcp(src, sport, dst, port, 2)))
        if answer != "silent":
            self.out.append((t + 0.002, tcp(dst, port, src, sport, 18 if answer == "ok" else 20)))

    def ask(self, t, src, name, qtype=1):
        self.out.append((t, dns(src, self.ROUTER, name, qtype)))

    def times(self, per_hour, hours, start=0.0):
        t = start * HOUR
        while (t := t + self.r.expovariate(per_hour / HOUR)) < (start + hours) * HOUR:
            yield self.t0 + t

    def benign(self, hours):
        r = self.r
        for src in self.LAPTOPS + self.GADGETS + [self.NAS, self.SERVER, self.PI]:
            busy = 40 if src in self.LAPTOPS else 8
            for t in self.times(busy, hours):
                sub, site = r.choice(self.SUBS), r.choice(self.SITES)
                self.ask(t, src, f"{sub}.{site}".lstrip("."), r.choice([1, 1, 28, 65]))
                self.connect(t + 0.05, src, f"203.0.113.{r.randint(1, 250)}", 443, "ok" if r.random() < .97 else "silent")
            # Content networks and cloud storage use long random-looking names.
            for t in self.times(busy / 8, hours):
                self.ask(t, src, f"{r.getrandbits(64):016x}.cloudfront.net")
                self.ask(t + 1, src, f"r{r.randint(1, 9)}---sn-{r.getrandbits(40):010x}.googlevideo.com")
        for src in self.LAPTOPS:
            for t in self.times(3, hours):
                self.connect(t, src, self.NAS, 445)
            for t in self.times(1, hours):      # someone types ssh to a known box
                self.connect(t, src, r.choice([self.SERVER, self.PI]), 22)
            for t in self.times(.15, hours):    # a mistyped address or a sleeping device
                self.connect(t, src, f"192.168.1.{r.randint(2, 254)}", r.choice([80, 443, 22, 8080]), "silent")
        for k in range(int(hours * 60)):        # a monitor that keeps polling a dead service
            self.connect(self.t0 + k * 60 + 7, self.PI, self.SERVER, 9100, "reset")
        for t in self.times(.5, hours):         # nightly-style jobs from the server
            self.connect(t, self.SERVER, r.choice([self.NAS, self.PI]), 22)
        for t in self.times(4, hours):          # reputation lookups, a known hard case for DNS detectors
            self.ask(t, self.NAS, f"{r.randint(1, 254)}.{r.randint(1, 254)}.{r.randint(1, 254)}.{r.randint(1, 254)}.zen.spamhaus.org")
        return self

    # Attacks. `at` is in hours from the start.
    def port_scan(self, at, src, dst, ports=100, gap=.05, open_ports=(22, 80)):
        for i, p in enumerate(self.r.sample(range(1, 1025), ports)):
            self.connect(self.t0 + at * HOUR + i * gap, src, dst, p, "ok" if p in open_ports else "reset")

    def sweep(self, at, src, port=445, gap=.1):
        for i in range(2, 255):
            self.connect(self.t0 + at * HOUR + i * gap, src, f"192.168.1.{i}", port, "ok" if i in (10,) else "silent")

    def lateral(self, at, src, gap=240, targets=None):
        for i, (dst, port) in enumerate(targets or [(self.NAS, 22), (self.SERVER, 22), (self.PI, 22), (self.ROUTER, 22), (self.SERVER, 445)]):
            self.connect(self.t0 + at * HOUR + i * gap, src, dst, port)

    def tunnel(self, at, src, minutes=10, gap=1.0, size=30, domain="t.example.net", qtype=16):
        for i in range(int(minutes * 60 / gap)):
            blob = self.r.randbytes(size).hex()
            name = ".".join(blob[j:j + 60] for j in range(0, len(blob), 60))
            self.ask(self.t0 + at * HOUR + i * gap, src, f"{name}.{domain}", qtype)

    def packets(self):
        return sorted(self.out, key=lambda x: x[0])


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, p in packets:
            f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(p), len(p)) + p)


NAMES = {Home.ROUTER: "Router", Home.NAS: "File server", Home.SERVER: "Home server", Home.PI: "Raspberry Pi",
         **dict(zip(Home.LAPTOPS, ["Work laptop", "Family laptop", "Old laptop"])),
         **dict(zip(Home.GADGETS, ["Smart TV", "Camera", "Smart plug"]))}


def write_demo(path, seed=1, start=None):
    h = Home(seed, start or 1_767_600_000.0).benign(48)
    gadget, laptop = h.GADGETS[1], h.LAPTOPS[2]
    h.port_scan(30, gadget, h.SERVER)
    h.lateral(36, gadget)
    h.tunnel(42, laptop)
    write_pcap(path, h.packets())
    return (f"Wrote {len(h.out)} packets: 48 simulated hours, with a port scan at hour 30, "
            f"lateral movement at hour 36 and a DNS tunnel at hour 42.")
