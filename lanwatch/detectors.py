"""The three statistical detectors. See docs/how-it-works.md for the maths."""
import ipaddress
import math
from collections import Counter, OrderedDict

from .events import Alert

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
               2375: "Docker", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM",
               6443: "Kubernetes", 8006: "Proxmox"}
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac"}


class Lru(OrderedDict):
    """A dict that forgets the least recently used entry when full."""

    def __init__(self, size, make):
        super().__init__()
        self.size, self.make = size, make

    def use(self, key):
        if key in self:
            self.move_to_end(key)
        else:
            if len(self) >= self.size:
                self.popitem(last=False)
            self[key] = self.make()
        return self[key]


class Networks:
    """Decides which addresses are yours."""

    def __init__(self, cidrs):
        self.nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
        self.cache = {}

    def __contains__(self, ip):
        if ip not in self.cache:
            if len(self.cache) > 50_000:
                self.cache.clear()
            try:
                a = ipaddress.ip_address(ip)
                self.cache[ip] = any(a in n for n in self.nets if n.version == a.version)
            except ValueError:
                self.cache[ip] = False
        return self.cache[ip]


class PortScan:
    """Threshold random walk (a sequential probability ratio test).

    Benign hosts mostly connect to things that answer. Scanners mostly do not.
    Each first contact with an (address, port) pair moves a log-likelihood
    ratio up on failure and down on success. Crossing the upper bound is an alert.
    Evidence halves every few hours, so rare mistakes never add up to a scan.
    """

    def __init__(self, inside, p_ok_benign=0.8, p_ok_scanner=0.2,
                 false_positive=1e-5, detection=0.99, memory_hours=24, half_life_hours=6):
        self.inside = inside
        self.up = math.log((1 - p_ok_scanner) / (1 - p_ok_benign))
        self.down = math.log(p_ok_scanner / p_ok_benign)
        self.high = math.log(detection / false_positive)
        self.low = math.log((1 - detection) / (1 - false_positive))
        self.memory, self.half_life = memory_hours * 3600, half_life_hours * 3600
        self.hosts = Lru(10_000, lambda: {"llr": 0.0, "seen": {}, "failed": [], "last": 0.0})

    def feed(self, e):
        if e.dst not in self.inside or e.dst.endswith(".255") or e.dst.startswith("ff"):
            return None
        h = self.hosts.use(e.src)
        if e.ts - h["last"] > self.memory:
            h.update(llr=0.0, seen={}, failed=[])
        h["llr"] *= 0.5 ** (max(0.0, e.ts - h["last"]) / self.half_life)
        h["last"] = e.ts
        target = (e.dst, e.dport, e.proto)
        if target in h["seen"]:
            return None
        if len(h["seen"]) >= 5_000:
            h["seen"].clear()
        h["seen"][target] = None
        if e.ok:
            h["llr"] += self.down
        else:
            h["llr"] += self.up
            h["failed"] = [f for f in h["failed"][-199:] if e.ts - f[0] < self.memory] + [(e.ts, e.dst, e.dport)]
        if h["llr"] <= self.low:                # accepted as benign; start a new test
            h.update(llr=0.0, failed=[])
        if h["llr"] < self.high:
            return None
        failed, llr = h["failed"], h["llr"]
        h.update(llr=0.0, failed=[])
        addresses = sorted({d for _, d, _ in failed})
        ports = sorted({p for _, _, p in failed})
        shape = ("port scan of " + addresses[0] if len(addresses) == 1 else
                 f"sweep of port {ports[0]} across {len(addresses)} addresses" if len(ports) == 1 else
                 f"scan of {len(ports)} ports across {len(addresses)} addresses")
        return Alert(e.ts, "port_scan", "high" if e.src in self.inside else "medium", e.src,
                     f"{e.src}: {shape}",
                     {"failed_first_contacts": len(failed), "ports": ports[:20],
                      "addresses": addresses[:20], "seconds": round(e.ts - failed[0][0], 1),
                      "log_likelihood_ratio": round(llr, 1), "alert_at": round(self.high, 1)}, f"port_scan:{e.src}")


def nb_tail(k, a, b):
    """P(X >= k) for the Gamma(a, b)-Poisson predictive (negative binomial)."""
    p = b / (b + 1)
    term, total, i = p ** a, 0.0, 0
    while i < k:                                # sum P(X = i) for i < k
        total += term
        term *= (a + i) / (i + 1) * (1 - p)
        i += 1
    if total < 1 - 1e-9:
        return 1 - total
    tail = 0.0                                  # too small for 1 - total; sum it directly
    for i in range(k, k + 200):
        tail += term
        term *= (a + i) / (i + 1) * (1 - p)
    return tail


class Lateral:
    """How many new admin-service destinations is normal for this host in an hour?

    Each internal host has a Gamma-Poisson rate, updated after every hour in
    which it was active. The alert is the predictive tail probability of the
    number of new SSH, SMB, RDP (and so on) destinations it just reached.
    """

    def __init__(self, inside, p_value=1e-4, min_new=3, window=3600, remember_days=30):
        self.inside, self.p, self.min_new = inside, p_value, min_new
        self.window, self.remember = window, remember_days * 86400
        self.hosts = Lru(5_000, lambda: {"a": 0.5, "b": 2.0, "win": None, "new": [], "hit": False, "known": {}})

    def feed(self, e, learning):
        if e.src not in self.inside:
            return None
        h = self.hosts.use(e.src)
        win = int(e.ts // self.window)
        if win != h["win"]:
            if h["win"] is not None and not h["hit"]:   # never learn from an alerting hour
                h["a"] = h["a"] * 0.99 + len(h["new"])
                h["b"] = h["b"] * 0.99 + 1
            h.update(win=win, new=[], hit=False)
        if not e.ok or e.dport not in ADMIN_PORTS or e.dst not in self.inside or e.dst == e.src:
            return None
        edge = f"{e.dst} {e.dport}"
        fresh = e.ts - h["known"].get(edge, -1e18) > self.remember
        h["known"][edge] = e.ts
        if len(h["known"]) > 5_000:
            h["known"].pop(next(iter(h["known"])))
        if not fresh:
            return None
        h["new"].append(edge)
        k = len(h["new"])
        if learning or k < self.min_new:
            return None
        p = nb_tail(k, h["a"], h["b"])
        if p >= self.p:
            return None
        h["hit"] = True
        reached = [f"{x.split()[0]} ({ADMIN_PORTS[int(x.split()[1])]})" for x in h["new"]]
        return Alert(e.ts, "lateral_movement", "high", e.src,
                     f"{e.src}: reached {k} new admin services within an hour",
                     {"new_destinations": reached[:20], "p_value": float(f"{p:.2g}"),
                      "alert_at": self.p, "usual_new_per_hour": round(h["a"] / h["b"], 3)}, f"lateral:{e.src}")


class Stats:
    """Running mean and variance with gentle forgetting."""

    def __init__(self, n=0.0, mean=0.0, s=0.0):
        self.n, self.mean, self.s = n, mean, s

    def add(self, x):
        self.n = self.n * 0.9999 + 1
        d = x - self.mean
        self.mean += d / self.n
        self.s = self.s * 0.9999 + d * (x - self.mean)

    def z(self, x):
        return (x - self.mean) / max(math.sqrt(self.s / max(self.n - 1, 1)), 0.5)


def printable(text):
    """DNS names can hold any byte. Never let one put control codes in a terminal or alert."""
    return "".join(c if "!" <= c <= "~" else "?" for c in text)


def split_name(name):
    """Split a DNS name into (subdomain, registered domain)."""
    parts = name.rstrip(".").split(".")
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[:-n]), ".".join(parts[-n:])


class DnsTunnel:
    """How much information is a client packing into the names under one domain?

    A tunnel has to put its data in unique names. For each client and domain,
    estimate the bytes carried in ten minutes as (unique characters x entropy / 8),
    then compare its logarithm with the baseline for the network and the domain.
    """

    def __init__(self, z_score=4.5, min_bytes=500, window=600, ignore=()):
        self.limit, self.min_bytes, self.window = z_score, min_bytes, window
        self.ignore = {d.lower() for d in ignore} | {"in-addr.arpa", "ip6.arpa"}
        self.all = Stats()
        self.domains = Lru(20_000, Stats)
        self.win, self.live = None, {}

    def ignored(self, name):
        return any(name == d or name.endswith("." + d) for d in self.ignore) or name.endswith(".local")

    def roll(self, win):
        for (_, domain), g in self.live.items():
            if not g["hit"]:                    # never learn from an alerting window
                x = math.log1p(self.carried(g))
                self.all.add(x)
                self.domains.use(domain).add(x)
        self.win, self.live = win, {}

    @staticmethod
    def carried(g):
        total = sum(g["chars"].values())
        if not total:
            return 0.0
        return -sum(n * math.log2(n / total) for n in g["chars"].values()) / 8

    def feed(self, e, learning):
        win = int(e.ts // self.window)
        if self.win is None or win > self.win:
            self.roll(win)
        if self.ignored(e.qname):
            return None
        sub, domain = split_name(e.qname)
        key = (e.client, domain)
        g = self.live.get(key)
        if g is None:
            if len(self.live) >= 20_000:
                return None
            g = self.live[key] = {"names": set(), "chars": Counter(), "types": Counter(), "hit": False}
        g["types"][e.qtype] += 1
        if not sub or sub in g["names"] or len(g["names"]) >= 20_000:
            return None
        g["names"].add(sub)
        g["chars"].update(sub.replace(".", ""))
        if g["hit"] or learning or len(g["names"]) % 5:
            return None
        size = self.carried(g)
        if size < self.min_bytes:
            return None
        x, own = math.log1p(size), self.domains.get(domain)
        z = self.all.z(x)
        if own and own.n >= 12:                 # a domain that is always chatty is normal
            z = min(z, own.z(x))
        if z < self.limit:
            return None
        g["hit"] = True
        types = {1: "A", 5: "CNAME", 10: "NULL", 15: "MX", 16: "TXT", 28: "AAAA", 65: "HTTPS"}
        return Alert(e.ts, "dns_tunnel", "high", e.client,
                     f"{e.client}: likely DNS tunnel through {printable(domain)}",
                     {"domain": printable(domain), "unique_names": len(g["names"]), "estimated_bytes": round(size),
                      "z_score": round(z, 1), "alert_at": self.limit, "example": printable(max(g["names"], key=len)[:80]),
                      "record_types": {types.get(t, str(t)): n for t, n in g["types"].most_common(4)}},
                     f"dns:{e.client}:{domain}")
