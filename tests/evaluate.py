"""Measure detection and false alarms on simulated traffic. Run: python3 tests/evaluate.py"""
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from lanwatch import config                      # noqa: E402
from lanwatch.engine import Engine              # noqa: E402
from lanwatch.packets import Decoder            # noqa: E402
from lanwatch.sim import Home                   # noqa: E402

SEEDS = range(100, 120)
H = Home
ATTACKS = {
    "Port scan, 100 ports in 5 seconds": ("port_scan", lambda h: h.port_scan(40, H.GADGETS[0], H.SERVER)),
    "Slow port scan, one port every 5 minutes": ("port_scan", lambda h: h.port_scan(40, H.GADGETS[0], H.SERVER, 60, 300)),
    "Very slow port scan, one port every 2 hours": ("port_scan", lambda h: h.port_scan(26, H.GADGETS[0], H.SERVER, 20, 7200)),
    "SMB sweep of the subnet": ("port_scan", lambda h: h.sweep(40, H.GADGETS[0])),
    "Lateral movement from a gadget, 5 services in 16 minutes": ("lateral_movement", lambda h: h.lateral(40, H.GADGETS[0])),
    "Lateral movement from a laptop that often uses SSH": ("lateral_movement", lambda h: h.lateral(40, H.LAPTOPS[0], targets=[
        (H.LAPTOPS[1], 22), (H.LAPTOPS[2], 445), (H.ROUTER, 22), (H.NAS, 22), (H.SERVER, 3389)])),
    "Slow lateral movement, one service every 2 hours": ("lateral_movement", lambda h: h.lateral(36, H.GADGETS[0], 7200)),
    "DNS tunnel, 30 bytes a second": ("dns_tunnel", lambda h: h.tunnel(40, H.LAPTOPS[0])),
    "Idle DNS tunnel, 8 bytes every 5 seconds": ("dns_tunnel", lambda h: h.tunnel(40, H.LAPTOPS[0], 60, 5, 8)),
    "Very slow DNS tunnel, 8 bytes a minute": ("dns_tunnel", lambda h: h.tunnel(40, H.LAPTOPS[0], 180, 60, 8)),
}


def alerts(home):
    engine, decoder = Engine(config.load()), Decoder()
    out = []
    for ts, ip in home.packets():
        for e in decoder.feed(ts, ip):
            out += engine.feed(e)
    return out


def quiet(seed):
    return Counter(a.kind for a in alerts(Home(seed).benign(24 * 7)))


def attack(job):
    name, seed = job
    kind, launch = ATTACKS[name]
    home = Home(seed).benign(49)
    launch(home)
    return name, any(a.kind == kind for a in alerts(home))


if __name__ == "__main__":
    with ProcessPoolExecutor() as pool:
        false = sum(pool.map(quiet, SEEDS), Counter())
        hits = Counter(n for n, hit in pool.map(attack, [(n, s) for n in ATTACKS for s in SEEDS]) if hit)
    for name in ATTACKS:
        print(f"{hits[name]:3}/{len(SEEDS)}  {name}")
    print(f"False alerts in {len(SEEDS)} quiet weeks: {sum(false.values())} {dict(false)}")
