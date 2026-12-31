"""Run: python3 -m unittest discover tests"""
import json
import random
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from lanwatch import config, notify, web
from lanwatch.__main__ import Tail
from lanwatch.detectors import nb_tail, split_name
from lanwatch.engine import Engine, Store
from lanwatch.events import Alert, Conn, Dns
from lanwatch.logs import parse_line
from lanwatch.packets import Decoder, LiveCapture, parse_question, read_pcap
from lanwatch.sim import Home, dns, tcp, write_pcap

A, B = "192.168.1.5", "192.168.1.9"


def engine(**detect):
    cfg = config.load()
    cfg["detect"].update({"learn_hours": 0, **detect})
    return Engine(cfg)


class Packets(unittest.TestCase):
    def test_outcomes(self):
        d = Decoder()
        self.assertEqual(d.feed(1, tcp(A, 5000, B, 22, 2)), [])
        self.assertEqual(d.feed(1.1, tcp(B, 22, A, 5000, 18)), [Conn(1.1, A, B, 22, "tcp", True)])
        d.feed(2, tcp(A, 5001, B, 23, 2))
        self.assertEqual(d.feed(2.1, tcp(B, 23, A, 5001, 20)), [Conn(2.1, A, B, 23, "tcp", False)])
        d.feed(3, tcp(A, 5002, B, 24, 2))
        self.assertEqual(d.expire(7.9), [])
        self.assertEqual(d.expire(8), [Conn(3, A, B, 24, "tcp", False)])
        self.assertEqual(d.feed(9, tcp(B, 22, A, 5000, 4)), [])     # reset of an old connection

    def test_dns(self):
        self.assertEqual(Decoder().feed(1, dns(A, B, "a.Example.com", 16)), [Dns(1, A, "a.example.com", 16)])

    def test_garbage_never_raises(self):
        r, d = random.Random(1), Decoder()
        good = [dns(A, B, "abc.example.com"), tcp(A, 1, B, 2, 2)]
        for i in range(20_000):
            p = bytearray(r.choice(good))
            for _ in range(r.randint(1, 6)):
                p[r.randrange(len(p))] = r.randrange(256)
            d.feed(i, bytes(p[:r.randint(1, len(p))]))
            parse_question(r.randbytes(r.randint(0, 60)))

    def test_pending_is_bounded(self):
        d = Decoder(max_pending=100)
        for i in range(1000):
            d.feed(1, tcp(A, i + 1, B, 80, 2))
        self.assertEqual((len(d.pending), d.overflow), (100, 900))

    def test_pcap_link_types(self):
        ip = dns(A, B, "x.example.com")
        for link, head in ((101, b""), (1, b"\0" * 12 + b"\x08\x00"),
                           (1, b"\0" * 12 + b"\x81\x00\x00\x05\x08\x00"), (113, b"\0" * 16)):
            with tempfile.NamedTemporaryFile() as f:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
                f.write(struct.pack("<IIII", 5, 500000, len(head + ip), len(head + ip)) + head + ip)
                f.flush()
                self.assertEqual(list(read_pcap(f.name)), [(5.5, ip)])


class Logs(unittest.TestCase):
    UFW = ("2026-01-05T10:00:00.5+00:00 box kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=192.168.1.5 "
           "DST=192.168.1.9 LEN=60 TTL=64 ID=1 DF PROTO=TCP SPT=5000 DPT=445 WINDOW=64240 RES=0x00 {} URGP=0")

    def test_linux(self):
        self.assertEqual(parse_line(self.UFW.format("SYN")), Conn(1767607200.5, A, B, 445, "tcp", False))
        self.assertTrue(parse_line(self.UFW.format("SYN").replace("BLOCK", "ALLOW")).ok)
        self.assertIsNone(parse_line(self.UFW.format("ACK FIN")))
        self.assertIsNone(parse_line("nonsense"))

    def test_fake_addresses_are_rejected(self):
        self.assertIsNone(parse_line(self.UFW.format("SYN").replace("SRC=192.168.1.5", "SRC=\x1b[2Jevil")))

    def test_bsd_date_in_previous_year(self):
        now = time.mktime((2026, 1, 2, 0, 0, 0, 0, 0, -1))
        line = "Dec 31 23:00:00 " + self.UFW.format("SYN").split(" ", 1)[1]
        self.assertEqual(time.localtime(parse_line(line, now).ts)[:4], (2025, 12, 31, 23))

    def test_pfsense(self):
        v4 = ("5,,,1000000103,igb1,match,{},in,4,0x0,,64,1,0,DF,6,tcp,60,192.168.1.5,192.168.1.9,"
              "5000,22,0,S,1,,64240,,mss")
        v6 = "5,,,1000000103,igb1,match,block,in,6,0x00,0x0,64,TCP,6,40,fd00::5,fd00::9,5000,22,0,S,1,,64240,,"
        bsd, rfc = "Jan  5 10:00:00 fw filterlog[123]: ", "<134>1 2026-01-05T10:00:00+00:00 fw filterlog 123 - - "
        for head in (bsd, rfc):
            self.assertEqual(parse_line(head + v4.format("pass"))[1:], (A, B, 22, "tcp", True))
            self.assertEqual(parse_line(head + v4.format("block"))[1:], (A, B, 22, "tcp", False))
            self.assertEqual(parse_line(head + v6)[1:], ("fd00::5", "fd00::9", 22, "tcp", False))
        self.assertEqual(parse_line(rfc + v6).ts, 1767607200)

    def test_tail_follows_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "fw.log")
            p.write_text("old\n")
            t = Tail(p)
            with p.open("a") as f:
                f.write("one\nhal")
            self.assertEqual(list(t.lines()), ["one\n"])
            with p.open("a") as f:
                f.write("f\n")
            self.assertEqual(list(t.lines()), ["half\n"])
            p.rename(Path(d, "fw.log.1"))
            p.write_text("two\n")
            list(t.lines())
            self.assertEqual(list(t.lines()), ["two\n"])
            t.f.close()


class Detection(unittest.TestCase):
    def test_negative_binomial_tail(self):
        r = random.Random(3)
        draws = 100_000
        hits = 0
        for _ in range(draws):
            rate, t, k = r.gammavariate(2, 1 / 3), 0.0, -1
            while t < 1:
                t += r.expovariate(rate)
                k += 1
            hits += k >= 3
        self.assertAlmostEqual(nb_tail(3, 2, 3), hits / draws, delta=0.003)
        self.assertGreater(nb_tail(20, .5, 100), 0)

    def test_names(self):
        self.assertEqual(split_name("a.b.example.com"), ("a.b", "example.com"))
        self.assertEqual(split_name("a.bbc.co.uk"), ("a", "bbc.co.uk"))
        self.assertEqual(split_name("example.com"), ("", "example.com"))

    def test_scan_needs_nine_failures_and_groups_repeats(self):
        e = engine()
        got = [e.feed(Conn(i, A, B, 1000 + i, "tcp", False)) for i in range(100)]
        self.assertEqual([i for i, a in enumerate(got) if a], [8])

    def test_one_dead_service_is_not_a_scan(self):
        e = engine()
        self.assertFalse(any(e.feed(Conn(i, A, B, 9100, "tcp", False)) for i in range(1000)))

    def test_outside_targets_and_allowed_sources_are_ignored(self):
        e = engine(allow_sources=[A + "/32"])
        self.assertFalse(any(e.feed(Conn(i, B, f"8.8.8.{i}", 80, "tcp", False)) for i in range(50)))
        self.assertFalse(any(e.feed(Conn(i, A, B, i, "tcp", False)) for i in range(50)))

    def test_learning_mutes_lateral_and_dns_but_not_scans(self):
        e = engine(learn_hours=24)
        kinds = {a.kind for i in range(200) for ev in
                 (Conn(i, A, f"192.168.1.{i + 10}", 22, "tcp", True), Dns(i, A, f"{i:064x}.evil.com", 16),
                  Conn(i, B, A, i, "tcp", False)) for a in e.feed(ev)}
        self.assertEqual(kinds, {"port_scan"})

    def test_control_codes_in_names_never_reach_alerts(self):
        e = engine()
        got = [a for i in range(100) for a in e.feed(Dns(i, A, f"\x1b[2J\x9b{i:050x}.ev\x1bil.com", 16))]
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].summary.isprintable() and got[0].evidence["example"].isprintable())
        self.assertTrue(got[0].evidence["domain"].isprintable())

    def test_baseline_survives_restart(self):
        home = Home(5).benign(30)
        first, d = engine(learn_hours=24), Decoder()
        for ts, p in home.packets():
            for ev in d.feed(ts, p):
                first.feed(ev)
        store = Store(":memory:")
        self.addCleanup(store.db.close)
        store.put("baseline", first.dump())
        second = engine(learn_hours=24)
        second.load(store.get("baseline"))
        self.assertFalse(second.learning)
        t = home.t0 + 31 * 3600
        out = [a for i, ip in enumerate((home.NAS, home.SERVER, home.PI))
               for a in second.feed(Conn(t + i, home.GADGETS[0], ip, 22, "tcp", True))]
        self.assertEqual([a.kind for a in out], ["lateral_movement"])


class Sink(BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        Sink.got.append((self.path, self.headers, self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


class Outputs(unittest.TestCase):
    ALERT = Alert(1.0, "port_scan", "high", A, "a <b> `c`", {"ports": [1, 2]}, "k")

    def test_channels(self):
        s = HTTPServer(("127.0.0.1", 0), Sink)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        cfg = config.load()["alerts"]
        for n in ("ntfy", "discord", "slack", "webhook"):
            cfg[n + "_url"] = f"http://127.0.0.1:{s.server_port}/{n}"
        Sink.got.clear()
        n = notify.Notifier(cfg)
        n.send(self.ALERT)
        n.close()
        got = {p: b.decode() for p, _, b in Sink.got}
        self.assertEqual((set(got), n.failed), ({"/ntfy", "/discord", "/slack", "/webhook"}, 0))
        self.assertIn("&lt;b&gt;", json.loads(got["/slack"])["text"])
        self.assertEqual(json.loads(got["/webhook"])["evidence"], {"ports": [1, 2]})
        s.shutdown()
        s.server_close()

    def test_dashboard(self):
        with tempfile.TemporaryDirectory() as d:
            db = f"{d}/x.db"
            store = Store(db)
            store.add(self.ALERT)
            s = web.serve({"host": "127.0.0.1", "port": 0}, db)
            url = f"http://127.0.0.1:{s.server_port}"
            with urllib.request.urlopen(url + "/api") as r:
                self.assertEqual(json.load(r)["alerts"][0]["summary"], "a <b> `c`")

            def code(path, body=None, **headers):
                try:
                    with urllib.request.urlopen(urllib.request.Request(
                            url + path, body, {k.replace("_", "-"): v for k, v in headers.items()})) as r:
                        return r.status
                except urllib.error.HTTPError as e:
                    e.close()
                    return e.code

            self.assertEqual(code("/api", Host="evil.com"), 403)
            good = b'{"id": 1, "reviewed": true}'
            self.assertEqual(code("/api/review", good), 403)                       # as another website would send it
            self.assertEqual(code("/api/review", good, X_Lanwatch="1", Host="evil.com"), 403)
            for bad in (b"[]", b"{}", b"x", b'{"id": "1", "reviewed": true}', b'{"id": 1, "reviewed": 2}', b" " * 2000):
                self.assertEqual(code("/api/review", bad, X_Lanwatch="1"), 400)
            self.assertFalse(store.alerts()[0]["reviewed"])
            self.assertEqual(code("/api/review", b'{"id": 9, "reviewed": true}', X_Lanwatch="1"), 404)
            self.assertEqual(code("/api/review", good, X_Lanwatch="1"), 200)
            self.assertTrue(store.alerts()[0]["reviewed"])
            s.shutdown()
            s.server_close()
            store.db.close()

    def test_database_from_first_version_is_upgraded(self):
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(f"{d}/x.db")
            with db:
                db.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, severity TEXT, "
                           "src TEXT, summary TEXT, evidence TEXT)")
                db.execute("INSERT INTO alerts VALUES(1,1,'port_scan','high','a','b','{}')")
            db.close()
            for _ in range(2):
                store = Store(f"{d}/x.db")
                self.assertFalse(store.alerts()[0]["reviewed"])
                store.db.close()

    def test_traffic_history(self):
        e, store = engine(), Store(":memory:")
        for t in (0, 1, 700):
            e.feed(Conn(t, A, B, 80, "tcp", True))
        e.feed(Dns(2, A, "example.com", 1))
        store.add_traffic(e)
        e.feed(Conn(3, A, B, 80, "tcp", True))
        store.add_traffic(e)
        self.assertEqual(store.traffic(), [(0, 3, 1), (600, 1, 0)])
        e.feed(Conn(40 * 86400, A, B, 80, "tcp", True))
        store.add_traffic(e)
        self.assertEqual(len(store.traffic()), 1)
        store.db.close()

    def test_device_names(self):
        cfg = config.merge(config.load(), {"names": {A: "Laptop"}})
        self.assertEqual(cfg["names"], {A: "Laptop"})

    def test_unknown_setting_is_reported(self):
        with self.assertRaises(SystemExit):
            config.merge(config.load(), {"detect": {"typo": 1}})


class Live(unittest.TestCase):
    """Uses the real kernel filter on the loopback interface. Skipped without root."""

    def test_capture(self):
        try:
            cap = LiveCapture("lo", False)
        except PermissionError:
            self.skipTest("needs CAP_NET_RAW")
        cap.sock.settimeout(.3)
        self.addCleanup(cap.sock.close)
        for fam, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            if fam == socket.AF_INET6 and not Path("/proc/net/if_inet6").exists():
                continue
            with self.subTest(host), socket.create_server((host, 0), family=fam) as srv:
                port, d, got = srv.getsockname()[1], Decoder(), []
                c = socket.create_connection((host, port))
                c.sendall(b"x" * 1000)
                c.close()
                with socket.socket(fam) as c2:
                    self.assertTrue(c2.connect_ex((host, 1)))
                with socket.socket(fam, socket.SOCK_DGRAM) as u:
                    u.sendto(dns("1.1.1.1", "1.1.1.1", "live.example.com")[28:], (host, 53))
                    u.sendto(b"not dns", (host, 9999))
                try:
                    while True:
                        if p := cap.read():
                            got += d.feed(time.time(), p)
                except TimeoutError:
                    pass
                self.assertIn((host, host, port, "tcp", True), [e[1:] for e in got if isinstance(e, Conn)])
                self.assertIn((host, host, 1, "tcp", False), [e[1:] for e in got if isinstance(e, Conn)])
                self.assertEqual([e.qname for e in got if isinstance(e, Dns)], ["live.example.com"])
                self.assertLessEqual(d.packets, 8)      # the data packet was filtered in the kernel

    def test_ipv6_filter(self):
        """Injects raw IPv6 packets, so it works on hosts without an IPv6 stack."""
        try:
            cap = LiveCapture("lo", False)
        except PermissionError:
            self.skipTest("needs CAP_NET_RAW")
        self.addCleanup(cap.sock.close)
        cap.sock.settimeout(.3)
        a, b = bytes(15) + b"\x05", bytes(15) + b"\x09"
        head = lambda proto, body: struct.pack("!IHBB", 0x60000000, len(body), proto, 64) + a + b + body
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0) as s:
            for proto, body in ((6, tcp(A, 7, B, 22, 2)[20:]), (6, tcp(A, 7, B, 22, 16)[20:]),
                                (17, dns(A, B, "six.example.com")[20:])):
                s.sendto(head(proto, body), ("lo", 0x86DD))
        d, got = Decoder(), []
        try:
            while True:
                if p := cap.read():
                    if p[0] >> 4 == 6:
                        got += d.feed(1, p)
        except TimeoutError:
            pass
        self.assertEqual((d.packets, list(d.pending)), (2, [("::5", 7, "::9", 22)]))
        self.assertEqual(got, [Dns(1, "::5", "six.example.com", 1)])


if __name__ == "__main__":
    unittest.main()
