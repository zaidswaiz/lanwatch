"""Feeds events to the detectors, groups repeated alerts and saves what was learned."""
import json
import os
import sqlite3

from .detectors import DnsTunnel, Lateral, Networks, PortScan, Stats
from .events import Dns

BUCKET = 600        # traffic history is kept in ten-minute steps
KEEP = 31 * 86400


class Engine:
    def __init__(self, cfg):
        d = cfg["detect"]
        inside = Networks(cfg["networks"])
        self.allow = Networks(d["allow_sources"])
        self.scan = PortScan(inside, false_positive=d["scan_false_positive"])
        self.lateral = Lateral(inside, d["lateral_p_value"], d["lateral_min_new"])
        self.dns = DnsTunnel(d["dns_z_score"], d["dns_min_bytes"], ignore=d["dns_ignore"])
        self.learn = d["learn_hours"] * 3600
        self.cooldown = d["cooldown_minutes"] * 60
        self.started, self.last, self.recent = None, 0.0, {}
        self.counts = {"connections": 0, "dns_queries": 0}
        self.traffic = {}

    @property
    def learning(self):
        return self.started is None or self.last - self.started < self.learn

    def feed(self, e):
        """Return the new alerts caused by one event."""
        if self.started is None:
            self.started = e.ts
        self.last = max(self.last, e.ts)
        slot = self.traffic.setdefault(int(e.ts // BUCKET) * BUCKET, [0, 0])
        slot[isinstance(e, Dns)] += 1
        if isinstance(e, Dns):
            self.counts["dns_queries"] += 1
            found = [] if e.client in self.allow else [self.dns.feed(e, self.learning)]
        else:
            self.counts["connections"] += 1
            found = [] if e.src in self.allow else [self.scan.feed(e), self.lateral.feed(e, self.learning)]
        out = []
        for a in found:
            if a and a.ts - self.recent.get(a.key, -1e18) >= self.cooldown:
                if len(self.recent) > 10_000:
                    self.recent.clear()
                self.recent[a.key] = a.ts
                out.append(a)
        return out

    def dump(self):
        s = self.dns
        return {"version": 1, "started": self.started, "last": self.last,
                "lateral": dict(self.lateral.hosts),
                "dns_all": [s.all.n, s.all.mean, s.all.s],
                "dns_domains": {k: [v.n, v.mean, v.s] for k, v in s.domains.items()}}

    def load(self, state):
        if not state or state.get("version") != 1:
            return
        self.started, self.last = state["started"], state["last"]
        self.lateral.hosts.update(state["lateral"])
        self.dns.all = Stats(*state["dns_all"])
        self.dns.domains.update({k: Stats(*v) for k, v in state["dns_domains"].items()})


class Store:
    """Alerts and learned baselines in one SQLite file."""

    def __init__(self, path):
        if path != ":memory:" and os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript("""PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, kind TEXT,
                severity TEXT, src TEXT, summary TEXT, evidence TEXT, reviewed INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS traffic(ts INTEGER PRIMARY KEY, connections INTEGER, dns INTEGER);
            CREATE TABLE IF NOT EXISTS state(name TEXT PRIMARY KEY, value TEXT);""")
        if "reviewed" not in [c[1] for c in self.db.execute("PRAGMA table_info(alerts)")]:
            self.db.execute("ALTER TABLE alerts ADD COLUMN reviewed INTEGER DEFAULT 0")     # made by 0.1

    def add(self, a):
        with self.db:
            self.db.execute("INSERT INTO alerts(ts,kind,severity,src,summary,evidence) VALUES(?,?,?,?,?,?)",
                            (a.ts, a.kind, a.severity, a.src, a.summary, json.dumps(a.evidence)))

    def put(self, name, value):
        with self.db:
            self.db.execute("REPLACE INTO state VALUES(?,?)", (name, json.dumps(value)))

    def get(self, name):
        row = self.db.execute("SELECT value FROM state WHERE name=?", (name,)).fetchone()
        return json.loads(row[0]) if row else None

    def add_traffic(self, engine):
        """Move the engine's traffic counts into the history."""
        with self.db:
            self.db.executemany("INSERT INTO traffic VALUES(?,?,?) ON CONFLICT(ts) DO UPDATE SET "
                                "connections=connections+excluded.connections, dns=dns+excluded.dns",
                                [(t, c, d) for t, (c, d) in engine.traffic.items()])
            self.db.execute("DELETE FROM traffic WHERE ts < ?", (engine.last - KEEP,))
        engine.traffic.clear()

    def traffic(self):
        return self.db.execute("SELECT ts,connections,dns FROM traffic ORDER BY ts").fetchall()

    def review(self, alert_id, reviewed):
        with self.db:
            return self.db.execute("UPDATE alerts SET reviewed=? WHERE id=?", (int(reviewed), alert_id)).rowcount == 1

    def alerts(self, limit=500):
        rows = self.db.execute("SELECT id,ts,kind,severity,src,summary,evidence,reviewed FROM alerts "
                               "ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
        return [dict(id=i, ts=t, kind=k, severity=v, src=s, summary=m, evidence=json.loads(e), reviewed=bool(r))
                for i, t, k, v, s, m, e, r in rows]
