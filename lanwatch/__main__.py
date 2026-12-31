"""Command line entry point."""
import argparse
import json
import os
import selectors
import signal
import sys
import tempfile
import time
import webbrowser

from . import __version__, config
from .engine import Engine, Store
from .events import Alert
from .logs import parse_line
from .notify import Notifier, details
from .packets import Decoder, LiveCapture, read_pcap


def show(a, as_json=False):
    if as_json:
        print(json.dumps(a._asdict()), flush=True)
    else:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(a.ts))
        print(f"{when}  {a.severity.upper():6}  {a.summary}\n    " + details(a).replace("\n", "\n    "), flush=True)


class Tail:
    """Follows a log file across rotation and truncation."""

    def __init__(self, path):
        self.path, self.f, self.part = path, None, ""
        self.open(end=True)

    def open(self, end=False):
        self.f = open(self.path, encoding="utf-8", errors="replace")
        self.ino = os.fstat(self.f.fileno()).st_ino
        if end:
            self.f.seek(0, 2)

    def lines(self):
        while chunk := self.f.readline():
            self.part += chunk
            if self.part.endswith("\n"):
                yield self.part
                self.part = ""
        try:
            st = os.stat(self.path)
            if st.st_ino != self.ino or st.st_size < self.f.tell():
                self.f.close()
                self.part = ""
                self.open()
        except FileNotFoundError:
            pass            # mid-rotation; try again on the next pass


def run(cfg, args):
    src = cfg["source"]
    if args.interface:
        src["interfaces"] = args.interface
    if args.log:
        src["log_file"] = args.log
    if not src["interfaces"] and not src["log_file"]:
        raise SystemExit("Nothing to watch. Set source.interfaces or source.log_file, or pass -i eth0.")
    if args.learn_hours is not None:
        cfg["detect"]["learn_hours"] = args.learn_hours
    try:
        captures = [LiveCapture(i, src["promiscuous"]) for i in src["interfaces"]]
    except PermissionError:
        raise SystemExit("Packet capture needs CAP_NET_RAW. Run with sudo or use the systemd service.")
    except OSError as e:
        raise SystemExit(f"Cannot capture on {', '.join(src['interfaces'])}: {e.strerror}")
    tail = Tail(src["log_file"]) if src["log_file"] else None
    store, engine, notifier = Store(cfg["database"]), Engine(cfg), Notifier(cfg["alerts"])
    engine.load(store.get("baseline"))
    decoder, begun, dropped = Decoder(), time.time(), 0
    if cfg["dashboard"]["enabled"]:
        from .web import serve
        serve(cfg["dashboard"], cfg["database"], cfg["names"])
        print(f"Dashboard: http://{cfg['dashboard']['host']}:{cfg['dashboard']['port']}", file=sys.stderr)
    print(f"Watching {', '.join(src['interfaces'] + ([src['log_file']] if tail else []))}. "
          f"Alerts go to: {', '.join(notifier.channels) or 'this log only'}.", file=sys.stderr, flush=True)

    def handle(events):
        for e in events:
            for a in engine.feed(e):
                store.add(a)
                show(a, args.json)
                notifier.send(a)

    def status():
        learned = engine.started and min(1, (time.time() - engine.started) / max(engine.learn, 1))
        store.add_traffic(engine)
        store.put("status", {"updated": time.time(), "since": begun,
                             "watching": src["interfaces"] + ([src["log_file"]] if tail else []),
                             "packets": decoder.packets,
                             "dropped": dropped, "undelivered": notifier.failed,
                             "learned": learned or 0, "channels": notifier.channels, **engine.counts})

    stop = []
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: stop.append(1))
    sel = selectors.DefaultSelector()
    for c in captures:
        sel.register(c, selectors.EVENT_READ)
    next_status = next_save = 0.0
    try:
        while not stop:
            for key, _ in sel.select(0.5):
                if data := key.fileobj.read():
                    handle(decoder.feed(time.time(), data))
            now = time.time()
            handle(decoder.expire(now))
            if tail:
                handle(e for line in tail.lines() if (e := parse_line(line)))
            if now >= next_status:
                dropped += sum(c.drops() for c in captures)
                status()
                next_status = now + 5
            if now >= next_save:
                store.put("baseline", engine.dump())
                next_save = now + 300
    finally:
        store.put("baseline", engine.dump())
        status()
        notifier.close()


def show_dashboard(cfg, database, browser=False):
    from .web import serve
    try:
        serve(cfg["dashboard"], database, cfg["names"])
    except OSError as e:
        raise SystemExit(f"Cannot open the dashboard on port {cfg['dashboard']['port']}: {e.strerror}")
    url = f"http://{cfg['dashboard']['host']}:{cfg['dashboard']['port']}"
    print(f"Dashboard: {url} (Ctrl+C to stop)", flush=True)
    if browser:
        webbrowser.open(url)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


def demo(cfg, args):
    """Simulate two days of traffic that end about now, analyze it and show the result."""
    from .sim import NAMES, write_demo
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        args.command, args.file, args.save, args.learn_hours = "pcap", os.path.join(d, "demo.pcap"), os.path.join(d, "demo.db"), None
        print(write_demo(args.file, args.seed, (time.time() // 3600 - 48) * 3600))
        analyze(cfg, args)
        cfg["names"] = NAMES
        show_dashboard(cfg, args.save, not args.no_browser)


def analyze(cfg, args):
    if args.learn_hours is not None:
        cfg["detect"]["learn_hours"] = args.learn_hours
    engine, decoder, found = Engine(cfg), Decoder(), []

    def events():
        if args.command == "pcap":
            for ts, ip in read_pcap(args.file):
                yield from decoder.feed(ts, ip)
            yield from decoder.expire(float("inf"))
        else:
            with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")) as f:
                yield from filter(None, map(parse_line, f))

    for e in events():
        for a in engine.feed(e):
            found.append(a)
            show(a, args.json)
    if args.save:
        store = Store(args.save)
        for a in found:
            store.add(a)
        store.add_traffic(engine)
        store.put("status", {"updated": engine.last, "since": engine.started, "packets": decoder.packets,
                             "dropped": 0, "undelivered": 0, "learned": 0 if engine.learning else 1,
                             "channels": [], "replay": True, **engine.counts})
        store.db.close()
    print(f"{len(found)} alerts from {engine.counts['connections']} connections and "
          f"{engine.counts['dns_queries']} DNS queries.", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(prog="lanwatch", description="Statistical network traffic analyzer for home labs.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-c", "--config", help="path to a TOML config file")
    p.add_argument("--json", action="store_true", help="print alerts as JSON lines")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="watch live traffic or follow a firewall log")
    r.add_argument("-i", "--interface", action="append", help="interface to capture (repeatable)")
    r.add_argument("--log", help="firewall log file to follow")
    r.add_argument("--learn-hours", type=float)
    for name, text in (("pcap", "analyze a capture file"), ("log", "analyze a firewall log (- for stdin)")):
        q = sub.add_parser(name, help=text)
        q.add_argument("file")
        q.add_argument("--learn-hours", type=float)
        q.add_argument("--save", metavar="DB", help="also save the results for the dashboard")
    d = sub.add_parser("demo", help="show simulated traffic with three attacks in it")
    d.add_argument("file", nargs="?", help="only write the capture to this file")
    d.add_argument("--no-browser", action="store_true")
    d.add_argument("--seed", type=int, default=1)
    s = sub.add_parser("dashboard", help="open the dashboard on a saved database")
    s.add_argument("database")
    sub.add_parser("test-alert", help="send a test alert to every configured channel")
    args = p.parse_args()
    cfg = config.load(args.config)
    if args.command == "run":
        run(cfg, args)
    elif args.command in ("pcap", "log"):
        analyze(cfg, args)
    elif args.command == "demo" and args.file:
        from .sim import write_demo
        print(write_demo(args.file, args.seed))
    elif args.command == "demo":
        demo(cfg, args)
    elif args.command == "dashboard":
        if not os.path.exists(args.database):
            raise SystemExit(f"No such file: {args.database}")
        show_dashboard(cfg, args.database)
    else:
        n = Notifier(cfg["alerts"])
        if not n.channels:
            raise SystemExit("No alert channel is configured.")
        n.send(Alert(time.time(), "test", "high", "", "Lanwatch can reach you.", {}, "test"))
        n.close(90)
        print(f"Sent to {', '.join(n.channels)}." if not n.failed else "Some channels failed; see above.")
        sys.exit(bool(n.failed))


if __name__ == "__main__":
    main()
