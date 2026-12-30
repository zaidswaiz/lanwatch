"""Sends alerts from a background thread, so a slow webhook never stalls capture."""
import json
import queue
import smtplib
import ssl
import sys
import threading
import time
import urllib.request
from email.message import EmailMessage

TITLES = {"port_scan": "Port scan", "lateral_movement": "Lateral movement",
          "dns_tunnel": "DNS tunnel", "test": "Test alert"}


def details(a):
    return "\n".join(f"{k.replace('_', ' ')}: {', '.join(map(str, v)) if isinstance(v, list) else v}"
                     for k, v in a.evidence.items())


def post(url, body, headers):
    req = urllib.request.Request(url, body, {"User-Agent": "lanwatch", **headers})
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()


class Notifier:
    def __init__(self, cfg):
        self.cfg, self.queue = cfg, queue.Queue(500)
        self.failed = 0
        self.channels = [n for n in ("ntfy", "discord", "slack", "webhook") if cfg[n + "_url"]]
        if cfg["email"]["host"]:
            self.channels.append("email")
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def send(self, alert):
        try:
            self.queue.put_nowait(alert)
        except queue.Full:
            self.failed += 1

    def close(self, timeout=15):
        self.queue.put(None)
        self.thread.join(timeout)

    def _run(self):
        while (a := self.queue.get()) is not None:
            for channel in self.channels:
                for wait in (2, 8, 0):
                    try:
                        self._deliver(channel, a)
                        break
                    except Exception as e:      # any delivery error is retried, then reported
                        if not wait:
                            self.failed += 1
                            print(f"alert not delivered by {channel}: {type(e).__name__}", file=sys.stderr, flush=True)
                        time.sleep(wait)

    def _deliver(self, channel, a):
        title = f"{TITLES.get(a.kind, a.kind)} ({a.severity})"
        text = f"{a.summary}\n{details(a)}"
        js = {"Content-Type": "application/json"}
        if channel == "ntfy":
            post(self.cfg["ntfy_url"], text.encode(),
                 {"Title": title, "Priority": "high" if a.severity == "high" else "default"})
        elif channel == "discord":
            post(self.cfg["discord_url"], json.dumps(
                {"content": f"**{title}**\n```\n{text[:1800].replace('`', chr(39))}\n```",
                 "allowed_mentions": {"parse": []}}).encode(), js)
        elif channel == "slack":
            safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            post(self.cfg["slack_url"], json.dumps({"text": f"*{title}*\n{safe}"}).encode(), js)
        elif channel == "webhook":
            post(self.cfg["webhook_url"], json.dumps(a._asdict()).encode(), js)
        elif channel == "email":
            m, msg = self.cfg["email"], EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = f"Lanwatch: {title}", m["sender"], m["to"]
            msg.set_content(text)
            with smtplib.SMTP(m["host"], m["port"], timeout=15) as s:
                s.starttls(context=ssl.create_default_context())
                if m["user"]:
                    s.login(m["user"], m["password"])
                s.send_message(msg)
