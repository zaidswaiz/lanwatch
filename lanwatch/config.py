"""Configuration: defaults, overridden by a TOML file."""
import copy
import os
import tomllib

DEFAULTS = {
    "networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8", "fe80::/10"],
    "names": {},
    "database": "lanwatch.db",
    "source": {"interfaces": [], "promiscuous": True, "log_file": ""},
    "detect": {"learn_hours": 24, "cooldown_minutes": 30, "allow_sources": [],
               "scan_false_positive": 1e-5, "lateral_p_value": 1e-4, "lateral_min_new": 3,
               "dns_z_score": 4.5, "dns_min_bytes": 500, "dns_ignore": []},
    "dashboard": {"enabled": True, "host": "127.0.0.1", "port": 8787},
    "alerts": {"ntfy_url": "", "discord_url": "", "slack_url": "", "webhook_url": "",
               "email": {"host": "", "port": 587, "user": "", "password": "", "sender": "", "to": ""}},
}


def merge(base, new, path=""):
    for k, v in new.items():
        if path == "names.":                    # any address can have a name
            base[k] = str(v)
            continue
        if k not in base:
            raise SystemExit(f"Unknown setting in config: {path}{k}")
        if isinstance(base[k], dict):
            if not isinstance(v, dict):
                raise SystemExit(f"Config setting {path}{k} must be a section")
            merge(base[k], v, f"{path}{k}.")
        else:
            base[k] = v
    return base


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        with open(path, "rb") as f:
            merge(cfg, tomllib.load(f))
    if os.environ.get("LANWATCH_DB"):
        cfg["database"] = os.environ["LANWATCH_DB"]
    return cfg
