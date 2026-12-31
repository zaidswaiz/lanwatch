# Lanwatch

A self-hosted network traffic analyzer for home labs. It watches a network interface or a firewall log, learns what is normal, and alerts you to port scans, lateral movement and DNS tunnels.

![The Lanwatch dashboard in the simulated demo: an activity timeline, three alerts and an explanation of the selected one](docs/dashboard.png)

- **Statistical detection.** A sequential probability ratio test, a Gamma-Poisson model and an entropy-based volume model. [How it works](docs/how-it-works.md)
- **Dashboard** that explains each alert in plain words, shows why it was flagged and suggests what to do.
- **Alerts** by ntfy, Discord, Slack, email or webhook, each with the evidence behind it.
- **Inputs:** live capture, pcap files, and ufw, iptables, nftables, pfSense and OPNsense logs.
- **No dependencies** beyond Python 3.11. Runs as a locked-down systemd service whose only privilege is packet capture.

## Try it

```
git clone https://github.com/zaidswaiz/lanwatch
cd lanwatch
python3 -m lanwatch demo
```

This simulates two days on a home network with three attacks in it and opens the dashboard. On Windows, type `python` instead of `python3`.

Then follow the [setup and test guide](docs/setup.md) to run it on a server.

## Results

Measured on simulated home traffic, 20 runs per attack. Reproduce with `python3 tests/evaluate.py`.

| Attack | Detected |
|---|---|
| Port scan, 100 ports in 5 seconds | 20/20 |
| Slow port scan, one port every 5 minutes | 20/20 |
| SMB sweep of the subnet | 20/20 |
| Lateral movement, 5 services in 16 minutes | 20/20 |
| Lateral movement from a laptop that often uses SSH | 20/20 |
| DNS tunnel, 30 bytes a second | 20/20 |
| Idle DNS tunnel, 8 bytes every 5 seconds | 20/20 |
| Very slow port scan, one port every 2 hours | 0/20 |
| Slow lateral movement, one service every 2 hours | 0/20 |
| Very slow DNS tunnel, 8 bytes a minute | 0/20 |

There were no false alerts in 20 simulated quiet weeks. Real networks are messier than the simulation, so expect some.

## Limits

- It only sees traffic that reaches the machine it runs on. See [where to run it](docs/setup.md#where-to-run-it).
- A patient attacker who moves slowly enough is missed, as the last three rows show.
- DNS over HTTPS, TLS or TCP is not inspected.
- Anything already happening during the first 24 hours is learned as normal.
- It detects and alerts. It does not block anything.

## Tests

```
python3 -m unittest discover tests
```
