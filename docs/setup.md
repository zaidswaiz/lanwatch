# Set up and test Lanwatch

You can stop after any part. Part 1 needs no server and touches nothing on your network.

**You need** Python 3.11 or newer. Debian 12, Ubuntu 24.04 and current Fedora have it. Check with `python3 --version`. There is nothing else to install. Parts 2 to 5 need a Linux server.

Only test on a network and devices you own.

## 1. Try it on simulated traffic (2 minutes, any computer)

Open a terminal and run:

```
git clone https://github.com/zaidswaiz/lanwatch
cd lanwatch
python3 -m lanwatch demo
```

On Windows, type `python` instead of `python3`.

**You should see** the dashboard open in your browser with 3 alerts: a port scan, lateral movement and a DNS tunnel. If it doesn't open, go to http://127.0.0.1:8787. Choose an alert to see what happened and what to do. Press Ctrl+C in the terminal when you're done.

## 2. Try it on your real network (5 minutes, Linux server)

Connect to the server and download the code there:

```
ssh you@SERVER
git clone https://github.com/zaidswaiz/lanwatch
```

On the server, find your network interface and address:

```
ip -br addr
```

Pick the line with your home address, such as `eth0  UP  192.168.1.20/24`. Start watching, with your own interface name in place of `eth0`:

```
cd lanwatch
sudo python3 -m lanwatch run -i eth0 --learn-hours 0
```

`--learn-hours 0` turns off the learning period so you can test right away. Leave it running.

**Test a port scan.** On a *different* computer on the same network, with [nmap](https://nmap.org/download) installed:

```
nmap -Pn -p 1-200 SERVER_IP
```

**You should see** "port scan of SERVER_IP" within about 10 seconds.

**Test a DNS tunnel.** In a second terminal on the server:

```
for i in $(seq 100); do getent ahosts $(openssl rand -hex 30).example.com; done
```

This looks up 100 random names that don't exist, which is what a tunnel looks like. **You should see** "likely DNS tunnel through example.com". The command itself prints nothing.

Press Ctrl+C in the first terminal when you're done.

## 3. Install it as a service

```
sudo ./deploy/install.sh
```

It finds your main interface, starts now and after every reboot, and spends the first 24 hours learning what is normal. Port scan alerts work from the start.

```
systemctl status lanwatch
journalctl -u lanwatch -f
```

To open the dashboard from your computer, run this and visit http://127.0.0.1:8787:

```
ssh -L 8787:127.0.0.1:8787 you@SERVER
```

To show names instead of addresses, add your devices under `[names]` in `/etc/lanwatch/config.toml` and restart Lanwatch.

## 4. Get alerts on your phone

1. Install the free [ntfy](https://ntfy.sh) app and subscribe to a topic with a long random name. Anyone who knows the name can read it, so treat it like a password.
2. Run `sudo nano /etc/lanwatch/config.toml` and set `ntfy_url = "https://ntfy.sh/your-topic-name"`.
3. Restart it and send a test:

```
sudo systemctl restart lanwatch
sudo /opt/lanwatch/deploy/test-alert.sh
```

Alerts contain addresses from your network and pass through ntfy's server. You can host ntfy yourself, or use Discord, Slack, email or your own webhook in the same file.

## 5. Test lateral movement (after 24 hours)

This one compares a device with its own history, so it needs a day of data. From the server, connect to three devices on your network that it doesn't normally talk to and that have SSH or file sharing turned on:

```
nc -zv DEVICE_1 22
nc -zv DEVICE_2 22
nc -zv DEVICE_3 445
```

**You should see** "reached 3 new admin services within an hour". Each connection has to succeed and be new.

## Where to run it

A normal switch only shows a server its own traffic. To cover the whole network, do one of these:

- Run it on your Linux router or DNS server.
- Turn on port mirroring on a managed switch and connect the server to the mirror port.
- Send pfSense or OPNsense firewall logs to the server and set `log_file`. Logs give port scans and lateral movement, but not DNS tunnels.

## If something doesn't work

| Problem | Fix |
|---|---|
| No scan alert | Scan from another computer, not the server itself. Check the interface name. |
| No DNS alert | Your server may use encrypted DNS, which can't be inspected. |
| "Address already in use" | The service is already running. Run `sudo systemctl stop lanwatch` before part 2. |
| "Packets dropped" keeps rising | The server can't keep up, so some alerts may be wrong or missing. |
| Alerts about a machine that scans on purpose | Add it to `allow_sources`. |

To remove it: `sudo ./deploy/uninstall.sh`, or add `--purge` to delete its settings and data too.
