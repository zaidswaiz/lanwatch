# How it works

```
network interface ─ kernel filter ─ decoder ─┐
pcap file ───────────────────────── decoder ─┼─ detectors ─ alerts ─ SQLite, dashboard, phone
firewall log ────────────────────── parser ──┘
```

A small filter runs in the kernel and passes on only TCP SYN and RST packets and DNS queries. Lanwatch never reads or stores the content of your traffic. It does see the DNS names your devices look up, and stores domain names with their usual volume.

## Port scans: sequential probability ratio test

Normal devices mostly connect to things that answer. Scanners mostly hit things that don't. For each source, every *first* contact with an (address, port) pair updates a log-likelihood ratio:

- failure adds ln(0.8 / 0.2) = 1.39
- success subtracts 1.39

An alert fires at ln(0.99 / 0.00001) = 11.5, which takes nine more failures than successes. Counting only first contacts means a program retrying one dead service never looks like a scan. Evidence halves every six hours, so occasional typos don't add up.

This is the threshold random walk of Jung, Paxson, Berger and Balakrishnan, *Fast Portscan Detection Using Sequential Hypothesis Testing* (2004), plus the decay.

## Lateral movement: Gamma-Poisson model

For each device, Lanwatch counts successful connections to admin services (SSH, SMB, RDP and others) that it has never used before. The hourly rate has a Gamma prior, updated after every hour the device is active. The predictive distribution of the next hour's count is then negative binomial, and an alert fires when P(count or more) < 0.0001, with at least 3 new destinations.

A device with a long quiet history alerts at 3. One that often reaches new services needs more.

## DNS tunnels: information volume

A tunnel must carry its data in unique names. For each client and domain, over ten minutes, the carried data is estimated as unique-name characters × entropy ÷ 8 bytes. Its logarithm is compared with a running mean and variance for the whole network, and for that domain once it has history. An alert needs a z-score of 4.5 against both, and at least 500 bytes.

Hours and windows that raise an alert are left out of the learning, so an attack doesn't teach the model that it is normal.
