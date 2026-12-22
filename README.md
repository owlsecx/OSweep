<h1 align="center">🦉 OSweep</h1>

<p align="center"><b>Network Host Discovery & Live Sweep</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSweep is a network host-discovery, inventory and watch toolkit — not a port scanner — that answers which hosts are alive, what they are called, who made them and what has changed since the last sweep. It fuses TCP connect, ICMP, ARP, ip-neigh and arping probes with reverse DNS, NetBIOS and mDNS name resolution and an embedded OUI vendor table. A watch mode reports new/gone/changed deltas, and inventories export to TXT, CSV, JSON or Markdown.

---

## ✨ Features

- Flexible targets: CIDR, dash/octet ranges, hostnames, @host-list files, exclusions and caps
- Multi-probe engine (TCP connect, ICMP, ARP cache, ip neigh, arping) with a fused live-host score
- Name resolution via reverse DNS, NetBIOS NBSTAT and mDNS reverse PTR, all degrading gracefully
- Embedded OUI vendor table plus an optional light service hint (not a full scan)
- Topology summary (per-subnet density, chatty vs silent hosts, vendor mix) and a watch mode with deltas
- Export TXT/CSV/JSON/Markdown or live-IPs-only, with clipboard copy and persisted settings

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSweep.git
cd OSweep
pip install .          # installs the `OSweep` command
# or run it without installing:
python3 -m osweep
```

## 🚀 Usage

```bash
OSweep                                   # interactive menu
OSweep --local --topology
OSweep -n 192.168.1.0/24 --hint --json -o hosts.json
OSweep -n 10.0.0.0/24 --watch 60 --rounds 10
OSweep --vendor 00:1a:2b:3c:4d:5e
OSweep --help

# without installing:
python3 -m osweep --help
```

## 🗂️ Project layout

A Python package (`osweep/`): `arp`, `capabilities`, `cli`, `config`, `constants`, `delta`, `deps`, `engine`, `entry_point`, `environment`, `export`, `history`, `host_record`, `icmp`, `interactive`, `interfaces`, `menu`, `oui`, `render`, `resolver`, `save`, `services`, `settings`, `target_prompt`, `targets`, `tcp_probe`, `topology`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSweep/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
