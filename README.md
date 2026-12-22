<h1 align="center">🦉 OICMPTunnel</h1>

<p align="center"><b>ICMP / ICMPv6 Covert-Channel Detector</b><br/>
pcap & logs · entropy · echo asymmetry · beacon timing · offline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OICMPTunnel/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures from networks you own or have authorisation to monitor. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OICMPTunnel is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OICMPTunnel is an offline icmp / icmpv6 covert-channel detector written in Go. ICMP tunnels hide in traffic every IDS ignores. I needed an offline detector that scores echo asymmetry, payload entropy and beacon timing on a pcap or a log, grades the flow, and exports SARIF — without sending a single packet. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

ICMP tunnels hide in traffic every IDS ignores. I needed an offline detector that scores echo asymmetry, payload entropy and beacon timing on a pcap or a log, grades the flow, and exports SARIF — without sending a single packet. That is OICMPTunnel.

— Khaled.s.Haddad

---

## ✨ Features

- **ICMP / ICMPv6 covert-channel detection** on pcap or text logs
- Scores **entropy**, **echo asymmetry** and **beacon timing**
- Graded findings with MITRE ATT&CK tags
- Exports txt / md / json / csv / SARIF
- Synthetic demo and self-test — sends no packets
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OICMPTunnel` from the
[v1.0 release](https://github.com/owlsecx/OICMPTunnel/releases/tag/v1.0):

```bash
chmod +x OICMPTunnel
./OICMPTunnel
```

**From source:**

```bash
git clone https://github.com/owlsecx/OICMPTunnel.git
cd OICMPTunnel
go build -o OICMPTunnel .
./OICMPTunnel
# or install it into your Go bin directory:
go install github.com/owlsecx/OICMPTunnel@latest
```

---

## 🚀 Usage

```bash
# scan a capture
OICMPTunnel --pcap capture.pcap

# scan a text log (src dst type payload per line)
OICMPTunnel --log icmp.log --format md

# SARIF out
OICMPTunnel --pcap capture.pcap --format sarif --output icmp.sarif

# synthetic walkthrough, nothing sent
OICMPTunnel --demo
```

Run `OICMPTunnel` with no flags for the interactive menu. `--help` lists every flag.
---

## 🗂️ Project layout

```
main.go      flags, CLI dispatch and the demo
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and txt/md/json/csv/sarif export
icmp.go      ICMP flow extraction, profiling and the tunnel scoring
packet.go    Ethernet / IPv4 / TCP / UDP / ICMP and pcap parsing
net.go       ports, protocols, CIDR math and IPv4/IPv6 helpers
stats.go     entropy, chi-square, Welford, histograms and sparklines
util.go      encoders, hashing, varints and small helpers
mitre.go     ATT&CK reference and tagging
tui.go       interactive menu
help.go      in-app help pages
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OICMPTunnel is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OICMPTunnel/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
