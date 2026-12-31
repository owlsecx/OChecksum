<h1 align="center">🦉 OChecksum</h1>

<p align="center"><b>Bulk Hashing & File-Integrity Lab</b><br/>
many algorithms · checksum manifests · compare · duplicates · HMAC · identify · speed</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChecksum/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OChecksum only on files you own or are authorised to handle. It runs fully offline. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChecksum is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChecksum is a hashing and integrity workbench. It computes and verifies hashes
across many algorithms (MD5, SHA-1/2/3, CRC, …), builds and checks checksum
manifests, compares files, finds duplicates by hash, computes HMACs, identifies
a hash by its shape, and benchmarks algorithm speed.

---

## 💭 Why I built this

Integrity work is a pile of one-liners: `sha256sum`, a different tool for SHA-3,
`cmp` to compare, a script to dedupe by hash, `openssl` for HMAC, and squinting
at a hex string to guess which algorithm produced it. I wanted one offline tool
that does all of it with consistent output and a JSON mode — hash a tree, verify
a manifest, find duplicate blobs, and tell me "that 64-hex string is SHA-256" —
without juggling five commands. That is OChecksum.

---

## ✨ Features

- **Hashing** across many algorithms (MD5, SHA-1, SHA-2, **SHA-3**, CRC32/64…)
- **Checksum manifests** — build and verify (`*sum`-style)
- **Compare** files; **find duplicates** by hash
- **HMAC** with a key; **identify** a hash by length/shape
- **Speed** benchmark across algorithms
- JSON output; interactive menu + CLI
- Files that cannot be read, skipped folders and hard links are named, never passed over in silence

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no dependencies
- From source: Go 1.21 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OChecksum` from the
[v2.0.0 release](https://github.com/owlsecx/OChecksum/releases/tag/v2.0.0):

```bash
chmod +x OChecksum
./OChecksum --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OChecksum.git
cd OChecksum
go build -o OChecksum .
./OChecksum --help
```

---

## 🚀 Usage

```bash
OChecksum                                  # interactive menu
OChecksum file.iso                         # hash a file (default algorithm)
OChecksum file.iso -a sha3-256
OChecksum --all file.bin                   # every algorithm
OChecksum --compare a.bin b.bin
OChecksum --hmac file.bin --key secret -a sha256
OChecksum --identify 5d41402abc4b2a76b9719d911017c592
OChecksum --version            # print version and exit

OChecksum --verify SHA256SUMS --save check.html   # one self-contained page
```

`--help` lists every option.

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
LICENSE
README.md
go.mod
.gitignore
OChecksum.desktop
algorithms.go
app.go
banner_ansi_shadow_block_font.go
check_compare_duplicates_hmac_identify_speed.go
cli_mode.go
config_history.go
doc.go
formatting_stats.go
hashing_engine.go
help_box.go
html.go
input_cancellation.go
interactive_modules.go
main_menu_entry_point.go
report_html.go
manifests.go
settings_tool_items_common_items.go
ui_primitives.go
```

---

## 🔍 Transparency

OChecksum is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Go standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OChecksum/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
