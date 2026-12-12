<div align="center">

# 🪟 WinPack

### Zero-VM `.msix` (`AppxBlockMap`), OLE/CFB `.msi` + `MSCF` CAB & PE Authenticode Tool

*Build Windows `.msix` packages, OLE Compound File `.msi` installers with embedded `MSCF` cabinets, and compute/verify PE Authenticode SHA-256 digests directly from Linux, macOS, or Windows — without Windows VMs or WiX*

[![CI](https://github.com/DeadFromInside-skibidi/winpack/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/winpack/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Windows Packaging](https://img.shields.io/badge/Domain-MSI%20%7C%20MSIX%20%7C%20Authenticode-0078D6?logo=windows&logoColor=white)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why WinPack?](#-why-winpack) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI & API](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Even if you cross-compile a Windows `.exe` cleanly from Linux or macOS, creating a real Windows installer hits an immediate roadblock: Microsoft's installer tools (`WiX`, `msiexec`, `makeappx.exe`, `makecab.exe`) only work on Windows because they rely on proprietary OLE database formats and COM APIs.

**WinPack** replaces those Windows-only tools in pure Python. Think of it as building a self-contained Windows shipping crate from scratch on any OS: it packs files into a compressed Microsoft Cabinet (`MSCF`), writes the relational tables inside an OLE Compound File (`.msi`), or builds an `.msix` package with cryptographic 64 KiB SHA-256 block checksums (`AppxBlockMap.xml`), and calculates exact Authenticode PE image hashes.

---

## 💡 Why WinPack?

| Traditional WiX / Windows SDK | WinPack |
|---|---|
| Forces Linux/macOS CI pipelines to rent Windows runners for `makeappx` or `candle`/`light` | Runs on Linux, macOS, and Windows with Python 3.10+ stdlib only |
| Needs Windows COM / Structured Storage APIs to generate `.msi` databases | Implements MS-CFB v3 512-byte sectors + FAT/MiniFAT + 6-bit MSI stream compression directly |
| Manual ZIP packing misses `[Content_Types].xml` and per-block hashes required by `.msix` | Computes exact 64 KiB SHA-256 chunks for `AppxBlockMap.xml` and verifies every block |
| Signing pipelines struggle to verify exact PE Authenticode digests offline | Calculates spec-exact Authenticode SHA-256 digests and attaches/inspects `WIN_CERTIFICATE` blobs |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    SRC["App.exe + Assets/"] -->|winpack msix| MSIX["winpack.msix<br/>ZIP + AppxManifest.xml +<br/>64 KiB SHA-256 AppxBlockMap.xml"]
    SRC -->|winpack cab| CAB["winpack.cab<br/>MSCF Header + MSZIP CK<br/>Deflate + CFDATA CSUM"]
    CAB -->|winpack msi| CFB["winpack.msi + winpack.cfb<br/>OLE CFB v3 FAT/MiniFAT +<br/>6-bit Compressed MSI Tables"]
    EXE["target.exe"] -->|winpack auth-digest| AUTH["winpack.authenticode<br/>Authenticode SHA-256 &amp;<br/>WIN_CERTIFICATE Inspector"]
```

| Module | Responsibility |
|---|---|
| `winpack/cab.py` | Microsoft Cabinet (`MSCF`) encoder/decoder with `MSZIP` (`CK` raw deflate) blocks & 32-bit `CFDATA` checksums |
| `winpack/cfb.py` | MS-CFB OLE Compound File Binary v3 writer/reader (`D0CF11E0A1B11AE1`, 512B FAT sectors, DIFAT, MiniFAT <4 KiB streams, balanced UTF-16LE directory BST) |
| `winpack/msi.py` | Relational Windows Installer serializer (`_StringPool`, `_StringData`, `_Tables`, `_Columns`, `_SummaryInformation`, nested `Directory`, `Feature`, `Component`, `File`, `Media`) embedding `MSCF` CAB |
| `winpack/msix.py` | `.msix` Open Packaging Conventions archiver & verifier with per-64-KiB `Z_SYNC_FLUSH` deflate blocks matching `AppxBlockMap.xml` + auto `StoreLogo.png` |
| `winpack/authenticode.py` | Spec-exact PE Authenticode SHA-256/SHA-1 digest calculator & `WIN_CERTIFICATE` inspector/attacher/extractor/stripper |
| `winpack/inspector.py` | Unified `.msix`, `.msi`, `.cab`, and PE inspection helper |
| `winpack/gui.py` | Desktop Tkinter (`ttk`) GUI multitool (`winpack gui` / `winpack-gui`) |
| `winpack/__main__.py` | CLI entrypoint (`msix`, `msi`, `cab`, `auth-digest`, `inspect`, `verify`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **OLE Compound File & Balanced Directory BST (`winpack.cfb`)**: Allocates 512-byte FAT chains for large streams (`>= 4096 B`) and 64-byte MiniFAT chains for small streams (`< 4096 B`), sorts stream names by Microsoft's length-first uppercase UTF-16 rule, and builds a valid balanced binary search tree in Root Entry slots.
2. **MSI 6-Bit Unicode Stream Compression (`winpack.msi`)**: Microsoft stores MSI table stream names compressed into Unicode BMP (`0x3800..0x4840` packing two ASCII identifier chars per UTF-16 character, prefixed by `0x4840` `!`). `encode_msi_name()` & `decode_msi_name()` serialize relational column-major streams, `_SummaryInformation` property sets, and embedded `.cab` streams faithfully.
3. **PE Authenticode Checksum Regions (`winpack.authenticode`)**: Computes Microsoft's PE Authenticode digest by hashing the binary in three contiguous slices while skipping the 4-byte PE `CheckSum` (`OptionalHeader + 64`), the 8-byte `IMAGE_DIRECTORY_ENTRY_SECURITY` descriptor, and the trailing `WIN_CERTIFICATE` blob — guaranteeing digest invariance even when `CheckSum` or signature trailers update.

> [!NOTE]
> `winpack` computes Authenticode digests and attaches caller-provided PKCS#7 DER signatures without calling Windows `signtool.exe`. Obtain a trusted `.pfx` code-signing cert to avoid SmartScreen prompts on end-user Windows PCs.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/winpack

# 1. Build & block-verify a Windows .msix package
winpack msix dist\MyApp -o dist\MyApp.msix --id Example.MyApp --publisher "CN=Dev" --exec MyApp.exe
winpack verify dist\MyApp.msix

# 2. Build & verify a flat OLE .msi installer with embedded MSCF cabinet
winpack msi dist\MyApp -o dist\MyApp.msi --name "MyApp" --manufacturer "MyOrg"
winpack verify dist\MyApp.msi

# 3. Compute exact PE Authenticode SHA-256 digest (or strip/attach PKCS#7 DER signature)
winpack auth-digest dist\MyApp\MyApp.exe

# 4. Launch the optional desktop GUI multitool
winpack gui
```

<details>
<summary>📋 Sample Output (<code>winpack verify</code>)</summary>

```text
Built dist\MyApp.msix
MSIX OK: {'identity': {'Name': 'Example.MyApp', 'Publisher': 'CN=Dev', 'Version': '1.0.0.0', 'ProcessorArchitecture': 'x64'}, 'verified_files': 2}
Built dist\MyApp.msi
MSI OK: tables=['Component', 'Directory', 'Feature', 'FeatureComponents', 'File', 'Media', 'Property'], cab_entries=1
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `winpack msix <source>` | `-o <out.msix>` *(req)*, `--id` *(req)*, `--publisher`, `--display-name`, `--version`, `--arch`, `--exec` *(req)*, `--logo` | Build `.msix` ZIP with `AppxManifest.xml`, auto `StoreLogo.png` & sync-flushed `AppxBlockMap.xml` |
| `winpack msi <source>` | `-o <out.msi>` *(req)*, `--name` *(req)*, `--manufacturer`, `--version`, `--arch`, `--install-dir` | Build OLE/CFB `.msi` database embedding compressed `MSCF` cabinet |
| `winpack cab <source>` | `-o <out.cab>` *(req)*, `--no-compress` | Build standalone Microsoft `MSCF` cabinet archive (`MSZIP` or `NONE`) |
| `winpack auth-digest <pe>` | `--strip`, `--extract-cert`, `--attach-cert`, `-o <out>`, `--json` | Compute PE Authenticode SHA-256/SHA-1 digest & inspect/strip/attach `WIN_CERTIFICATE` |
| `winpack inspect / verify <file>` | `--json` | Inspect entries/properties or verify `.msix` block hashes, `.msi` CFB/table/CAB integrity, or `.cab` checksums |
| `winpack gui` | — | Launch the Windows/macOS/Linux Tkinter GUI multitool |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Package Windows .msix and .msi installers on Ubuntu
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/winpack
    winpack msix dist/MyApp -o dist/MyApp.msix --id Example.MyApp --exec MyApp.exe
    winpack msi dist/MyApp -o dist/MyApp.msi --name "MyApp" --manufacturer "MyOrg"
    winpack verify dist/MyApp.msix
    winpack verify dist/MyApp.msi
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Verification Scope</strong></summary>

Structural and cryptographic tests validate CFB containers, MSI table streams, `MSCF` `MSZIP` checksums, `AppxBlockMap` SHA-256 digests, and PE Authenticode digests offline using `winpack`'s own parsers. When shipping production installers, test `msiexec /i` and `Add-AppxPackage` on a Windows VM as final QA.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/winpack
cd winpack
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
