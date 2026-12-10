<div align="center">

# 🪟 WinPack

### Zero-VM `.msix`, OLE/CFB `.msi` + `MSCF` CAB & PE Authenticode Digest Tool

*Assemble Windows `.msix` packages (`AppxBlockMap.xml`), OLE Compound File `.msi` installers with embedded `MSCF` cabinets, and compute/verify PE Authenticode digests from Linux, macOS, or Windows*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 💡 What Problem Does WinPack Solve?

Linux and macOS developers cross-compiling `.exe` apps for Windows cannot run WiX / MSI COM APIs or `makeappx.exe` without spinning up a Windows VM.

**WinPack** implements Microsoft's container formats purely in Python:
- **`.msix`**: generates Open Packaging Conventions ZIP packages with `AppxManifest.xml`, `[Content_Types].xml`, and SHA-256 64 KiB block-mapped `AppxBlockMap.xml`.
- **`.msi` & `MSCF` CAB**: builds MS-CFB OLE Compound Files with compressed MSI table stream names, relational tables, `_SummaryInformation`, and an embedded MSZIP (`CK` deflate) `MSCF` cabinet.
- **PE Authenticode**: computes Microsoft's spec-exact PE Authenticode SHA-256 digest (skipping `CheckSum`, Security DataDirectory, and `WIN_CERTIFICATE` blob) and attaches/inspects `WIN_CERTIFICATE` records.

## ⚡ Quick Start

```powershell
pip install -e .
winpack msix dist\MyApp -o MyApp.msix --id Example.MyApp --exec MyApp.exe
winpack verify MyApp.msix
winpack msi dist\MyApp -o MyApp.msi --name "MyApp" --manufacturer "MyOrg"
winpack verify MyApp.msi
winpack auth-digest dist\MyApp\MyApp.exe
```

## 🧪 Testing & Scope

```powershell
python -m unittest discover -s tests -v
```

*(Note: Structural/cryptographic verification is tested with `winpack`'s own CFB, CAB, MSI, MSIX, and Authenticode digest checks; full Windows Installer/AppX installation acceptance and trusted Authenticode PKCS#7 signing require a valid `.pfx` code-signing certificate and testing on Windows.)*
