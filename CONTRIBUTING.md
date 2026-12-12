# Contributing to WinPack

Thanks for helping improve **WinPack**! Contributions should keep `.msix`, `.msi`, `MSCF` CAB, `CFB`, and Authenticode handling pure Python 3.10+ stdlib across Linux, macOS, and Windows.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/winpack
cd winpack
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `winpack/cab.py` | Microsoft `MSCF` Cabinet writer/reader (`NONE` & `MSZIP` `CK` deflate) |
| `winpack/cfb.py` | MS-CFB OLE Structured Storage v3 container writer/reader |
| `winpack/msi.py` | Relational MSI table stream serializer & embedded cabinet packager |
| `winpack/msix.py` | Open Packaging `.msix` builder & 64 KiB SHA-256 `AppxBlockMap` verifier |
| `winpack/authenticode.py` | PE Authenticode SHA-256/SHA-1 digest & `WIN_CERTIFICATE` helper |
| `winpack/inspector.py` | Unified `.msix`/`.msi`/`.cab`/PE inspection helper |
| `winpack/gui.py` | Desktop Tkinter GUI multitool (`winpack gui`) |
| `winpack/__main__.py` | `winpack` CLI entrypoint |
