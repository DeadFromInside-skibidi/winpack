"""
winpack.__main__ — Command-Line Interface
=========================================
    winpack msix DIR -o app.msix --id MyApp --publisher "CN=Dev" --exec App.exe
    winpack msi DIR -o app.msi --name MyApp --manufacturer "Dev"
    winpack cab DIR -o app.cab
    winpack auth-digest app.exe [--strip -o clean.exe] [--extract-cert out.p7b] [--attach-cert sig.p7b -o signed.exe]
    winpack inspect FILE [--json]
    winpack verify FILE [--json]
    winpack gui
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Tuple

from . import __version__
from .authenticode import (
    attach_win_certificate,
    extract_win_certificate,
    inspect_win_certificate,
    strip_win_certificate,
)
from .cab import build_cab
from .inspector import inspect_target
from .msi import MsiSpec, build_msi
from .msix import build_msix

_SKIP_NAMES = {"__pycache__", ".DS_Store", "Thumbs.db"}


def _collect(src: str) -> List[Tuple[str, bytes]]:
    if os.path.isfile(src):
        with open(src, "rb") as fh:
            return [(os.path.basename(src), fh.read())]
    if not os.path.isdir(src):
        raise FileNotFoundError(f"Source path not found: {src}")
    out: List[Tuple[str, bytes]] = []
    base = os.path.normpath(src)
    for dp, dns, fns in os.walk(base):
        dns[:] = sorted(d for d in dns if d not in _SKIP_NAMES)
        rel = os.path.relpath(dp, base).replace("\\", "/")
        for fn in sorted(fns):
            if fn in _SKIP_NAMES or fn.endswith((".pyc", ".pyo")):
                continue
            rf = fn if rel == "." else f"{rel}/{fn}"
            with open(os.path.join(dp, fn), "rb") as fh:
                out.append((rf, fh.read()))
    return out


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="winpack", description="Zero-VM Windows .msix, .msi, .cab & Authenticode tool")
    p.add_argument("--version", action="version", version=f"winpack {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pmx = sub.add_parser("msix", help="build an .msix package with AppxBlockMap")
    pmx.add_argument("source")
    pmx.add_argument("-o", "--output", required=True)
    pmx.add_argument("--id", required=True)
    pmx.add_argument("--publisher", default="CN=Developer")
    pmx.add_argument("--display-name", default="")
    pmx.add_argument("--version", dest="pkg_ver", default="1.0.0.0")
    pmx.add_argument("--arch", default="x64")
    pmx.add_argument("--exec", dest="exec_name", required=True)
    pmx.add_argument("--logo", default="Assets/StoreLogo.png")

    pms = sub.add_parser("msi", help="build an OLE/CFB .msi installer with embedded MSCF cabinet")
    pms.add_argument("source")
    pms.add_argument("-o", "--output", required=True)
    pms.add_argument("--name", required=True)
    pms.add_argument("--manufacturer", default="Developer")
    pms.add_argument("--version", dest="pkg_ver", default="1.0.0")
    pms.add_argument("--arch", default="x64")
    pms.add_argument("--install-dir", default="MyApp")

    pcb = sub.add_parser("cab", help="build an MSCF cabinet archive")
    pcb.add_argument("source")
    pcb.add_argument("-o", "--output", required=True)
    pcb.add_argument("--no-compress", action="store_true")

    pa = sub.add_parser("auth-digest", help="compute Authenticode SHA-256 digest & manage WIN_CERTIFICATE")
    pa.add_argument("pe_file")
    pa.add_argument("--strip", action="store_true", help="remove embedded WIN_CERTIFICATE")
    pa.add_argument("--extract-cert", help="write embedded PKCS#7 DER signature to file")
    pa.add_argument("--attach-cert", help="attach PKCS#7 DER signature file to PE")
    pa.add_argument("-o", "--output", help="output PE path for --strip or --attach-cert")
    pa.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pi = sub.add_parser("inspect", help="inspect .msix, .msi, .cab, or PE binary")
    pi.add_argument("target")
    pi.add_argument("--json", action="store_true")

    pv = sub.add_parser("verify", help="verify .msix, .msi, or .cab structure and hashes")
    pv.add_argument("target")
    pv.add_argument("--json", action="store_true")

    sub.add_parser("gui", help="launch the desktop Tkinter GUI multitool")

    args = p.parse_args(argv)
    try:
        if args.cmd == "msix":
            build_msix(
                _collect(args.source),
                identity_name=args.id,
                publisher=args.publisher,
                version=args.pkg_ver,
                arch=args.arch,
                display_name=args.display_name or args.id,
                executable=args.exec_name,
                logo_path=args.logo,
                output_path=args.output,
            )
            print(f"Built {args.output}")
        elif args.cmd == "msi":
            build_msi(
                _collect(args.source),
                MsiSpec(
                    product_name=args.name,
                    manufacturer=args.manufacturer,
                    version=args.pkg_ver,
                    arch=args.arch,
                    install_dir_name=args.install_dir,
                ),
                output_path=args.output,
            )
            print(f"Built {args.output}")
        elif args.cmd == "cab":
            raw = build_cab(_collect(args.source), compress=not args.no_compress)
            os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
            with open(args.output, "wb") as fh:
                fh.write(raw)
            print(f"Built {args.output} ({len(raw):,} B)")
        elif args.cmd == "auth-digest":
            with open(args.pe_file, "rb") as fh:
                pe_raw = fh.read()
            if args.extract_cert:
                cert = extract_win_certificate(pe_raw)
                with open(args.extract_cert, "wb") as fh:
                    fh.write(cert)
                print(f"Extracted WIN_CERTIFICATE ({len(cert):,} B) -> {args.extract_cert}")
            elif args.strip:
                out_pe = args.output or args.pe_file
                stripped = strip_win_certificate(pe_raw)
                with open(out_pe, "wb") as fh:
                    fh.write(stripped)
                print(f"Stripped WIN_CERTIFICATE -> {out_pe}")
            elif args.attach_cert:
                out_pe = args.output or args.pe_file
                with open(args.attach_cert, "rb") as fh:
                    sig = fh.read()
                signed = attach_win_certificate(pe_raw, sig)
                with open(out_pe, "wb") as fh:
                    fh.write(signed)
                print(f"Attached WIN_CERTIFICATE -> {out_pe}")
            else:
                info = inspect_win_certificate(pe_raw)
                print(json.dumps(info, indent=2) if args.json else info)
        elif args.cmd in ("inspect", "verify"):
            info = inspect_target(args.target)
            if args.json:
                print(json.dumps(info, indent=2))
            else:
                kind = info["kind"]
                if kind == "msix":
                    print(f"MSIX OK: identity={info['identity']}, verified_files={info['verified_files']}")
                    if args.cmd == "inspect":
                        for fn, sz in sorted(info["files"].items()):
                            print(f"  {sz:>10,} B  {fn}")
                elif kind == "msi":
                    print(f"MSI OK: tables={info['tables']}, cab_entries={info['cab_entries']}")
                    if args.cmd == "inspect":
                        for k, v in sorted(info.get("properties", {}).items()):
                            print(f"  {k} = {v}")
                elif kind == "cab":
                    print(f"CAB OK: {len(info['files'])} file(s)")
                    if args.cmd == "inspect":
                        for fn, sz in sorted(info["files"].items()):
                            print(f"  {sz:>10,} B  {fn}")
                elif kind == "pe":
                    print(f"PE {info['arch']} signed={info['signed']} sha256={info['authenticode_sha256']}")
        elif args.cmd == "gui":
            from .gui import launch_gui
            launch_gui()
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
