"""
winpack.__main__ — Command-Line Interface
=========================================
    winpack msix DIR -o app.msix --id MyApp --publisher "CN=Dev" --exec App.exe
    winpack msi DIR -o app.msi --name MyApp --manufacturer "Dev"
    winpack cab DIR -o app.cab
    winpack auth-digest app.exe
    winpack verify app.msix | app.msi | app.cab
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Tuple

from . import __version__
from .authenticode import inspect_win_certificate
from .cab import build_cab, parse_cab
from .msi import MsiSpec, build_msi, verify_msi
from .msix import build_msix, verify_msix


def _collect(src: str) -> List[Tuple[str, bytes]]:
    if os.path.isfile(src):
        with open(src, "rb") as fh:
            return [(os.path.basename(src), fh.read())]
    out: List[Tuple[str, bytes]] = []
    base = os.path.normpath(src)
    for dp, dns, fns in os.walk(base):
        dns.sort()
        rel = os.path.relpath(dp, base).replace("\\", "/")
        for fn in sorted(fns):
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
    pmx.add_argument("--version", dest="pkg_ver", default="1.0.0.0")
    pmx.add_argument("--arch", default="x64")
    pmx.add_argument("--exec", dest="exec_name", required=True)

    pms = sub.add_parser("msi", help="build an OLE/CFB .msi installer with embedded MSCF cabinet")
    pms.add_argument("source")
    pms.add_argument("-o", "--output", required=True)
    pms.add_argument("--name", required=True)
    pms.add_argument("--manufacturer", default="Developer")
    pms.add_argument("--version", dest="pkg_ver", default="1.0.0")
    pms.add_argument("--arch", default="x64")

    pcb = sub.add_parser("cab", help="build an MSCF cabinet archive")
    pcb.add_argument("source")
    pcb.add_argument("-o", "--output", required=True)

    pa = sub.add_parser("auth-digest", help="compute Authenticode SHA-256 digest & inspect certificate")
    pa.add_argument("pe_file")

    pv = sub.add_parser("verify", help="verify .msix, .msi, or .cab structure and hashes")
    pv.add_argument("target")

    args = p.parse_args(argv)
    try:
        if args.cmd == "msix":
            build_msix(_collect(args.source), identity_name=args.id, publisher=args.publisher, version=args.pkg_ver, arch=args.arch, display_name=args.id, executable=args.exec_name, output_path=args.output)
            print(f"Built {args.output}")
        elif args.cmd == "msi":
            build_msi(_collect(args.source), MsiSpec(product_name=args.name, manufacturer=args.manufacturer, version=args.pkg_ver, arch=args.arch), output_path=args.output)
            print(f"Built {args.output}")
        elif args.cmd == "cab":
            raw = build_cab(_collect(args.source))
            with open(args.output, "wb") as fh:
                fh.write(raw)
            print(f"Built {args.output} ({len(raw):,} B)")
        elif args.cmd == "auth-digest":
            with open(args.pe_file, "rb") as fh:
                print(inspect_win_certificate(fh.read()))
        elif args.cmd == "verify":
            with open(args.target, "rb") as fh:
                raw = fh.read()
            low = args.target.lower()
            if low.endswith(".msix"):
                print(f"MSIX OK: {verify_msix(raw)}")
            elif low.endswith(".msi"):
                info = verify_msi(raw)
                print(f"MSI OK: tables={info['tables']}, cab_entries={info['cab_entries']}")
            elif low.endswith(".cab"):
                print(f"CAB OK: {len(parse_cab(raw))} file(s)")
            else:
                raise ValueError(f"Unsupported file: {args.target}")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
