"""
winpack.inspector — Unified .msix, .msi, .cab & PE Authenticode Inspector
==========================================================================
Shared between ``winpack inspect`` / ``winpack verify`` and ``winpack gui``.
"""

from __future__ import annotations

from typing import Any, Dict

from .authenticode import inspect_win_certificate
from .cab import parse_cab
from .msi import verify_msi
from .msix import verify_msix


def inspect_target(path: str) -> Dict[str, Any]:
    """Inspect and verify a ``.msix``, ``.msi``, ``.cab``, or PE ``.exe``/``.dll``."""
    with open(path, "rb") as fh:
        raw = fh.read()
    low = path.lower()
    if low.endswith(".msix"):
        info = verify_msix(raw)
        return {"kind": "msix", "path": path, "size": len(raw), **info}
    if low.endswith(".msi"):
        info = verify_msi(raw)
        info.pop("strings", None)
        return {"kind": "msi", "path": path, "size": len(raw), **info}
    if low.endswith(".cab"):
        cab_files = parse_cab(raw)
        return {
            "kind": "cab",
            "path": path,
            "size": len(raw),
            "files": {k: len(v) for k, v in cab_files.items()},
        }
    if raw[:2] == b"MZ":
        info = inspect_win_certificate(raw)
        return {"kind": "pe", "path": path, "size": len(raw), **info}
    raise ValueError(f"Unsupported file type: {path}")
