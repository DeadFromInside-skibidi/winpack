"""
winpack.authenticode — Microsoft PE Authenticode Digest & WIN_CERTIFICATE Tool
==============================================================================
Computes spec-exact PE Authenticode SHA-256 digests (excluding CheckSum,
Security DataDirectory, and embedded Certificate Table) and parses/attaches
``WIN_CERTIFICATE`` blobs.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Dict, Optional, Tuple


def _pe_auth_regions(data: bytes) -> Tuple[int, int, int, int]:
    """Return ``(checksum_off, cert_dd_off, cert_va, cert_size)``."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Not a valid PE binary (missing MZ)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off: pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    checksum_off = opt_off + 64
    if magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
    elif magic == 0x10B:  # PE32
        dd_off = opt_off + 96
    else:
        raise ValueError(f"Unsupported PE OptionalHeader magic 0x{magic:04X}")
    cert_dd_off = dd_off + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY = index 4
    cert_va, cert_size = struct.unpack_from("<II", data, cert_dd_off)
    return checksum_off, cert_dd_off, cert_va, cert_size


def compute_authenticode_digest(data: bytes, algorithm: str = "sha256") -> bytes:
    """Compute exact Microsoft PE Authenticode digest skipping CheckSum & Security Dir."""
    csum_off, cert_dd_off, cert_va, cert_size = _pe_auth_regions(data)
    end_of_image = cert_va if (cert_va and cert_size) else len(data)
    h = hashlib.new(algorithm)
    h.update(data[:csum_off])
    h.update(data[csum_off + 4: cert_dd_off])
    h.update(data[cert_dd_off + 8: end_of_image])
    return h.digest()


def attach_win_certificate(pe_bytes: bytes, pkcs7_der: bytes) -> bytes:
    """Attach a ``WIN_CERTIFICATE`` (``PKCS_SIGNED_DATA``) to a PE image cleanly."""
    _csum_off, cert_dd_off, cert_va, cert_size = _pe_auth_regions(pe_bytes)
    base = pe_bytes[:cert_va] if (cert_va and cert_size) else pe_bytes
    pad = b"\x00" * ((-len(base)) % 8)
    cert_off = len(base) + len(pad)
    dw_len = 8 + len(pkcs7_der)
    win_cert = struct.pack("<IHH", dw_len, 0x0200, 0x0002) + pkcs7_der
    cert_pad = b"\x00" * ((-len(win_cert)) % 8)

    out = bytearray(base + pad + win_cert + cert_pad)
    struct.pack_into("<II", out, cert_dd_off, cert_off, dw_len)
    return bytes(out)


def inspect_win_certificate(pe_bytes: bytes) -> Dict[str, object]:
    _csum_off, _cdd, cert_va, cert_size = _pe_auth_regions(pe_bytes)
    digest = compute_authenticode_digest(pe_bytes, "sha256").hex()
    if not cert_va or not cert_size:
        return {"signed": False, "authenticode_sha256": digest}
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", pe_bytes, cert_va)
    return {
        "signed": True,
        "authenticode_sha256": digest,
        "cert_offset": cert_va,
        "cert_size": dw_len,
        "revision": f"0x{w_rev:04X}",
        "cert_type": w_type,
    }
