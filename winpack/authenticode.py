"""
winpack.authenticode — Microsoft PE Authenticode Digest & WIN_CERTIFICATE Tool
==============================================================================
Computes spec-exact PE Authenticode digests (excluding CheckSum, Security
DataDirectory, and embedded Certificate Table) and inspects, attaches,
extracts, or strips ``WIN_CERTIFICATE`` blobs.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Dict, Tuple

PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x01C4: "arm",
}


def _pe_auth_regions(data: bytes) -> Tuple[int, int, int, int, str, int]:
    """Return ``(checksum_off, cert_dd_off, cert_va, cert_size, arch, pe_checksum)``."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Not a valid PE binary (missing MZ)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 26 > len(data) or data[pe_off: pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    arch = PE_MACHINES.get(machine, f"0x{machine:04X}")
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    checksum_off = opt_off + 64
    if checksum_off + 4 > len(data):
        raise ValueError("Truncated PE OptionalHeader")
    pe_checksum = struct.unpack_from("<I", data, checksum_off)[0]
    if magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
    elif magic == 0x10B:  # PE32
        dd_off = opt_off + 96
    else:
        raise ValueError(f"Unsupported PE OptionalHeader magic 0x{magic:04X}")
    cert_dd_off = dd_off + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY = index 4
    if cert_dd_off + 8 > len(data):
        raise ValueError("Truncated PE DataDirectory table")
    cert_va, cert_size = struct.unpack_from("<II", data, cert_dd_off)
    return checksum_off, cert_dd_off, cert_va, cert_size, arch, pe_checksum


def compute_authenticode_digest(data: bytes, algorithm: str = "sha256") -> bytes:
    """Compute exact Microsoft PE Authenticode digest skipping CheckSum & Security Dir."""
    csum_off, cert_dd_off, cert_va, cert_size, _arch, _csum = _pe_auth_regions(data)
    end_of_image = cert_va if (cert_va and cert_size) else len(data)
    if end_of_image > len(data):
        raise ValueError("PE Security DataDirectory offset exceeds file size")
    h = hashlib.new(algorithm)
    h.update(data[:csum_off])
    h.update(data[csum_off + 4: cert_dd_off])
    h.update(data[cert_dd_off + 8: end_of_image])
    return h.digest()


def attach_win_certificate(pe_bytes: bytes, pkcs7_der: bytes) -> bytes:
    """Attach an 8-byte aligned ``WIN_CERTIFICATE`` (``PKCS_SIGNED_DATA``) to a PE image."""
    _csum_off, cert_dd_off, cert_va, cert_size, _arch, _csum = _pe_auth_regions(pe_bytes)
    base = pe_bytes[:cert_va] if (cert_va and cert_size) else pe_bytes
    pad = b"\x00" * ((-len(base)) % 8)
    cert_off = len(base) + len(pad)
    raw_cert = struct.pack("<IHH", 8 + len(pkcs7_der), 0x0200, 0x0002) + pkcs7_der
    cert_pad = b"\x00" * ((-len(raw_cert)) % 8)
    aligned_len = len(raw_cert) + len(cert_pad)
    win_cert = struct.pack("<IHH", aligned_len, 0x0200, 0x0002) + pkcs7_der + cert_pad

    out = bytearray(base + pad + win_cert)
    struct.pack_into("<II", out, cert_dd_off, cert_off, aligned_len)
    return bytes(out)


def extract_win_certificate(pe_bytes: bytes) -> bytes:
    """Extract the embedded PKCS#7 DER payload from a signed PE binary."""
    _csum_off, _cdd, cert_va, cert_size, _arch, _csum = _pe_auth_regions(pe_bytes)
    if not cert_va or not cert_size:
        raise ValueError("PE binary has no embedded WIN_CERTIFICATE")
    if cert_va + 8 > len(pe_bytes):
        raise ValueError("Truncated WIN_CERTIFICATE header")
    dw_len, _w_rev, _w_type = struct.unpack_from("<IHH", pe_bytes, cert_va)
    end = min(len(pe_bytes), cert_va + dw_len)
    return pe_bytes[cert_va + 8: end]


def strip_win_certificate(pe_bytes: bytes) -> bytes:
    """Remove any embedded ``WIN_CERTIFICATE`` and clear the Security DataDirectory."""
    _csum_off, cert_dd_off, cert_va, cert_size, _arch, _csum = _pe_auth_regions(pe_bytes)
    if not cert_va or not cert_size:
        return pe_bytes
    out = bytearray(pe_bytes[:cert_va])
    struct.pack_into("<II", out, cert_dd_off, 0, 0)
    return bytes(out)


def inspect_win_certificate(pe_bytes: bytes) -> Dict[str, object]:
    """Inspect PE Authenticode digests and embedded ``WIN_CERTIFICATE`` metadata."""
    _csum_off, _cdd, cert_va, cert_size, arch, pe_csum = _pe_auth_regions(pe_bytes)
    sha256_hex = compute_authenticode_digest(pe_bytes, "sha256").hex()
    sha1_hex = compute_authenticode_digest(pe_bytes, "sha1").hex()
    if not cert_va or not cert_size:
        return {
            "signed": False,
            "arch": arch,
            "pe_checksum": f"0x{pe_csum:08X}",
            "authenticode_sha256": sha256_hex,
            "authenticode_sha1": sha1_hex,
        }
    if cert_va + 8 > len(pe_bytes):
        raise ValueError("Truncated WIN_CERTIFICATE header")
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", pe_bytes, cert_va)
    return {
        "signed": True,
        "arch": arch,
        "pe_checksum": f"0x{pe_csum:08X}",
        "authenticode_sha256": sha256_hex,
        "authenticode_sha1": sha1_hex,
        "cert_offset": cert_va,
        "cert_size": dw_len,
        "revision": f"0x{w_rev:04X}",
        "cert_type": w_type,
    }
