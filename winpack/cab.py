"""
winpack.cab — Pure-Python Microsoft Cabinet (MSCF) Writer & Verifier
====================================================================
Builds valid ``MSCF`` cabinets (with ``NONE`` or ``MSZIP`` ``CK`` deflate
blocks and Microsoft 32-bit ``CFDATA`` checksums) and parses/verifies them back.
"""

from __future__ import annotations

import struct
import zlib
from typing import Dict, List, Tuple

CAB_MAGIC = b"MSCF"
CAB_BLOCK = 32768  # Max uncompressed CFDATA block per Microsoft spec


def _cab_csum(data: bytes, seed: int = 0) -> int:
    csum = seed & 0xFFFFFFFF
    rem = len(data) & 3
    main_len = len(data) - rem
    for i in range(0, main_len, 4):
        csum ^= struct.unpack_from("<I", data, i)[0]
    if rem:
        val = 0
        for b in data[main_len:]:
            val = (val << 8) | b
        csum ^= val
    return csum & 0xFFFFFFFF


def build_cab(files: List[Tuple[str, bytes]], compress: bool = True) -> bytes:
    """Create a Microsoft Cabinet (``MSCF``) archive from ``[(name, data), ...]``."""
    cffiles = bytearray()
    stream = bytearray()
    folder_off = 0
    for name, data in files:
        nb = name.encode("utf-8") + b"\x00"
        attribs = 0x20 | (0x80 if not name.isascii() else 0x00)
        cffiles.extend(struct.pack("<IIHHHH", len(data), folder_off, 0, 0x5421, 0x0000, attribs))
        cffiles.extend(nb)
        folder_off += len(data)
        stream.extend(data)

    raw_stream = bytes(stream)
    cfdatas: List[bytes] = []
    comp_type = 1 if compress else 0
    pos = 0
    while pos < len(raw_stream) or not cfdatas:
        chunk = raw_stream[pos: pos + CAB_BLOCK]
        pos += len(chunk)
        if compress:
            co = zlib.compressobj(level=6, wbits=-15)
            payload = b"CK" + co.compress(chunk) + co.flush()
        else:
            payload = chunk
        hdr_tail = struct.pack("<HH", len(payload), len(chunk))
        csum = _cab_csum(payload, _cab_csum(hdr_tail, 0))
        cfdatas.append(struct.pack("<I", csum) + hdr_tail + payload)
        if pos >= len(raw_stream):
            break

    coff_files = 36 + 8  # CFHEADER(36) + CFFOLDER(8)
    coff_data = coff_files + len(cffiles)
    total_size = coff_data + sum(len(d) for d in cfdatas)

    cfheader = struct.pack(
        "<4sIIIIIBBHHHHH",
        CAB_MAGIC, 0, total_size, 0, coff_files, 0, 3, 1, 1, len(files), 0, 1234, 0,
    )
    assert len(cfheader) == 36
    cffolder = struct.pack("<IHH", coff_data, len(cfdatas), comp_type)
    return cfheader + cffolder + bytes(cffiles) + b"".join(cfdatas)


def parse_cab(data: bytes) -> Dict[str, bytes]:
    """Parse and checksum-verify an ``MSCF`` cabinet archive."""
    if len(data) < 44 or data[:4] != CAB_MAGIC:
        raise ValueError("Invalid Cabinet header (missing MSCF)")
    _sig, _r1, cb_cab, _r2, coff_files, _r3, vmin, vmaj, cfold, cfiles, _flags, _sid, _icab = struct.unpack_from(
        "<4sIIIIIBBHHHHH", data, 0
    )
    if (vmaj, vmin) != (1, 3) or cfold < 1:
        raise ValueError(f"Unsupported CAB version {vmaj}.{vmin}")
    if cb_cab > len(data):
        raise ValueError("Truncated CAB archive")
    coff_data, ndata, comp_type = struct.unpack_from("<IHH", data, 36)
    if coff_data > len(data) or coff_files > coff_data:
        raise ValueError("Invalid CAB folder/file offsets")

    pos = coff_files
    file_specs: List[Tuple[str, int, int]] = []
    for _ in range(cfiles):
        if pos + 16 > len(data):
            raise ValueError("Truncated CAB CFFILE entry")
        cb_f, off_f, _ifold, _dt, _tm, _att = struct.unpack_from("<IIHHHH", data, pos)
        pos += 16
        end = data.find(b"\x00", pos)
        if end == -1:
            raise ValueError("Unterminated CAB filename")
        name = data[pos:end].decode("utf-8", "replace")
        pos = end + 1
        file_specs.append((name, off_f, cb_f))

    dp = coff_data
    raw_out = bytearray()
    for _ in range(ndata):
        if dp + 8 > len(data):
            raise ValueError("Truncated CAB CFDATA header")
        csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", data, dp)
        if dp + 8 + cb_data > len(data):
            raise ValueError("Truncated CAB CFDATA payload")
        payload = data[dp + 8: dp + 8 + cb_data]
        hdr_tail = data[dp + 4: dp + 8]
        if _cab_csum(payload, _cab_csum(hdr_tail, 0)) != csum:
            raise ValueError("CAB CFDATA checksum mismatch")
        if comp_type == 0:
            raw_out.extend(payload[:cb_uncomp])
        elif comp_type == 1:
            if not payload.startswith(b"CK"):
                raise ValueError("MSZIP CFDATA block missing 'CK' signature")
            raw_out.extend(zlib.decompress(payload[2:], wbits=-15)[:cb_uncomp])
        else:
            raise ValueError(f"Unsupported CAB compression type {comp_type}")
        dp += 8 + cb_data

    stream = bytes(raw_out)
    return {name: stream[off: off + sz] for name, off, sz in file_specs}
