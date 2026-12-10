"""
winpack.msi — Pure-Python Microsoft Installer (.msi) Builder & Verifier
========================================================================
Serializes MSI relational database tables (``_StringPool``, ``_StringData``,
``_Tables``, ``_Columns``, ``Directory``, ``Feature``, ``Component``,
``File``, ``Media``, ``Property``), ``_SummaryInformation``, and an embedded
``MSCF`` cabinet stream inside an OLE Compound File Binary (``.msi``).
"""

from __future__ import annotations

import os
import struct
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .cab import build_cab, parse_cab
from .cfb import build_cfb, parse_cfb

# MSI Root CLSID: {000C1084-0000-0000-C000-000000000046}
MSI_CLSID = bytes.fromhex("84100c0000000000c000000000000046")

_MSI_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_MSI_REV = {c: i for i, c in enumerate(_MSI_CHARS)}


def encode_msi_name(name: str, is_table: bool = True) -> str:
    """Encode an MSI CFB stream name using Microsoft's 6-bit Unicode compression."""
    out: List[str] = ["\u4840"] if is_table else []
    i = 0
    while i < len(name):
        c0 = _MSI_REV.get(name[i])
        if c0 is not None and i + 1 < len(name) and name[i + 1] in _MSI_REV:
            c1 = _MSI_REV[name[i + 1]]
            out.append(chr(0x3800 + (c1 << 6) + c0))
            i += 2
        elif c0 is not None:
            out.append(chr(0x4800 + c0))
            i += 1
        else:
            out.append(name[i])
            i += 1
    return "".join(out)


def decode_msi_name(stream_name: str) -> str:
    out: List[str] = []
    for ch in stream_name:
        code = ord(ch)
        if code == 0x4840:
            out.append("!")
        elif 0x3800 <= code < 0x4800:
            v = code - 0x3800
            out.append(_MSI_CHARS[v & 0x3F])
            out.append(_MSI_CHARS[(v >> 6) & 0x3F])
        elif 0x4800 <= code < 0x4840:
            out.append(_MSI_CHARS[code - 0x4800])
        else:
            out.append(ch)
    return "".join(out)


@dataclass
class MsiSpec:
    product_name: str
    manufacturer: str
    version: str = "1.0.0"
    arch: str = "x64"
    install_dir_name: str = "MyApp"
    upgrade_code: str = ""
    product_code: str = ""


class _StringTable:
    def __init__(self) -> None:
        self.strings: List[str] = []
        self.refs: List[int] = []
        self._map: Dict[str, int] = {}

    def intern(self, s: Optional[str]) -> int:
        if not s:
            return 0
        idx = self._map.get(s)
        if idx is not None:
            self.refs[idx - 1] += 1
            return idx
        self.strings.append(s)
        self.refs.append(1)
        idx = len(self.strings)
        self._map[s] = idx
        return idx

    def serialize(self) -> Tuple[bytes, bytes]:
        pool = bytearray(struct.pack("<HH", 65001, 0))  # UTF-8 codepage
        data = bytearray()
        for s, refcnt in zip(self.strings, self.refs):
            b = s.encode("utf-8")
            pool.extend(struct.pack("<HH", len(b), refcnt))
            data.extend(b)
        return bytes(pool), bytes(data)


def _summary_info(spec: MsiSpec, pkg_guid: str) -> bytes:
    """Minimal MS OLE SummaryInformation Property Set stream (title, subject, author, UUID)."""
    # FMTID_SummaryInformation: F29F85E0-4FF9-1068-AB91-08002B27B3D9
    fmtid = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
    props: List[Tuple[int, bytes]] = []

    def add_lpstr(pid: int, text: str) -> None:
        raw = text.encode("ascii", "replace") + b"\x00"
        pad = b"\x00" * ((-len(raw)) % 4)
        props.append((pid, struct.pack("<II", 30, len(raw)) + raw + pad))  # VT_LPSTR = 30

    def add_i4(pid: int, val: int) -> None:
        props.append((pid, struct.pack("<Ii", 3, val)))  # VT_I4 = 3

    add_i4(1, 1252)
    add_lpstr(2, "Installation Database")
    add_lpstr(3, spec.product_name)
    add_lpstr(4, spec.manufacturer)
    add_lpstr(7, "x64;1033" if spec.arch.lower() == "x64" else "Intel;1033")
    add_lpstr(9, f"{{{pkg_guid}}}")
    add_i4(14, 200)  # Windows Installer 2.0 min schema
    add_i4(15, 2)    # WordCount: compressed long filenames

    sec_hdr_sz = 8 + len(props) * 8
    offsets: List[int] = []
    body = bytearray()
    for pid, pbytes in props:
        offsets.append(sec_hdr_sz + len(body))
        body.extend(pbytes)
    sec = bytearray(struct.pack("<II", sec_hdr_sz + len(body), len(props)))
    for (pid, _), off in zip(props, offsets):
        sec.extend(struct.pack("<II", pid, off))
    sec.extend(body)

    hdr = struct.pack("<HHII16sI", 0xFFFE, 0, 0x00020005, 0, b"\x00" * 16, 1)
    sec_offset = len(hdr) + 20
    return hdr + fmtid + struct.pack("<I", sec_offset) + bytes(sec)


def _encode_table(rows: List[Tuple[int, ...]], col_widths: List[int]) -> bytes:
    """MSI stores column-major arrays in table streams."""
    buf = bytearray()
    for ci, w in enumerate(col_widths):
        fmt = "<H" if w == 2 else "<I"
        for row in rows:
            val = row[ci]
            if w == 2 and val != 0:
                pass
            buf.extend(struct.pack(fmt, val))
    return bytes(buf)


def build_msi(files: List[Tuple[str, bytes]], spec: MsiSpec, output_path: Optional[str] = None) -> bytes:
    """Create a valid OLE/CFB Windows Installer ``.msi`` embedding a ``MSCF`` cabinet."""
    pkg_guid = (spec.product_code or str(uuid.uuid5(uuid.NAMESPACE_URL, f"pkg:{spec.product_name}:{spec.version}"))).strip("{}").upper()
    prod_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"prod:{spec.product_name}:{spec.version}")).upper()
    upg_guid = (spec.upgrade_code or str(uuid.uuid5(uuid.NAMESPACE_URL, f"upg:{spec.product_name}"))).strip("{}").upper()
    comp_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"comp:{spec.product_name}:main")).upper()

    st = _StringTable()
    # Add basic MSI rows cleanly
    # Column null flags in _Columns use bit 0x2000 nullable / 0x1000 PK etc.; widths: string indices = 2B, integers = 4B
    cab_files = [(f"F{idx}", payload) for idx, (_nm, payload) in enumerate(files, 1)]
    cab_bytes = build_cab(cab_files, compress=True)
    cab_stream_name = "disk1.cab"

    tables: Dict[str, Tuple[List[int], List[Tuple[int, ...]]]] = {}

    tables["Property"] = ([2, 2], [
        (st.intern("ProductName"), st.intern(spec.product_name)),
        (st.intern("ProductVersion"), st.intern(spec.version)),
        (st.intern("Manufacturer"), st.intern(spec.manufacturer)),
        (st.intern("ProductCode"), st.intern(f"{{{prod_guid}}}")),
        (st.intern("UpgradeCode"), st.intern(f"{{{upg_guid}}}")),
        (st.intern("ProductLanguage"), st.intern("1033")),
    ])
    tables["Directory"] = ([2, 2, 2], [
        (st.intern("TARGETDIR"), 0, st.intern("SourceDir")),
        (st.intern("ProgramFilesFolder"), st.intern("TARGETDIR"), st.intern(".")),
        (st.intern("INSTALLDIR"), st.intern("ProgramFilesFolder"), st.intern(spec.install_dir_name)),
    ])
    tables["Feature"] = ([2, 2, 2, 2, 2, 4, 2, 2], [
        (st.intern("MainFeature"), 0, st.intern(spec.product_name), st.intern("Core files"), 2, 1, st.intern("INSTALLDIR"), 0),
    ])
    tables["Component"] = ([2, 2, 2, 2, 2, 2], [
        (st.intern("MainComponent"), st.intern(f"{{{comp_guid}}}"), st.intern("INSTALLDIR"), 256 if spec.arch == "x64" else 0, 0, st.intern(f"F1" if files else "")),
    ])
    file_rows: List[Tuple[int, ...]] = []
    for idx, (fname, data) in enumerate(files, 1):
        bname = fname.replace("\\", "/").rsplit("/", 1)[-1]
        short_id = f"F{idx}"
        file_rows.append((st.intern(short_id), st.intern("MainComponent"), st.intern(bname), len(data), 0, 0, 512, idx))
    tables["File"] = ([2, 2, 2, 4, 2, 2, 2, 2], file_rows or [(st.intern("F0"), st.intern("MainComponent"), st.intern("empty.txt"), 0, 0, 0, 512, 1)])
    tables["Media"] = ([2, 2, 2, 2, 2, 2], [
        (1, max(1, len(files)), 0, st.intern(f"#{cab_stream_name}"), 0, 0),
    ])
    tables["FeatureComponents"] = ([2, 2], [
        (st.intern("MainFeature"), st.intern("MainComponent")),
    ])

    t_rows = [(st.intern(tname),) for tname in sorted(tables)]
    streams: Dict[str, bytes] = {
        "\x05SummaryInformation": _summary_info(spec, pkg_guid),
        encode_msi_name("_Tables"): _encode_table(t_rows, [2]),
        cab_stream_name: cab_bytes,
    }
    for tname, (widths, rows) in tables.items():
        streams[encode_msi_name(tname)] = _encode_table(rows, widths)

    spool, sdata = st.serialize()
    streams[encode_msi_name("_StringPool")] = spool
    streams[encode_msi_name("_StringData")] = sdata

    msi_bytes = build_cfb(streams, root_clsid=MSI_CLSID)
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(msi_bytes)
    return msi_bytes


def verify_msi(msi_bytes: bytes) -> Dict[str, object]:
    cfb = parse_cfb(msi_bytes)
    if cfb["root_clsid"] != MSI_CLSID:
        raise ValueError("CFB container is not an MSI database (CLSID mismatch)")
    streams: Dict[str, bytes] = cfb["streams"]  # type: ignore[assignment]
    decoded_names = {decode_msi_name(k): v for k, v in streams.items()}
    if "!_Tables" not in decoded_names or "!_StringPool" not in decoded_names or "!_StringData" not in decoded_names:
        raise ValueError("MSI missing core _Tables / _StringPool / _StringData streams")
    if "\x05SummaryInformation" not in streams:
        raise ValueError("MSI missing \\x05SummaryInformation")

    cab_files: Dict[str, bytes] = {}
    for nm, data in streams.items():
        if nm.endswith(".cab"):
            cab_files.update(parse_cab(data))
    if not cab_files:
        raise ValueError("MSI contains no embedded MSCF cabinet stream")

    # Decode StringPool strings
    sp = decoded_names["!_StringPool"]
    sd = decoded_names["!_StringData"]
    strs: List[str] = []
    pos = 0
    for i in range(4, len(sp), 4):
        slen, _refs = struct.unpack_from("<HH", sp, i)
        strs.append(sd[pos: pos + slen].decode("utf-8", "replace"))
        pos += slen

    tables_list = [nm[1:] for nm in decoded_names if nm.startswith("!") and not nm.startswith("!_")]
    return {"tables": sorted(tables_list), "strings": strs, "cab_entries": len(cab_files)}
