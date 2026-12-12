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
    """Minimal MS OLE SummaryInformation Property Set stream."""
    fmtid = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
    props: List[Tuple[int, bytes]] = []

    def add_lpstr(pid: int, text: str) -> None:
        raw = text.encode("ascii", "replace") + b"\x00"
        pad = b"\x00" * ((-len(raw)) % 4)
        props.append((pid, struct.pack("<II", 30, len(raw)) + raw + pad))

    def add_i4(pid: int, val: int) -> None:
        props.append((pid, struct.pack("<Ii", 3, val)))

    arch_map = {"x64": "x64;1033", "arm64": "Arm64;1033", "x86": "Intel;1033", "intel": "Intel;1033"}
    tmpl = arch_map.get(spec.arch.lower(), "Intel;1033")

    add_i4(1, 1252)
    add_lpstr(2, "Installation Database")
    add_lpstr(3, spec.product_name)
    add_lpstr(4, spec.manufacturer)
    add_lpstr(7, tmpl)
    add_lpstr(9, f"{{{pkg_guid}}}")
    add_i4(14, 200)
    add_i4(15, 2)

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
            buf.extend(struct.pack(fmt, row[ci]))
    return bytes(buf)


# MSI column schema definitions: (col_name, col_type_flags, width)
# Type bits: 0x0D00=string, 0x0900=int, 0x2000=primary key, 0x1000=nullable
_MSI_SCHEMAS: Dict[str, List[Tuple[str, int, int]]] = {
    "Property": [("Property", 0x2D48, 2), ("Value", 0x0D00, 2)],
    "Directory": [("Directory", 0x2D48, 2), ("Directory_Parent", 0x1D48, 2), ("DefaultDir", 0x0DFF, 2)],
    "Feature": [
        ("Feature", 0x2D26, 2), ("Feature_Parent", 0x1D26, 2), ("Title", 0x1D40, 2),
        ("Description", 0x1DFF, 2), ("Display", 0x1102, 2), ("Level", 0x0102, 4),
        ("Directory_", 0x1D48, 2), ("Attributes", 0x0102, 2),
    ],
    "Component": [
        ("Component", 0x2D48, 2), ("ComponentId", 0x1D26, 2), ("Directory_", 0x0D48, 2),
        ("Attributes", 0x0102, 2), ("Condition", 0x1DFF, 2), ("KeyPath", 0x1D48, 2),
    ],
    "File": [
        ("File", 0x2D48, 2), ("Component_", 0x0D48, 2), ("FileName", 0x0DFF, 2),
        ("FileSize", 0x0104, 4), ("Version", 0x1D48, 2), ("Language", 0x1D14, 2),
        ("Attributes", 0x1102, 2), ("Sequence", 0x0102, 2),
    ],
    "Media": [
        ("DiskId", 0x2102, 2), ("LastSequence", 0x0102, 2), ("DiskPrompt", 0x1D40, 2),
        ("Cabinet", 0x1DFF, 2), ("VolumeLabel", 0x1D20, 2), ("Source", 0x1D48, 2),
    ],
    "FeatureComponents": [("Feature_", 0x2D26, 2), ("Component_", 0x2D48, 2)],
}


def build_msi(files: List[Tuple[str, bytes]], spec: MsiSpec, output_path: Optional[str] = None) -> bytes:
    """Create a valid OLE/CFB Windows Installer ``.msi`` embedding an ``MSCF`` cabinet."""
    pkg_guid = (spec.product_code or str(uuid.uuid5(uuid.NAMESPACE_URL, f"pkg:{spec.product_name}:{spec.version}"))).strip("{}").upper()
    prod_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"prod:{spec.product_name}:{spec.version}")).upper()
    upg_guid = (spec.upgrade_code or str(uuid.uuid5(uuid.NAMESPACE_URL, f"upg:{spec.product_name}"))).strip("{}").upper()

    st = _StringTable()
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

    dir_rows: List[Tuple[int, ...]] = [
        (st.intern("TARGETDIR"), 0, st.intern("SourceDir")),
        (st.intern("ProgramFilesFolder"), st.intern("TARGETDIR"), st.intern(".")),
        (st.intern("INSTALLDIR"), st.intern("ProgramFilesFolder"), st.intern(spec.install_dir_name)),
    ]
    dir_ids: Dict[str, str] = {"": "INSTALLDIR"}

    def ensure_dir_id(rel_dir: str) -> str:
        if rel_dir in dir_ids:
            return dir_ids[rel_dir]
        parent_rel = rel_dir.rsplit("/", 1)[0] if "/" in rel_dir else ""
        parent_id = ensure_dir_id(parent_rel)
        leaf = rel_dir.rsplit("/", 1)[-1]
        did = f"DIR_{len(dir_ids)}"
        dir_ids[rel_dir] = did
        dir_rows.append((st.intern(did), st.intern(parent_id), st.intern(leaf)))
        return did

    comp_rows: List[Tuple[int, ...]] = []
    feat_comp_rows: List[Tuple[int, ...]] = []
    file_rows: List[Tuple[int, ...]] = []
    comp_by_dir: Dict[str, str] = {}
    comp_attr = 256 if spec.arch.lower() == "x64" else 0

    for idx, (fname, data) in enumerate(files, 1):
        norm_p = fname.replace("\\", "/").lstrip("/")
        if "/" in norm_p:
            rel_dir, bname = norm_p.rsplit("/", 1)
        else:
            rel_dir, bname = "", norm_p
        did = ensure_dir_id(rel_dir)
        cid = comp_by_dir.get(did)
        short_id = f"F{idx}"
        if cid is None:
            cid = f"Comp_{did}"
            comp_by_dir[did] = cid
            c_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"comp:{spec.product_name}:{did}")).upper()
            comp_rows.append((st.intern(cid), st.intern(f"{{{c_guid}}}"), st.intern(did), comp_attr, 0, st.intern(short_id)))
            feat_comp_rows.append((st.intern("MainFeature"), st.intern(cid)))
        file_rows.append((st.intern(short_id), st.intern(cid), st.intern(bname), len(data), 0, 0, 512, idx))

    if not comp_rows:
        c_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"comp:{spec.product_name}:main")).upper()
        comp_rows.append((st.intern("MainComponent"), st.intern(f"{{{c_guid}}}"), st.intern("INSTALLDIR"), comp_attr, 0, 0))
        feat_comp_rows.append((st.intern("MainFeature"), st.intern("MainComponent")))
        file_rows.append((st.intern("F0"), st.intern("MainComponent"), st.intern("empty.txt"), 0, 0, 0, 512, 1))

    tables["Directory"] = ([2, 2, 2], dir_rows)
    tables["Feature"] = ([2, 2, 2, 2, 2, 4, 2, 2], [
        (st.intern("MainFeature"), 0, st.intern(spec.product_name), st.intern("Core files"), 2, 1, st.intern("INSTALLDIR"), 0),
    ])
    tables["Component"] = ([2, 2, 2, 2, 2, 2], comp_rows)
    tables["File"] = ([2, 2, 2, 4, 2, 2, 2, 2], file_rows)
    tables["Media"] = ([2, 2, 2, 2, 2, 2], [
        (1, max(1, len(files)), 0, st.intern(f"#{cab_stream_name}"), 0, 0),
    ])
    tables["FeatureComponents"] = ([2, 2], feat_comp_rows)

    col_rows: List[Tuple[int, ...]] = []
    for tname in sorted(tables):
        for cnum, (cname, ctype, _w) in enumerate(_MSI_SCHEMAS[tname], 1):
            col_rows.append((st.intern(tname), 0x8000 | cnum, st.intern(cname), 0x8000 | ctype))

    t_rows = [(st.intern(tname),) for tname in sorted(tables)]
    streams: Dict[str, bytes] = {
        "\x05SummaryInformation": _summary_info(spec, pkg_guid),
        encode_msi_name("_Tables"): _encode_table(t_rows, [2]),
        encode_msi_name("_Columns"): _encode_table(col_rows, [2, 2, 2, 2]),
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
    """Verify MSI CFB container, relational table streams, StringPool, and embedded CAB."""
    cfb = parse_cfb(msi_bytes)
    if cfb["root_clsid"] != MSI_CLSID:
        raise ValueError("CFB container is not an MSI database (CLSID mismatch)")
    streams: Dict[str, bytes] = cfb["streams"]  # type: ignore[assignment]
    decoded_names = {decode_msi_name(k): v for k, v in streams.items()}
    for req in ("!_Tables", "!_Columns", "!_StringPool", "!_StringData"):
        if req not in decoded_names:
            raise ValueError(f"MSI missing core {req} stream")
    if "\x05SummaryInformation" not in streams:
        raise ValueError("MSI missing \\x05SummaryInformation")

    cab_files: Dict[str, bytes] = {}
    for nm, data in streams.items():
        if nm.endswith(".cab"):
            cab_files.update(parse_cab(data))
    if not cab_files:
        raise ValueError("MSI contains no embedded MSCF cabinet stream")

    sp = decoded_names["!_StringPool"]
    sd = decoded_names["!_StringData"]
    strs: List[str] = []
    pos = 0
    for i in range(4, len(sp), 4):
        slen, _refs = struct.unpack_from("<HH", sp, i)
        strs.append(sd[pos: pos + slen].decode("utf-8", "replace"))
        pos += slen

    def str_by_id(sid: int) -> str:
        return strs[sid - 1] if 1 <= sid <= len(strs) else ""

    props: Dict[str, str] = {}
    if "!Property" in decoded_names:
        praw = decoded_names["!Property"]
        nrows = len(praw) // 4
        for r in range(nrows):
            k_id = struct.unpack_from("<H", praw, r * 2)[0]
            v_id = struct.unpack_from("<H", praw, nrows * 2 + r * 2)[0]
            props[str_by_id(k_id)] = str_by_id(v_id)

    tables_list = [nm[1:] for nm in decoded_names if nm.startswith("!") and not nm.startswith("!_")]
    return {
        "tables": sorted(tables_list),
        "properties": props,
        "strings": strs,
        "cab_entries": len(cab_files),
    }
