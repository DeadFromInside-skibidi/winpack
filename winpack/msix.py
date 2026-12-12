"""
winpack.msix — Pure-Python Windows .msix App Package Builder & Verifier
======================================================================
Builds Open Packaging Conventions ``.msix`` archives with ``AppxManifest.xml``,
``[Content_Types].xml``, auto-generated ``Assets/StoreLogo.png`` if absent,
and per-64-KiB-block sync-flushed deflate streams matching ``AppxBlockMap.xml``.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Dict, List, Optional, Tuple
from xml.sax.saxutils import escape, quoteattr

BLOCK_SIZE = 65536


def _minimal_png(width: int = 64, height: int = 64, rgba: Tuple[int, int, int, int] = (0, 120, 212, 255)) -> bytes:
    """Create a valid RGBA PNG in pure Python stdlib for default StoreLogo.png."""
    r, g, b, a = rgba
    row = b"\x00" + bytes([r, g, b, a]) * width
    raw = row * height

    def chunk(ctype: bytes, data: bytes) -> bytes:
        body = ctype + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def _deflate_blockmap_chunks(data: bytes) -> Tuple[bytes, List[Tuple[str, int]]]:
    """Compress *data* as one RFC 1951 stream with Z_SYNC_FLUSH per 64 KiB block."""
    co = zlib.compressobj(level=6, wbits=-15)
    comp_parts: List[bytes] = []
    blocks: List[Tuple[str, int]] = []
    pos = 0
    while True:
        blk = data[pos: pos + BLOCK_SIZE]
        pos += len(blk)
        is_last = pos >= len(data)
        flush_mode = zlib.Z_FINISH if is_last else zlib.Z_SYNC_FLUSH
        comp = co.compress(blk) + co.flush(flush_mode)
        comp_parts.append(comp)
        h = base64.b64encode(hashlib.sha256(blk).digest()).decode("ascii")
        blocks.append((h, len(comp)))
        if is_last:
            break
    return b"".join(comp_parts), blocks


def _build_deterministic_zip(entries: List[Tuple[str, bytes, bytes]]) -> bytes:
    """Write a standard ZIP archive from ``[(name, raw_bytes, deflated_bytes), ...]``."""
    # Fixed DOS timestamp: 2024-01-01 00:00:00 -> time=0, date=((2024-1980)<<9)|(1<<5)|1 = 0x5821
    dos_time, dos_date = 0x0000, 0x5821
    body = bytearray()
    cdir = bytearray()
    for name, raw, comp in entries:
        nb = name.encode("utf-8")
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        lfh_off = len(body)
        # Local file header (30 bytes + len(nb), UTF-8 flag 0x0800)
        body.extend(struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0x0800, 8, dos_time, dos_date, crc, len(comp), len(raw), len(nb), 0,
        ))
        body.extend(nb)
        body.extend(comp)

        cdir.extend(struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0x0800, 8, dos_time, dos_date, crc, len(comp), len(raw),
            len(nb), 0, 0, 0, 0, 0, lfh_off,
        ))
        cdir.extend(nb)

    cdir_off = len(body)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50, 0, 0, len(entries), len(entries), len(cdir), cdir_off, 0,
    )
    return bytes(body) + bytes(cdir) + eocd


def build_msix(
    files: List[Tuple[str, bytes]],
    *,
    identity_name: str,
    publisher: str = "CN=Developer",
    version: str = "1.0.0.0",
    arch: str = "x64",
    display_name: str = "MyApp",
    executable: str = "MyApp.exe",
    logo_path: str = "Assets/StoreLogo.png",
    output_path: Optional[str] = None,
) -> bytes:
    """Create a Windows ``.msix`` archive with spec-exact ``AppxBlockMap.xml``."""
    norm_map: Dict[str, bytes] = {}
    for p, d in files:
        np = p.replace("\\", "/").lstrip("/")
        if np:
            norm_map[np] = d

    exec_norm = executable.replace("\\", "/").lstrip("/")
    if exec_norm not in norm_map:
        raise ValueError(f"MSIX executable {exec_norm!r} not found in packaged files")

    logo_norm = logo_path.replace("\\", "/").lstrip("/")
    if logo_norm and logo_norm not in norm_map:
        norm_map[logo_norm] = _minimal_png()

    norm_files = sorted(norm_map.items())

    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"\n'
        '         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">\n'
        f'  <Identity Name={quoteattr(identity_name)} Publisher={quoteattr(publisher)} Version={quoteattr(version)} ProcessorArchitecture={quoteattr(arch)} />\n'
        '  <Properties>\n'
        f'    <DisplayName>{escape(display_name)}</DisplayName>\n'
        f'    <PublisherDisplayName>{escape(publisher)}</PublisherDisplayName>\n'
        f'    <Logo>{escape(logo_norm)}</Logo>\n'
        '  </Properties>\n'
        '  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0" /></Dependencies>\n'
        '  <Resources><Resource Language="en-us" /></Resources>\n'
        '  <Applications>\n'
        f'    <Application Id="App" Executable={quoteattr(exec_norm)} EntryPoint="Windows.FullTrustApplication">\n'
        f'      <uap:VisualElements DisplayName={quoteattr(display_name)} Description={quoteattr(display_name)} BackgroundColor="transparent" Square150x150Logo={quoteattr(logo_norm)} Square44x44Logo={quoteattr(logo_norm)} />\n'
        '    </Application>\n'
        '  </Applications>\n'
        '</Package>\n'
    ).encode("utf-8")

    bm_entries: List[Tuple[str, bytes]] = norm_files + [("AppxManifest.xml", manifest_xml)]
    zip_entries: List[Tuple[str, bytes, bytes]] = []

    bm_lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="no"?>',
        '<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">',
    ]
    for path, data in bm_entries:
        comp_stream, blocks = _deflate_blockmap_chunks(data)
        zip_entries.append((path, data, comp_stream))
        lfh_size = 30 + len(path.encode("utf-8"))
        bm_lines.append(f'  <File Name={quoteattr(path)} Size="{len(data)}" LfhSize="{lfh_size}">')
        for h, comp_sz in blocks:
            bm_lines.append(f'    <Block Hash="{h}" Size="{comp_sz}" />')
        bm_lines.append("  </File>")
    bm_lines.append("</BlockMap>")
    blockmap_xml = ("\n".join(bm_lines) + "\n").encode("utf-8")

    exts = sorted({p.rsplit(".", 1)[-1].lower() for p, _ in norm_files if "." in p} | {"xml", "exe", "png"})
    ct_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    ]
    for ext in exts:
        if ext == "xml" or not ext:
            continue
        ctype = "image/png" if ext == "png" else "application/octet-stream"
        ct_lines.append(f'  <Default Extension={quoteattr(ext)} ContentType="{ctype}" />')
    ct_lines.extend([
        '  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" />',
        '  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" />',
        "</Types>",
    ])
    ct_xml = ("\n".join(ct_lines) + "\n").encode("utf-8")

    for meta_name, meta_raw in (("AppxBlockMap.xml", blockmap_xml), ("[Content_Types].xml", ct_xml)):
        comp_m, _ = _deflate_blockmap_chunks(meta_raw)
        zip_entries.append((meta_name, meta_raw, comp_m))

    msix_bytes = _build_deterministic_zip(zip_entries)
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(msix_bytes)
    return msix_bytes


def verify_msix(msix_bytes: bytes) -> Dict[str, object]:
    """Verify MSIX manifest, ZIP CRCs, compressed block sizes, and 64 KiB SHA-256 digests."""
    with zipfile.ZipFile(io.BytesIO(msix_bytes), "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"ZIP CRC error in MSIX entry {bad!r}")
        names = set(zf.namelist())
        for req in ("AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml"):
            if req not in names:
                raise ValueError(f"MSIX missing required {req}")
        man_el = ET.fromstring(zf.read("AppxManifest.xml"))
        bm_el = ET.fromstring(zf.read("AppxBlockMap.xml"))
        ns = {"bm": "http://schemas.microsoft.com/appx/2010/blockmap"}
        ns_appx = {"a": "http://schemas.microsoft.com/appx/manifest/foundation/windows10"}

        for app_el in man_el.findall(".//a:Application", ns_appx):
            exe = app_el.attrib.get("Executable", "").replace("\\", "/").lstrip("/")
            if exe and exe not in names:
                raise ValueError(f"AppxManifest Executable {exe!r} missing from archive")

        verified_files = 0
        file_list: Dict[str, int] = {}
        for f_el in bm_el.findall("bm:File", ns):
            fname = f_el.attrib["Name"].replace("\\", "/").lstrip("/")
            if fname not in names:
                raise ValueError(f"AppxBlockMap references missing file {fname!r}")
            zi = zf.getinfo(fname)
            raw = zf.read(fname)
            if len(raw) != int(f_el.attrib["Size"]):
                raise ValueError(f"Size mismatch for {fname!r}")

            blocks = f_el.findall("bm:Block", ns)
            if zi.compress_type == zipfile.ZIP_DEFLATED and "LfhSize" in f_el.attrib:
                comp_sum = sum(int(b.attrib["Size"]) for b in blocks if "Size" in b.attrib)
                if comp_sum and comp_sum != zi.compress_size:
                    raise ValueError(
                        f"Compressed block sum ({comp_sum}) != ZIP compress_size ({zi.compress_size}) for {fname!r}"
                    )

            pos = 0
            for b_el in blocks:
                chunk = raw[pos: pos + BLOCK_SIZE]
                got_h = base64.b64encode(hashlib.sha256(chunk).digest()).decode("ascii")
                if got_h != b_el.attrib["Hash"]:
                    raise ValueError(f"SHA-256 block hash mismatch in {fname!r} at offset {pos}")
                pos += len(chunk)
            if pos != len(raw):
                raise ValueError(f"BlockMap hashes cover {pos} B instead of {len(raw)} B for {fname!r}")
            verified_files += 1
            file_list[fname] = len(raw)

        id_el = man_el.find("{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Identity")
        ident = dict(id_el.attrib) if id_el is not None else {}
        return {"identity": ident, "verified_files": verified_files, "files": file_list}
