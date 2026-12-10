"""
winpack.msix — Pure-Python Windows .msix App Package Builder & Verifier
======================================================================
Builds Open Packaging Conventions ``.msix`` archives with ``AppxManifest.xml``,
``[Content_Types].xml``, and SHA-256 64 KiB block-verified ``AppxBlockMap.xml``.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import xml.etree.ElementTree as ET
import zipfile
from typing import Dict, List, Optional, Tuple

BLOCK_SIZE = 65536


def build_msix(
    files: List[Tuple[str, bytes]],
    *,
    identity_name: str,
    publisher: str = "CN=DeadFromInside",
    version: str = "1.0.0.0",
    arch: str = "x64",
    display_name: str = "MyApp",
    executable: str = "MyApp.exe",
    output_path: Optional[str] = None,
) -> bytes:
    """Create a Windows ``.msix`` archive with 64 KiB SHA-256 ``AppxBlockMap.xml``."""
    norm_files = sorted((p.replace("\\", "/").lstrip("/"), d) for p, d in files)

    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"\n'
        '         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">\n'
        f'  <Identity Name="{identity_name}" Publisher="{publisher}" Version="{version}" ProcessorArchitecture="{arch}" />\n'
        '  <Properties>\n'
        f'    <DisplayName>{display_name}</DisplayName>\n'
        f'    <PublisherDisplayName>{publisher}</PublisherDisplayName>\n'
        '    <Logo>Assets/StoreLogo.png</Logo>\n'
        '  </Properties>\n'
        '  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0" /></Dependencies>\n'
        '  <Resources><Resource Language="en-us" /></Resources>\n'
        '  <Applications>\n'
        f'    <Application Id="App" Executable="{executable}" EntryPoint="Windows.FullTrustApplication">\n'
        f'      <uap:VisualElements DisplayName="{display_name}" Description="{display_name}" BackgroundColor="transparent" Square150x150Logo="Assets/StoreLogo.png" Square44x44Logo="Assets/StoreLogo.png" />\n'
        '    </Application>\n'
        '  </Applications>\n'
        '</Package>\n'
    ).encode("utf-8")

    # Compute AppxBlockMap over payload files + AppxManifest.xml
    bm_entries: List[Tuple[str, bytes]] = norm_files + [("AppxManifest.xml", manifest_xml)]

    bm_lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="no"?>',
        '<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">',
    ]
    for path, data in bm_entries:
        bm_lines.append(f'  <File Name="{path}" Size="{len(data)}" LfhSize="{30 + len(path.encode("utf-8"))}">')
        pos = 0
        while pos < len(data) or pos == 0:
            blk = data[pos: pos + BLOCK_SIZE]
            h = base64.b64encode(hashlib.sha256(blk).digest()).decode("ascii")
            bm_lines.append(f'    <Block Hash="{h}" Size="{len(blk)}" />')
            pos += len(blk)
            if pos >= len(data):
                break
        bm_lines.append("  </File>")
    bm_lines.append("</BlockMap>")
    blockmap_xml = ("\n".join(bm_lines) + "\n").encode("utf-8")

    exts = sorted({p.rsplit(".", 1)[-1].lower() for p, _ in norm_files if "." in p} | {"xml", "exe", "png"})
    ct_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    ]
    for ext in exts:
        if ext == "xml":
            continue
        ct_lines.append(f'  <Default Extension="{ext}" ContentType="application/octet-stream" />')
    ct_lines.extend([
        '  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" />',
        '  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" />',
        "</Types>",
    ])
    ct_xml = ("\n".join(ct_lines) + "\n").encode("utf-8")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, raw in norm_files:
            zi = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            zf.writestr(zi, raw)
        for name, raw in [("AppxManifest.xml", manifest_xml), ("AppxBlockMap.xml", blockmap_xml), ("[Content_Types].xml", ct_xml)]:
            zi = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            zf.writestr(zi, raw)

    msix_bytes = zbuf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)) or ".", exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(msix_bytes)
    return msix_bytes


def verify_msix(msix_bytes: bytes) -> Dict[str, object]:
    with zipfile.ZipFile(io.BytesIO(msix_bytes), "r") as zf:
        names = set(zf.namelist())
        for req in ("AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml"):
            if req not in names:
                raise ValueError(f"MSIX missing required {req}")
        man_el = ET.fromstring(zf.read("AppxManifest.xml"))
        bm_el = ET.fromstring(zf.read("AppxBlockMap.xml"))
        ns = {"bm": "http://schemas.microsoft.com/appx/2010/blockmap"}
        verified_files = 0
        for f_el in bm_el.findall("bm:File", ns):
            fname = f_el.attrib["Name"].replace("\\", "/").lstrip("/")
            if fname not in names:
                raise ValueError(f"AppxBlockMap references missing file {fname!r}")
            raw = zf.read(fname)
            if len(raw) != int(f_el.attrib["Size"]):
                raise ValueError(f"Size mismatch for {fname!r}")
            pos = 0
            for b_el in f_el.findall("bm:Block", ns):
                bsz = int(b_el.attrib.get("Size", BLOCK_SIZE))
                chunk = raw[pos: pos + bsz]
                got_h = base64.b64encode(hashlib.sha256(chunk).digest()).decode("ascii")
                if got_h != b_el.attrib["Hash"]:
                    raise ValueError(f"SHA-256 block hash mismatch in {fname!r} at offset {pos}")
                pos += bsz
            verified_files += 1
        id_el = man_el.find("{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Identity")
        ident = dict(id_el.attrib) if id_el is not None else {}
        return {"identity": ident, "verified_files": verified_files}
