"""
winpack.cfb — Microsoft OLE Compound File Binary (CFB v3) Writer & Reader
=========================================================================
Implements the MS-CFB 512-byte sector container format used by Windows
Installer (``.msi``) databases (Header, FAT sectors, DIFAT, MiniFAT, and
UTF-16LE directory entries).
"""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_CUTOFF = 4096

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD


def _cfb_name_key(name: str) -> Tuple[int, str]:
    # CFB compares length first, then uppercase UTF-16 code units
    return (len(name), name.upper())


def _dir_entry(
    name: str,
    obj_type: int,  # 5=root, 2=stream, 1=storage, 0=unused
    color: int = 1,
    left: int = 0xFFFFFFFF,
    right: int = 0xFFFFFFFF,
    child: int = 0xFFFFFFFF,
    clsid: bytes = b"\x00" * 16,
    start_sec: int = ENDOFCHAIN,
    size: int = 0,
) -> bytes:
    buf = bytearray(128)
    if obj_type != 0 and name:
        enc = name.encode("utf-16le") + b"\x00\x00"
        if len(enc) > 64:
            raise ValueError(f"CFB entry name too long: {name!r}")
        buf[:len(enc)] = enc
        nb = len(enc)
    else:
        nb = 0
    struct.pack_into(
        "<HBBIII16sIQQIQ",
        buf,
        64,
        nb, obj_type, color, left, right, child, clsid, 0, 0, 0, start_sec, size,
    )
    return bytes(buf)


def build_cfb(streams: Dict[str, bytes], root_clsid: bytes = b"\x00" * 16) -> bytes:
    """Create a valid OLE Compound File Binary v3 containing *streams*."""
    # Separate regular (>=4096B) vs mini (<4096B) streams; allocate all non-empty streams cleanly
    sorted_names = sorted(streams.keys(), key=_cfb_name_key)

    fat: List[int] = []
    sectors: List[bytes] = []

    def alloc_sectors(payload: bytes) -> Tuple[int, int]:
        if not payload:
            return ENDOFCHAIN, 0
        start = len(sectors)
        n = (len(payload) + SECTOR_SIZE - 1) // SECTOR_SIZE
        padded = payload.ljust(n * SECTOR_SIZE, b"\x00")
        for i in range(n):
            sec_id = len(sectors)
            sectors.append(padded[i * SECTOR_SIZE: (i + 1) * SECTOR_SIZE])
            fat.append((sec_id + 1) if i + 1 < n else ENDOFCHAIN)
        return start, len(payload)

    # Mini stream container + MiniFAT for small streams (< 4096 B)
    mini_buf = bytearray()
    mini_fat: List[int] = []
    stream_locs: Dict[str, Tuple[int, int]] = {}

    for name in sorted_names:
        data = streams[name]
        if 0 < len(data) < MINI_CUTOFF:
            ms_start = len(mini_fat)
            nmini = (len(data) + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
            padded = data.ljust(nmini * MINI_SECTOR_SIZE, b"\x00")
            mini_buf.extend(padded)
            for i in range(nmini):
                idx = len(mini_fat)
                mini_fat.append((idx + 1) if i + 1 < nmini else ENDOFCHAIN)
            stream_locs[name] = (ms_start, len(data))
        else:
            stream_locs[name] = alloc_sectors(data)

    mini_container_start, mini_container_size = alloc_sectors(bytes(mini_buf))
    if mini_fat:
        while len(mini_fat) % 128 != 0:
            mini_fat.append(FREESECT)
        minifat_raw = struct.pack(f"<{len(mini_fat)}I", *mini_fat)
        minifat_start, _ = alloc_sectors(minifat_raw)
        minifat_sec_cnt = (len(minifat_raw) + SECTOR_SIZE - 1) // SECTOR_SIZE
    else:
        minifat_start, minifat_sec_cnt = ENDOFCHAIN, 0

    # Directory entries: balanced BST over sorted_names!
    dir_entries: List[bytes] = [b""] * (1 + len(sorted_names))

    def build_bst(lo: int, hi: int, black: int) -> int:
        if lo > hi:
            return 0xFFFFFFFF
        mid = (lo + hi) // 2
        did = 1 + mid
        left = build_bst(lo, mid - 1, 1 - black)
        right = build_bst(mid + 1, hi, 1 - black)
        nm = sorted_names[mid]
        st, sz = stream_locs[nm]
        dir_entries[did] = _dir_entry(nm, 2, color=black, left=left, right=right, start_sec=st, size=sz)
        return did

    root_child = build_bst(0, len(sorted_names) - 1, 0)
    dir_entries[0] = _dir_entry("Root Entry", 5, color=1, child=root_child, clsid=root_clsid, start_sec=mini_container_start, size=mini_container_size)
    while len(dir_entries) % 4 != 0:
        dir_entries.append(_dir_entry("", 0))
    dir_start, _ = alloc_sectors(b"".join(dir_entries))

    # Allocate FAT sectors themselves inside `sectors` & mark as FATSECT
    # Up to 109 FAT sectors fit directly in CFB header DIFAT
    fat_sec_count = max(1, (len(fat) + 127) // 128)
    while True:
        need = (len(fat) + fat_sec_count + 127) // 128
        if need == fat_sec_count:
            break
        fat_sec_count = need
    if fat_sec_count > 109:
        raise ValueError("Payload exceeds single-header DIFAT limit (109 FAT sectors)")

    fat_sec_ids: List[int] = []
    for _ in range(fat_sec_count):
        fat_sec_ids.append(len(sectors))
        fat.append(FATSECT)
        sectors.append(b"\x00" * SECTOR_SIZE)
    while len(fat) % 128 != 0:
        fat.append(FREESECT)

    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    for i, sid in enumerate(fat_sec_ids):
        sectors[sid] = fat_bytes[i * SECTOR_SIZE: (i + 1) * SECTOR_SIZE]

    difat = (fat_sec_ids + [FREESECT] * 109)[:109]
    hdr = struct.pack(
        "<8s16sHHHHH6sIIIIIIIII109I",
        CFB_MAGIC, b"\x00" * 16, 0x003E, 0x0003, 0xFFFE, 9, 6, b"\x00" * 6,
        0, fat_sec_count, dir_start, 0, MINI_CUTOFF, minifat_start, minifat_sec_cnt, ENDOFCHAIN, 0,
        *difat,
    )
    assert len(hdr) == 512
    return hdr + b"".join(sectors)


def parse_cfb(data: bytes) -> Dict[str, object]:
    if len(data) < 1024 or data[:8] != CFB_MAGIC:
        raise ValueError("Invalid CFB header")
    hdr = struct.unpack_from("<8s16sHHHHH6sIIIIIIIII109I", data, 0)
    num_fat, dir_start, mini_cut, minifat_start = hdr[9], hdr[10], hdr[12], hdr[13]
    difat = [x for x in hdr[17:126] if x != FREESECT]

    def get_sec(sid: int) -> bytes:
        off = 512 + sid * SECTOR_SIZE
        return data[off: off + SECTOR_SIZE]

    fat: List[int] = []
    for sid in difat[:num_fat]:
        fat.extend(struct.unpack("<128I", get_sec(sid)))

    def read_chain(start: int, limit: int | None = None) -> bytes:
        out = bytearray()
        cur = start
        seen = set()
        while cur not in (ENDOFCHAIN, FREESECT) and cur not in seen and cur < len(fat):
            seen.add(cur)
            out.extend(get_sec(cur))
            cur = fat[cur]
        return bytes(out[:limit]) if limit is not None else bytes(out)

    minifat: List[int] = []
    if minifat_start not in (ENDOFCHAIN, FREESECT):
        mf_raw = read_chain(minifat_start)
        minifat = list(struct.unpack(f"<{len(mf_raw) // 4}I", mf_raw))

    dir_raw = read_chain(dir_start)
    entries = []
    mini_stream = b""
    root_clsid = b""
    for i in range(0, len(dir_raw), 128):
        chunk = dir_raw[i: i + 128]
        nb, otype, _col, _l, _r, _ch, clsid, _sf, _ct, _mt, ssec, sz = struct.unpack_from("<HBBIII16sIQQIQ", chunk, 64)
        if otype == 0:
            continue
        name = chunk[: max(0, nb - 2)].decode("utf-16le", "replace")
        if otype == 5:
            root_clsid = clsid
            mini_stream = read_chain(ssec, sz) if ssec != ENDOFCHAIN else b""
        elif otype == 2:
            entries.append((name, ssec, sz))

    streams: Dict[str, bytes] = {}
    for nm, ssec, sz in entries:
        if sz == 0 or ssec == ENDOFCHAIN:
            streams[nm] = b""
        elif sz < mini_cut:
            buf = bytearray()
            cur = ssec
            seen = set()
            while cur not in (ENDOFCHAIN, FREESECT) and cur not in seen and cur < len(minifat):
                seen.add(cur)
                buf.extend(mini_stream[cur * MINI_SECTOR_SIZE: (cur + 1) * MINI_SECTOR_SIZE])
                cur = minifat[cur]
            streams[nm] = bytes(buf[:sz])
        else:
            streams[nm] = read_chain(ssec, sz)

    return {"root_clsid": root_clsid, "streams": streams}
