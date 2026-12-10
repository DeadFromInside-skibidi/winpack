"""Offline tests for winpack (.msix, OLE/CFB .msi, MSCF CAB, PE Authenticode)."""

from __future__ import annotations

import struct
import unittest

from winpack.authenticode import attach_win_certificate, compute_authenticode_digest, inspect_win_certificate
from winpack.cab import build_cab, parse_cab
from winpack.cfb import build_cfb, parse_cfb
from winpack.msi import MsiSpec, build_msi, verify_msi
from winpack.msix import build_msix, verify_msix


def _tiny_pe64() -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    opt = 0x80 + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 64, 0x12345678)  # CheckSum field (skipped by Authenticode)
    return bytes(buf)


class TestWinPack(unittest.TestCase):
    def test_cab_and_cfb_roundtrips(self):
        files = [("readme.txt", b"hello cab\n"), ("app.exe", b"A" * 40000)]
        cab = build_cab(files, compress=True)
        parsed = parse_cab(cab)
        self.assertEqual(parsed, dict(files))

        streams = {"SmallMini": b"hi", "BigStream": b"Z" * 5000}
        cfb = build_cfb(streams)
        cinfo = parse_cfb(cfb)
        self.assertEqual(cinfo["streams"], streams)

    def test_msi_and_msix_roundtrips(self):
        payload = [("App.exe", b"MZ" + b"\x00" * 100), ("Assets/StoreLogo.png", b"\x89PNG\r\n\x1a\n")]
        msi = build_msi(payload, MsiSpec(product_name="DemoApp", manufacturer="DeadFromInside", version="1.2.3"))
        minfo = verify_msi(msi)
        self.assertIn("Property", minfo["tables"])
        self.assertIn("DemoApp", minfo["strings"])
        self.assertEqual(minfo["cab_entries"], 2)

        msix = build_msix(payload, identity_name="com.example.DemoApp", display_name="DemoApp", executable="App.exe")
        xinfo = verify_msix(msix)
        self.assertEqual(xinfo["identity"]["Name"], "com.example.DemoApp")
        self.assertEqual(xinfo["verified_files"], 3)  # 2 payloads + AppxManifest.xml

    def test_authenticode_digest_invariance_across_checksum_and_cert(self):
        pe1 = _tiny_pe64()
        d1 = compute_authenticode_digest(pe1, "sha256")
        signed = attach_win_certificate(pe1, b"\x30\x06\x02\x01\x01\x02\x01\x02")
        # Updating CheckSum must NOT alter the Authenticode image digest!
        signed_mod = bytearray(signed)
        struct.pack_into("<I", signed_mod, 0x80 + 24 + 64, 0xDEADBEEF)
        d2 = compute_authenticode_digest(bytes(signed_mod), "sha256")
        self.assertEqual(d1, d2)
        info = inspect_win_certificate(bytes(signed_mod))
        self.assertTrue(info["signed"])
        self.assertEqual(info["authenticode_sha256"], d1.hex())


if __name__ == "__main__":
    unittest.main()
