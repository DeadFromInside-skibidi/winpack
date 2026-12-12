"""Offline tests for winpack (.msix, OLE/CFB .msi, MSCF CAB, PE Authenticode, CLI, GUI)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import tempfile
import unittest

from winpack.__main__ import main as cli_main
from winpack.authenticode import (
    attach_win_certificate,
    compute_authenticode_digest,
    extract_win_certificate,
    inspect_win_certificate,
    strip_win_certificate,
)
from winpack.cab import build_cab, parse_cab
from winpack.cfb import build_cfb, parse_cfb
from winpack.inspector import inspect_target
from winpack.msi import MsiSpec, build_msi, verify_msi
from winpack.msix import build_msix, verify_msix


def _tiny_pe64() -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)  # AMD64
    opt = 0x80 + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 64, 0x12345678)  # CheckSum field (skipped by Authenticode)
    return bytes(buf)


class TestWinPack(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="winpack_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cab_and_cfb_roundtrips(self):
        files = [("readme.txt", b"hello cab\n"), ("app.exe", b"A" * 40000), ("docs\\notes.txt", b"sub")]
        cab = build_cab(files, compress=True)
        parsed = parse_cab(cab)
        self.assertEqual(parsed, dict(files))

        # Corrupt CAB CFDATA checksum
        bad_cab = bytearray(cab)
        bad_cab[-5] ^= 0xFF
        with self.assertRaises(ValueError):
            parse_cab(bytes(bad_cab))

        streams = {"SmallMini": b"hi", "BigStream": b"Z" * 5000}
        cfb = build_cfb(streams)
        cinfo = parse_cfb(cfb)
        self.assertEqual(cinfo["streams"], streams)

    def test_msi_and_msix_roundtrips(self):
        # Include multi-block (>64 KiB) payload to exercise multi-chunk Z_SYNC_FLUSH BlockMap
        big_exe = b"MZ" + (b"X" * 90000)
        payload = [("App.exe", big_exe), ("Assets/sub/data.json", b'{"ok":true}')]

        msi = build_msi(payload, MsiSpec(product_name="DemoApp", manufacturer="DeadFromInside", version="1.2.3"))
        minfo = verify_msi(msi)
        self.assertIn("Property", minfo["tables"])
        self.assertEqual(minfo["properties"]["ProductName"], "DemoApp")
        self.assertIn("DIR_1", minfo["strings"])
        self.assertEqual(minfo["cab_entries"], 2)

        # Auto-generates Assets/StoreLogo.png & escapes XML special chars (&)
        msix = build_msix(
            payload,
            identity_name="com.example.DemoApp",
            publisher="CN=Acme & Co",
            display_name="Demo & App",
            executable="App.exe",
        )
        xinfo = verify_msix(msix)
        self.assertEqual(xinfo["identity"]["Name"], "com.example.DemoApp")
        self.assertEqual(xinfo["identity"]["Publisher"], "CN=Acme & Co")
        # 2 payload files + auto StoreLogo.png + AppxManifest.xml = 4
        self.assertEqual(xinfo["verified_files"], 4)
        self.assertIn("Assets/StoreLogo.png", xinfo["files"])

        with self.assertRaises(ValueError):
            build_msix(payload, identity_name="com.example.Bad", executable="Missing.exe")

    def test_authenticode_digest_extract_strip_and_cli(self):
        pe1 = _tiny_pe64()
        d1 = compute_authenticode_digest(pe1, "sha256")
        sig = b"\x30\x06\x02\x01\x01\x02\x01\x02"
        signed = attach_win_certificate(pe1, sig)

        # Updating CheckSum must NOT alter the Authenticode image digest!
        signed_mod = bytearray(signed)
        struct.pack_into("<I", signed_mod, 0x80 + 24 + 64, 0xDEADBEEF)
        d2 = compute_authenticode_digest(bytes(signed_mod), "sha256")
        self.assertEqual(d1, d2)

        info = inspect_win_certificate(bytes(signed_mod))
        self.assertTrue(info["signed"])
        self.assertEqual(info["arch"], "x64")
        self.assertEqual(info["authenticode_sha256"], d1.hex())
        self.assertTrue(extract_win_certificate(bytes(signed_mod)).startswith(sig))

        stripped = strip_win_certificate(bytes(signed_mod))
        self.assertFalse(inspect_win_certificate(stripped)["signed"])
        self.assertEqual(compute_authenticode_digest(stripped, "sha256"), d1)

        # CLI build + inspect --json + GUI import check
        stage = os.path.join(self.tmp, "stage")
        os.makedirs(stage)
        with open(os.path.join(stage, "MyApp.exe"), "wb") as fh:
            fh.write(pe1)
        out_msix = os.path.join(self.tmp, "out", "MyApp.msix")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli_main(["msix", stage, "-o", out_msix, "--id", "Example.MyApp", "--exec", "MyApp.exe"])
        jbuf = io.StringIO()
        with contextlib.redirect_stdout(jbuf):
            cli_main(["inspect", out_msix, "--json"])
        j = json.loads(jbuf.getvalue())
        self.assertEqual(j["kind"], "msix")
        self.assertEqual(inspect_target(out_msix)["verified_files"], 3)

        import winpack.gui  # noqa: F401


if __name__ == "__main__":
    unittest.main()
