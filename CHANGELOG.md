# Changelog

## 0.2.0

### Fixed
- **Spec-exact `.msix` BlockMap & manifest (`winpack.msix`)**: Emit per-64-KiB `Z_SYNC_FLUSH` deflate blocks so `<Block Size="..."/>` matches the exact compressed byte spans inside the ZIP stream, auto-generate `Assets/StoreLogo.png` if missing, XML-escape manifest attributes, validate `executable` exists, and verify compressed block sums + ZIP CRCs in `verify_msix()`.
- **MSI schema & subdirectories (`winpack.msi`)**: Added `!_Columns` schema table, nested subdirectory support in `Directory`/`Component`, ARM64 `SummaryInformation` template (`Arm64;1033`), and `Property` decoding in `verify_msi()`.
- **Bounds & alignment checks (`winpack.cab`, `winpack.cfb`, `winpack.authenticode`)**: Added strict bounds checks in CAB/CFB/PE parsers, 8-byte aligned `WIN_CERTIFICATE` attachment, and UTF-8 CAB filename flags.

### Added
- **Desktop Tkinter GUI (`winpack.gui`)**: Added `winpack gui` / `winpack-gui` tabbed dialog UI for building `.msix`/`.msi`/`.cab`, inspecting/verifying packages, and managing PE Authenticode signatures.
- **Authenticode & CLI improvements (`winpack.authenticode`, `winpack.__main__`, `winpack.inspector`)**: Added `extract_win_certificate()`, `strip_win_certificate()`, SHA-1 + SHA-256 digest reporting, `winpack inspect`, `--json` output, and `--strip`/`--extract-cert`/`--attach-cert` CLI flags.

## 0.1.0

Initial public release.

### Added
- `MSCF` cabinet encoder/decoder with `MSZIP` (`CK` deflate) and `CFDATA` checksums (`winpack.cab`).
- MS-CFB Structured Storage v3 writer/reader supporting FAT, DIFAT, MiniFAT, and balanced directory BST (`winpack.cfb`).
- Pure-Python `.msi` relational database + SummaryInformation + compressed table stream serializer (`winpack.msi`).
- `.msix` archiver with SHA-256 64 KiB chunk `AppxBlockMap.xml` generator/verifier (`winpack.msix`).
- PE Authenticode SHA-256 digest & `WIN_CERTIFICATE` inspector/attacher (`winpack.authenticode`).
