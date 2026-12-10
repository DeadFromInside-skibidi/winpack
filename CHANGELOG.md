# Changelog

## 0.1.0

Initial public release.

### Added
- `MSCF` cabinet encoder/decoder with `MSZIP` (`CK` deflate) and `CFDATA` checksums (`winpack.cab`).
- MS-CFB Structured Storage v3 writer/reader supporting FAT, DIFAT, MiniFAT, and balanced directory BST (`winpack.cfb`).
- Pure-Python `.msi` relational database + SummaryInformation + compressed table stream serializer (`winpack.msi`).
- `.msix` archiver with SHA-256 64 KiB chunk `AppxBlockMap.xml` generator/verifier (`winpack.msix`).
- PE Authenticode SHA-256 digest & `WIN_CERTIFICATE` inspector/attacher (`winpack.authenticode`).
