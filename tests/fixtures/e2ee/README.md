# E2EE test fixtures

## sdk_cpu_e2e.py.txt

The instance side of Chutes' E2EE envelope, kept as the byte-compatibility oracle for
`chutes_sandboxes.e2ee.crypto` (`tests/unit/test_e2ee_crypto.py`). It is a byte copy of the chutes
SDK's `chutes/entrypoint/cpu_e2e.py` (`CpuE2EHandle`, the pure-Python ML-KEM-768 backend of
CPU-TEE chutes) at commit `75501fc496506731864f4a702e5f546f3300bbf8` of one of the SDK's
development branches (the SDK's public repository is https://github.com/chutesai/chutes; MIT
License, Copyright (c) 2024 Jon Durbin; `THIRD_PARTY_NOTICES` reproduces the notice). The `.txt` suffix keeps it out of
the repository's lint, format and type checks: it is never edited and never imported as a module
of this repository. The test executes it as a module, with a stub for its one logging import
(`loguru`), and checks its sha256 first.

sha256: `d8096482df4d633424c9cbff90abee7f4e0451565deb1858ae6dc885382eea51`

## Synthetic evidence

The instance evidence the I1-I7 tests use is synthetic (`tests/unit/test_e2ee_checks.py`): a TDX
quote v4 with chutes-attest's layout and a placeholder signature (`tests/fakes/tee.py`), a
self-signed RSA certificate whose key signs the attested body, and listings, measurement lists and
GPU evidence built to match: a PEM chain per GPU and SPDM reports signing Protected-PCIe mode,
with NRAS answers signed by a test key (`tests/fakes/nras.py`) that only the test policy pins
beside NVIDIA's anchors. Intel's real DCAP verification (I3) runs on the real TDX vector of
`tests/fixtures/verify/real_v1_td/` with the verify extra (`tests/unit/test_e2ee_hardware.py`).
