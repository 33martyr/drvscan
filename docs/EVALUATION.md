# Evaluation

## What is tested

`drvscan_tests` has **89 test cases / 226 assertions** (doctest), all passing. Release builds use `/W4 /permissive-` with warnings as errors.

- SHA-256 known vectors and file round-trip.
- PE `SizeOfImage` for x86/x64, plus malformed headers.
- Structural checks on synthetic PEs:
  - **C1** section overlap (virtual and raw)
  - **C2** sections escaping the image
  - **C3** entry point, with import/export-aware `has_driver_entry`; DLLs with EP = 0 are skipped
  - **C4** alignment
  - **C5** checksum, signed vs unsigned mismatch
  - **C6** timestamp plausibility window and the reproducible-build case
  - **C7** section-name characteristics
- `MapVerifyHr` taxonomy (`Valid/Unsigned/Modified/Revoked/Expired/UntrustedRoot/Unverifiable`), table-driven.
- `IsMicrosoftSigned()` via the thumbprint pin rather than the subject string, a staleness fixture, and the case of a `Valid` signature combined with a blocklisted thumbprint.
- Path policy matrix, including signed drivers under `Program Files` (`CheckDriverPathWithSig`).
- Versioned blocklist loading (`schema_version`, `is_sample`, snapshot, `sources`).
- JSON round-trip (structured `fields`, `tool_version` / `blocklist_schema_version`, path redaction).
- Risk engine rules: `Valid` signature + hash hit → `Suspicious`, cert-only → `Medium`, path-only → `Low`.
- `ImageSize` `±0x1000` tolerance vs truncation (`Suspicious/High`).
- Device-map resolution and handle filtering for `--pid`.

## What is not tested

- Real vulnerable driver binaries: fixtures are synthetic byte arrays, and the bundled blocklist contains placeholder hashes.
- Live `--update-blocklist` in CI: the network path is verified manually (below). The conversion itself is unit-tested.

## Manual end-to-end check of the updater (2026-12-03)

- `--update-blocklist` against the live feed installed **2221 unique driver hashes** (1902 vulnerable, 319 malicious).
- An independent Python conversion of the same feed produced the identical set of 2221 hashes.
- A scan of the reference machine with that list: 164 drivers, 0 hash hits.
- After adding the SHA-256 of the loaded, validly signed `ACPI.sys` to a copy of the list, that driver was reported `suspicious/high` via `hash_blocklist`, and the scan exited `2`.
- DKOM or `NtQuerySystemInformation` hiding, which would need a kernel test harness.
- Performance at 500+ drivers.

## Live result on a reference machine

Windows 10 22H2, non-elevated, run on 2026-12-03 with `drvscan --redact-paths`:

| Drivers | clean | warn | suspicious | unmapped | exit |
|---:|---:|---:|---:|---:|---:|
| 164 | 163 | 1 | 0 | 0 | 1 |

The single `warn` is a third-party anti-cheat driver with an empty section name (C7, informational). Without elevation, the `\Driver\` directory is not scanned (Section 2 says so explicitly), and `\Device\` returned 318 objects.

Use `--strict` in CI if every `warn` should fail the job (exit `2`).

## Not implemented: weighted scoring

A weighted score (for example critical = 3, suspicious = 2, warn = 1 against a threshold) was considered but not shipped. The engine stays rule-based: any `Suspicious` evidence makes the driver `Suspicious`, and confidence depends on which checks fired and whether they corroborate each other (see `src/risk.cpp`).
