# drvscan

**Windows kernel-driver triage from user mode.** drvscan lists every loaded kernel driver, runs a set of checks on each one, and reports which drivers look suspicious and why. Every finding carries a confidence level, its source and a suggested next step.

`C++20` · `Win32 / NT native API` · `CMake` · `doctest` · no kernel driver, no third-party runtime dependencies

---

## The problem

Kernel drivers run with the highest privilege on a Windows machine, which makes them a favourite target for attackers:

- **BYOVD (Bring Your Own Vulnerable Driver).** An attacker loads a legitimately signed but vulnerable driver and uses it to get kernel read/write, kill EDR or disable protections. The driver's signature is valid, so a "is it signed?" check passes.
- **Tampered or unsigned drivers.** These are binaries changed after signing, signed by untrusted roots, or loaded from odd locations such as `AppData` or `Temp`.
- **Manually mapped code.** This is kernel code loaded outside the normal loader, which may leave traces in the Object Manager but not in the loaded-module list.

On a live box, an analyst's first question is *"which loaded driver should I look at first?"* drvscan answers it in one command, without installing a driver of its own, and its output is designed so a reader cannot take a weak signal for proof.

## What it does

For each loaded driver, drvscan collects independent **evidence**:

| Check | Technique | What it catches |
|---|---|---|
| `hash_blocklist` | SHA-256 (CNG `bcrypt`) of the on-disk image vs a versioned blocklist (sources: loldrivers.io, Microsoft driver block rules) | Known-vulnerable / known-malicious drivers (BYOVD). **A valid signature never cancels a hash hit.** |
| `authenticode` | `WinVerifyTrust` on the embedded signature, falling back to catalog signing (`CryptCATAdmin*`) | Unsigned, modified-after-signing, expired or untrusted-root signatures (revocation is not checked online) |
| `cert_blocklist` | SHA-1 thumbprints of the whole signing chain vs known-abused certificates; Microsoft roots pinned by thumbprint, not by subject string | Drivers signed with leaked or abused certificates (reported as a *signal*, not proof) |
| `path` | Normalised NT path (`\SystemRoot\`, `\??\`) checked against a location policy, aware of whether the file is signed | Drivers loaded from `AppData`, `Temp`, `Downloads`, UNC shares |
| `image_size` | On-disk PE `SizeOfImage` vs kernel-reported `ImageSize`, with one-page (`0x1000`) tolerance | Truncation or divergence between the file on disk and what the kernel loaded |
| `pe_*` (C1–C7) | Custom PE parser: section overlap, sections escaping the image, entry-point sanity (with `DriverEntry` import/export awareness), alignment, header checksum (signer-aware), timestamp plausibility, section names | Hand-rolled / synthetic PEs typical of manual mappers and packers |
| `driver_object` | `NtOpenDirectoryObject` / `NtQueryDirectoryObject` over `\Driver\` and `\Device\`, cross-referenced with the loaded-module list | Orphaned driver objects with no loaded module (possible manual mapping) |

It also prints a **system context header**: HVCI, DSE, test-signing and kernel-debugger state from `NtQuerySystemInformation(SystemCodeIntegrityInformation / SystemKernelDebuggerInformation)` and the registry. This header tells the analyst whether loading unsigned kernel code is even possible on this machine.

### Per-process mode (`--pid`)

`drvscan --pid <name|pid>` answers *"which drivers is this process talking to?"* It enumerates the process's handles (`NtQuerySystemInformation(SystemExtendedHandleInformation)` + `DuplicateHandle` + `NtQueryObject`), resolves each `\Device\...` to its backing driver through a curated device map, and runs the same evidence engine on those drivers.

`NtQueryObject(ObjectNameInformation)` is known to hang on some named pipes. drvscan avoids the hang by filtering *before* the query (`GetFileType` + `ObjectTypeInformation`, `File` objects only) instead of using a watchdog thread. The [`CHANGELOG`](CHANGELOG.md) explains why `TerminateThread` is not a valid fix.

## How it works

```
EnumDeviceDrivers ──┐
                    ├─► DriverInfo[] ─► per-driver checks ─► Evidence[] ─► risk engine ─► table / JSON + exit code
NtQuerySystemInfo ──┘   (base, NT path,     (hash, sig, cert,    (check, verdict,  (rules: hash hit
(SystemModuleInfo)       kernel ImageSize)   path, size, PE C1–C7) confidence,       overrides signature;
                                                                   provenance,       cert-only = Medium;
NtQueryDirectoryObject ─► orphaned \Driver\ objects ──────────────► recommendation)  path-only = Low)
```

- **Enumeration:** the documented `EnumDeviceDrivers` is the primary source. `NtQuerySystemInformation(SystemModuleInformation)` adds the full NT path and the kernel `ImageSize`.
- **One read per file:** each driver image is read once, and that buffer feeds both the SHA-256 hash and the PE parser.
- **Evidence model:** every `Evidence` has a stable `check` ID, a `verdict` (`clean / warn / suspicious / unmapped`), a `confidence` (`low / medium / high`), a `provenance` saying where the data came from, a `recommendation`, and structured `fields`.
- **Risk engine:** a small rule set in [`src/risk.cpp`](src/risk.cpp). A blocklist hash hit is always *Suspicious/High*, whatever the signature says. A certificate-only hit is capped at *Medium*. A path-only hit is downgraded to *Low* unless another signal backs it up.
- **Honest reporting:** findings say *"consistent with"*, never *"is"*. Every run ends with a section on what the scan did **not** cover.
- **Blocklist data:** the blocklist is a versioned, attributed JSON file (`schema_version`, `snapshot_date`, per-entry `source`). The bundled one contains **placeholder hashes**. `--update-blocklist` replaces it with the live [loldrivers.io](https://www.loldrivers.io) list. The pipeline:
  - downloads over HTTPS (WinHTTP), with a GitHub mirror as fallback;
  - converts the feed into drvscan's schema, keeping about 2,200 unique driver hashes;
  - checks the result with the scanner's own loader, including a minimum-size guard;
  - installs it atomically (temp file + `MoveFileExW`), keeping the old list on any failure.

  See [`docs/UPDATE.md`](docs/UPDATE.md).

## Example output

Default scan (non-elevated, real run on Windows 10, trimmed):

```text
PS> .\drvscan.exe --redact-paths
Note: bundled blocklist is a SAMPLE with placeholder hashes (version 2026.10.20, snapshot 2026-10-20) — hash_blocklist 'clean' is not meaningful until you run drvscan --update-blocklist (or pass --blocklist <path>).
Section 1 — Context
HVCI: OFF | DSE: ON | test-signing: OFF | kd: OFF
-> Manual mapping of unsigned kernel code is POSSIBLE on this box

Section 2 — Manual-mapped driver candidates
\Driver\ enumeration: NOT SCANNED (access denied — run as Administrator to enable object manager cross-check)
\Device\ enumeration: 318 device objects

=== Driver audit ===
Base               Size      Verdict  Conf    Source  File          Evidence
------------------ --------- -------- ------- ------- ------------- --------
0xfffff80f101c0000 131661824 warn     medium  memory  vgk.sys       pe_section_name:warn(Unusual section name(s) — informational indicator, not proof of manual mapping: Section[1] empty name)
  -> Non-critical finding — review recommended
0xfffff8051ca90000 835584    clean    high    memory  ACPI.sys      (all checks clean; --verbose to show)
0xfffff8051c800000 950272    clean    high    memory  CI.dll        (all checks clean; --verbose to show)
...
164 drivers: 163 clean, 1 warn, 0 suspicious · 0 unmapped

Section 4 — What this scan did NOT cover
...
```

What a BYOVD hit looks like. For this demonstration, the SHA-256 of the loaded, validly signed `ACPI.sys` was added to a copy of the real list. The signature stays valid, but the hash match makes the driver **suspicious/high** and the exit code `2`:

```text
0xfffff8051ca90000 835584   suspicious  high     memory    ACPI.sys   hash_blocklist:suspicious(SHA-256 matches blocklist entry for ACPI.sys (vulnerable, source=e2e-test, hash=44d64070f86261e3…) ...
  -> Driver matches known-vulnerable/malicious blocklist — valid signature does not imply safe (BYOVD)
     next: Remove or update the driver; check vendor advisory; block hash via WDAC/AV
```

Per-process mode:

![drvscan --pid explorer.exe](prints/1.png)

JSON output (`--json`) is meant for SIEM or CI ingestion. Each driver carries all of its checks:

```json
{
  "blocklist_is_sample": true,
  "driver_count": 164,
  "drivers": [{
    "checks": [
      { "check": "hash_blocklist", "verdict": "clean", "confidence": "high",
        "detail": "SHA-256 not in blocklist (4601ffd60f1d06a9…)" },
      { "check": "authenticode", "verdict": "clean", "confidence": "high",
        "detail": "Signature valid (WinVerifyTrust succeeded) signer=…",
        "recommendation": "Signature valid — but valid does not imply safe; correlate with hash blocklist" }
    ]
  }]
}
```

## Build

Requirements: Windows 10/11 x64, Visual Studio 2022 or newer with the C++ workload, CMake ≥ 3.20.

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release        # /W4 /permissive-, warnings are errors in Release
ctest --test-dir build -C Release --output-on-failure
```

The build copies `data/` (blocklist, pinned Microsoft roots, device map) next to the executable. `cmake --install build --prefix dist` produces a self-contained folder.

## Usage

```powershell
.\build\Release\drvscan.exe                     # table; Clean evidence hidden
.\build\Release\drvscan.exe --verbose           # show every check
.\build\Release\drvscan.exe --json --redact-paths > report.json
.\build\Release\drvscan.exe --pid chrome        # drivers behind a process's device handles
.\build\Release\drvscan.exe --update-blocklist  # install the current loldrivers.io list (run once first)
.\build\Release\drvscan.exe --blocklist .\my-blocklist.json   # or use your own blocklist file
```

Run as Administrator for full coverage: the `\Driver\` object directory and some processes need elevation.

| Exit code | Meaning |
|---|---|
| `0` | all clean |
| `1` | at least one *warn* |
| `2` | at least one *suspicious* (`--strict` also maps *warn* to `2`) |
| `3` | scan failed / bad arguments |
| `4` | `--pid` only: the process has no device handles |

These exit codes let drvscan act as a gate in scripts or CI, for example in golden-image validation.

## Testing

89 doctest cases (226 assertions) cover the pure logic without needing a live kernel:

- SHA-256 test vectors
- synthetic PE images for each structural check C1–C7
- `WinVerifyTrust` HRESULT → verdict mapping
- Microsoft-root classification by thumbprint, plus a staleness check
- `ImageSize` page tolerance
- risk-engine rules
- loldrivers.io feed conversion (normalisation, dedupe, field mapping, rejection of bad feeds)
- JSON output
- path normalisation
- device-map resolution
- handle filtering

## Security relevance

- **Incident response / triage:** a quick first look at a possibly compromised host, with prioritised drivers and a concrete next step for each.
- **BYOVD defence:** given a real blocklist, it flags known-vulnerable drivers even when they are validly signed, the exact case that signature-only checks miss.
- **Hardening audits:** reports HVCI/DSE/test-signing state and flags unsigned or out-of-place drivers. This helps confirm a baseline before rollout.
- **Automation:** stable check IDs, JSON output and exit codes let it plug into CI pipelines, fleet scripts or a SIEM.

## Limitations (by design)

drvscan is a **user-mode triage tool**, not an EDR or a memory-forensics tool:

- A kernel rootkit that tampers with enumeration (DKOM, hooks) can hide from it.
- Signature and PE checks run on the **on-disk** file, not the in-memory image.
- The **bundled blocklist holds placeholder hashes**: run `--update-blocklist` once before relying on hash detection. The list is a loldrivers.io snapshot, and its download is trusted via TLS (the feed is unsigned).
- Revocation is not checked online (`WTD_REVOKE_NONE`), so the scan works offline.
- Several secondary surfaces (Amcache, prefetch, CI event log, ETW) are stubbed and reported as `pending`.

See [`LIMITATIONS.md`](LIMITATIONS.md) for the full list.

## Further reading

- [`DESIGN.md`](DESIGN.md): architecture and scope decisions
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- [`docs/EVALUATION.md`](docs/EVALUATION.md)
- [`docs/RUNBOOK.md`](docs/RUNBOOK.md)
- [`docs/UPDATE.md`](docs/UPDATE.md)
- [`CHANGELOG.md`](CHANGELOG.md)
