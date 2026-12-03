# Blocklist updates

## Status in 0.4.0: not functional

`drvscan --update-blocklist` exists and **fails safely**. It never overwrites the current blocklist with something it could not verify. In this release, however, it cannot install a real blocklist, for three reasons found while testing on 2026-12-03:

1. **Feed format is not converted.** The updater downloads `https://www.loldrivers.io/api/drivers.json` (fallback: a GitHub raw mirror) and, if accepted, writes the body to `blocklist.json` **as-is**. The loldrivers.io feed has its own schema (hashes nested per sample, with upper-case keys such as `SHA256`), not drvscan's `{schema_version, drivers[{sha256, filename, category, source}]}` schema. A raw feed would therefore not load as a drvscan blocklist.
2. **The shape check is case-sensitive.** The pre-install check looks for the literal text `sha256` in the body. A real run against the live feed was rejected with `response did not look like a driver blocklist (no sha256 field)`.
3. **The pin cannot match a download.** `data/blocklist.sha256` holds the SHA-256 of the **bundled** `data/blocklist.json`. The updater compares the downloaded body against that pin, so any feed that differs from the bundled file is rejected as a mismatch.

There is also a dependency on the current directory. The build copies `data/` next to the executable but not `blocklist.sha256`, and the pin is looked up next to the blocklist, then next to the executable, then in `.\data\`. When run from a directory where no pin is found, the pin check is skipped with a warning (TLS-only mode).

## What it does correctly

- HTTPS only (`WinHTTP` with `WINHTTP_FLAG_SECURE`), with 5 s connect/send and 15 s receive timeouts.
- Writes to `blocklist.json.tmp` first, then installs with an atomic `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
- On every failure path (network, shape, pin, file I/O) it exits `1` and leaves the existing blocklist untouched.

## Planned fix

1. Parse the loldrivers.io JSON and convert each `KnownVulnerableSamples[].SHA256` into a drvscan `drivers[]` entry, keeping `filename`, `category` and `source: "loldrivers.io"`.
2. Validate the **converted** document by loading it through `Blocklist::LoadFromJson` before installing.
3. Replace the "pin equals the bundled file" scheme with one that can verify a new snapshot. Options are a signed manifest, or a pin published per snapshot by the project rather than per binary.
4. Copy `blocklist.sha256` next to the executable at build time, the same way the other `data/` files are copied.

## Using real data today

Point the scanner at a file in drvscan's schema that contains real **file** SHA-256 hashes:

```powershell
drvscan --blocklist C:\path\to\my-blocklist.json
```

`tools/import-ms-blocklist.py` merges 64-hex `Hash` attributes from Microsoft's recommended driver block rules XML into `data/blocklist.json`. Note that WDAC hash rules are typically **Authenticode** hashes, not flat-file SHA-256, so imported entries may not match what `hash_blocklist` computes. Verify before relying on them.
