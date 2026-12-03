# Runbook — what to do when drvscan flags something

## One-driver Suspicious (e.g. Capcom.sys hash hit)

1. Verify `provenance` source + `blocklist_version`. If `blocklist_is_sample` is `true`, the hit came from placeholder data: confirm it against a real blocklist (see `docs/UPDATE.md`).
2. Re-run with `--json --redact-paths` and capture `fields` (`observed`/`expected`).
3. Check `authenticode` vs `cert_blocklist`: `Valid` + `hash_blocklist:Suspicious` is BYOVD — valid signature does not imply safe.
4. Action: unload/remove driver, update vendor, block hash via WDAC.

## Checksum mismatch

- `Suspicious/Medium` on signed driver → tamper indicator. Remove or reinstall from vendor; do not run.
- `Warn/Medium` on unsigned → less conclusive; verify file integrity.

## Timestamp

- `TimeDateStamp` is 0 → `Warn/Low`: the timestamp was stripped. Check whether that is expected for the vendor's toolchain.
- Outside `2000-01-01 … now+30d` → reported `Clean` as a reproducible-build (`/Brepro`) hash, common for inbox drivers. No action.

## Path

- `Program Files` + signed → Clean (vendor location) — no action.
- `Temp`/`AppData`/`Downloads`/UNC → investigate dropping process and creation time.

## Size mismatch

- Within `±0x1000` → page rounding, `Warn/Low`, no action.
- Truncation (`kernel < on-disk`) → `Suspicious/High`, check file replacement.

## Multiple Suspicious

Preserve JSON with `--redact-paths` if sharing, isolate host, collect `drvscan --json --verbose` + `Get-WindowsDriver` + event logs for IR.

## Updating

`--update-blocklist` is not functional in 0.4.0; it fails safely and leaves the current list untouched. See `docs/UPDATE.md` for the status and for using `--blocklist <path>` with your own data.
