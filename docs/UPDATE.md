# Blocklist updates

`drvscan --update-blocklist` replaces the bundled sample (placeholder hashes) with the current [loldrivers.io](https://www.loldrivers.io) driver list.

```text
PS> .\drvscan.exe --update-blocklist
Blocklist updated from www.loldrivers.io: 2221 driver hashes (1902 vulnerable, 319 malicious), snapshot 2026-12-03, 0 cert entries kept
Written to C:\...\data\blocklist.json
```

The list is written next to the executable (`data\blocklist.json`), or to the path given with `--blocklist <path>`.

## How it works

1. **Download.** It fetches `https://www.loldrivers.io/api/drivers.json` over HTTPS (WinHTTP, `WINHTTP_FLAG_SECURE`, 5 s connect/send and 15 s receive timeouts). If that fails, it falls back to the same file in the project's GitHub repository (`magicsword-io/LOLDrivers`). A failed or partial read is an error; a truncated body is never used.
2. **Parse and convert** (`ConvertLolDriversFeed`, a pure function covered by `tests/test_update.cpp`). Each `KnownVulnerableSamples[].SHA256` becomes one drvscan entry:
   - `sha256`: trimmed and lower-cased; anything that is not 64 hex characters is skipped, and duplicates are dropped.
   - `filename`: the sample's `Filename` if present, otherwise the entry's first `Tags` value.
   - `category`: `malicious` if the feed category contains "malicious", otherwise `vulnerable`.
   - `source`: `loldrivers.io`.
3. **Sanity checks.** At least 100 usable hashes are required, which guards against truncated or unexpected responses. The converted document is then loaded through the scanner's own `Blocklist::LoadFromJson`, and the entry count must match.
4. **Install atomically.** It writes `blocklist.json.tmp`, then `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
5. **Certificates.** The feed carries no certificate entries. Certificate entries from the existing list are kept only if that list is not the bundled sample.

On any failure (network, invalid JSON, too few hashes, validation, file I/O) the command exits `1` and the existing blocklist is left untouched. Success exits `0`.

## Trust model

Integrity of the download rests on **TLS** to loldrivers.io or GitHub, plus the structural checks above. There is no signature over the feed, because loldrivers.io does not publish one. An earlier design compared the download with a SHA-256 "pin" shipped with the binary. That could never match a newer feed, so it was removed. If you need a reproducible snapshot, keep the generated `blocklist.json` under version control and pass it with `--blocklist`.

## Notes

- loldrivers.io publishes **file** SHA-256 hashes, the same thing `hash_blocklist` computes, so entries match directly.
- `tools/import-ms-blocklist.py` merges 64-hex `Hash` attributes from Microsoft's recommended driver block rules XML. WDAC hash rules are typically **Authenticode** hashes, not flat-file SHA-256, so those entries may not match what `hash_blocklist` computes. Verify them before relying on them.
