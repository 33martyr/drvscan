# Changelog

Newest first. The current release is **0.4.0** (`drvscan --version`). Entries labelled **1.1.x** are older development milestones from before the project switched to 0.x version numbers; they are listed last.

## Unreleased — 2026-12-28

**Fixed**
- `Sha256File` returns an error when a read fails. It used to return the hash of whatever had been read so far.
- PE parser: an optional header cut off by the end of the file no longer causes a read past the buffer.
- Object-manager scan: `STATUS_MORE_ENTRIES` is treated as "more to come". Directories larger than one 64 KB batch used to be dropped.
- `--pid`: on-disk drivers are looked up in the real Windows directory instead of a hardcoded `C:\Windows`.
- Tests write to the user's temp directory instead of a hardcoded `C:\Users\007\...`, so they pass on any machine. The suite is now 91 cases / 240 assertions.

## Unreleased — 2026-12-03

**Fixed: `--update-blocklist` now installs a real blocklist**
- It now converts the loldrivers.io feed (`KnownVulnerableSamples[].SHA256`, category, tags) into drvscan's schema. The live run installed 2221 unique hashes.
- The converted list is validated with the scanner's own loader, with a minimum of 100 hashes.
- The broken SHA-256 "pin" is removed: it was the hash of the bundled sample, so no download could ever match.
- The GitHub fallback URL is fixed (`magicsword-io/LOLDrivers`).
- A failed or partial HTTP read is now an error instead of a silently truncated body.
- New `tests/test_update.cpp`. The suite is now 89 cases / 226 assertions.

**Fixed: other**
- `--pid`: scan failures (exit 3) and "no device handles" (exit 4) are no longer turned into `0` by `--strict` or `--legacy-exit-codes`.
- `tests/test_blocklist.cpp` no longer hardcodes a machine-specific path; it uses `DRVSCAN_SOURCE_DIR`.
- Help text, docs and messages now match the code. `docs/UPDATE.md` was rewritten; LIMITATIONS, EVALUATION, RUNBOOK and THREAT_MODEL were corrected.

## 0.4.0 — 2026-10-21

**New: object-manager scan and system context**
- `src/objscan`: enumerates `\Driver\` and `\Device\` with `NtOpenDirectoryObject` / `NtQueryDirectoryObject`. `\Driver\` needs Administrator; without it, Section 2 says the directory was **not scanned** instead of claiming no candidates. Driver objects with no loaded module appear in the driver table with `Source=orphaned` (Low confidence).
- `src/sigcontext`: a context header with HVCI, DSE, test-signing, kernel debugger and Sysmon state, plus a one-line verdict on whether unsigned kernel code could load on this machine.
- Surfaces S2–S9 (global handle table, Code Integrity log, Amcache, prefetch, boot log, Defender, ETW, correlation) are stubs. They are reported as `pending` in Section 3 and listed in Section 4 ("what this scan did not cover").

**Fixed**
- **`--pid` hang.** `NtQueryObject(ObjectNameInformation)` can block forever on named pipes with no reader and some other objects. The previous 500 ms `TerminateThread` timeout is undefined behaviour on a thread blocked in the kernel, and on Chrome (dozens of such pipes) it hung indefinitely. The fix removes the thread entirely and filters first: pipes are skipped via `GetFileType`, and `ObjectTypeInformation` limits name queries to `File` objects.
- **C6 timestamp:** plausible window `[2000-01-01, now+30d]`. Values outside it are treated as reproducible-build hashes (`Clean`); only zero is `Warn`. The high-bit heuristic is gone.
- **C7 section names:** flags section characteristics (RWX, empty or non-printable names) instead of using a name allowlist.
- **PE parsing:** cap raised to 4 GB, which fixes `nvlddmkm.sys` (114 MB).
- **C3 entry point:** EP = 0 is skipped for DLL images (`IMAGE_FILE_DLL`).

## 0.3.0 — 2026-10-21

- **`--pid <name|pid>`**: per-process device-handle audit. It enumerates handles (`NtQuerySystemInformation(SystemExtendedHandleInformation)` + `NtQueryObject`), collapses `HarddiskVolume*`, skips named pipes and enables `SeDebugPrivilege` when available.
- `src/devmap` + `data/device_map.json` v1.0 resolve `\Device\…` names to driver files (exact entries plus wildcards, sourced from WinObj).
- Output gains a Device column in the table, multi-process aggregation, and JSON `devices[]` / `processes[]`.
- `--pid-exact` errors on multiple matches, and an unknown process name gets a Levenshtein "did you mean" suggestion.
- Full paths are rejected for `--pid`, and every result carries a "handles do not prove intent" disclaimer.
- Default mode unchanged.

## 1.1.2 — 2026-10-20 (pre-0.x milestone)

**Breaking:** exit codes became `0` clean, `1` warn, `2` suspicious, `3` scan failed. `--strict` promotes `Warn` to `2`. `--legacy-exit-codes` was added for scripts written against 1.1.1; in current releases it produces the same mapping as the default.

- Blocklist format versioned: `schema_version:0.2.0`, snapshot `2026.10.20`, `is_sample:true`, per-entry `source`, Microsoft block rules listed as `microsoft:DriverSiPolicy`. Bundled entries are placeholders.
- `ImageSize` tolerance of `±0x1000` (rounding) vs truncation. C5 checksum restored to `Suspicious/Medium` on a signed mismatch. `has_driver_entry` derived from import/export tables. Signed drivers under `Program Files` → `Clean`.
- `IsMicrosoftSigned()` uses a thumbprint pin (`data/microsoft_roots.json`) instead of the subject string, with a refresh tool and a staleness test.
- Release builds use `/W4 /WX`; `install()` targets added.
- Table hides `Clean` evidence by default (`--verbose` shows it) and dedupes `next_step`. Added `--redact-paths`. JSON gains `fields`, `tool_version`, `blocklist_schema_version` and `is_sample`.
- Update path compared the download against `data/blocklist.sha256`. This could never match a new feed and was removed in the Unreleased entry above.
