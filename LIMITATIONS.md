# LIMITATIONS — read before trusting the verdict

**Suspicious is not malicious.** Every flag is an evidence-backed signal with a confidence level and alternative explanations. Do not treat a single flag as proof of compromise.

1. **User-mode only.** `drvscan` enumerates drivers with `EnumDeviceDrivers` (documented) plus `NtQuerySystemInformation(SystemModuleInformation)` (supplement). Kernel tampering (DKOM, hooks) can hide or falsify these results. A rootkit that unlinks its `LDR_DATA_TABLE_ENTRY` or hooks the enumeration is invisible. This is inherent to scanning from user mode without a driver, which is an intentional non-goal.

2. **The bundled blocklist is a placeholder sample.** `data/blocklist.json` (`is_sample:true`, `schema_version:0.2.0`, snapshot `2026.10.20`) contains **placeholder hashes** that exist to exercise the schema, loader and tests. Out of the box, `hash_blocklist` will not match real vulnerable drivers, so `clean` on that check is **not** evidence that a driver is absent from public blocklists. The JSON output echoes `blocklist_is_sample` so consumers can tell. **Run `drvscan --update-blocklist` once** to install the real loldrivers.io list (about 2,200 hashes). `--blocklist <path>` points the scanner at a file of your own.

3. **The blocklist is a snapshot, trusted via TLS.** `--update-blocklist` installs the current loldrivers.io list. It is only as fresh as the last update, and its integrity rests on TLS plus structural validation, because the feed is not signed. Drivers that are vulnerable but not yet in loldrivers.io are not detected by the hash check. See [`docs/UPDATE.md`](docs/UPDATE.md).

4. **Valid signature does not imply safe.** BYOVD drivers are legitimately signed yet vulnerable and abused. The risk engine never downgrades a hash blocklist hit because the signature is valid. A certificate thumbprint match is likewise a **signal, not proof of compromise**.

5. **Revocation is not checked online.** `WinVerifyTrust` runs with `WTD_REVOKE_NONE` so the scan works offline and does not stall on CRL/OCSP fetches. A certificate revoked after signing is reported as `Revoked` only if Windows already knows about the revocation locally. Known-abused certificates are covered by the thumbprint blocklist instead.

6. **Signing-root classification may go stale.** `IsMicrosoftSigned()` checks the certificate chain against pinned SHA-1 thumbprints in `data/microsoft_roots.json`. If that list is stale, a newly rotated Microsoft certificate is classified as third-party. A staleness test in `tests/test_verify.cpp` guards the pin, and `tools/refresh-ms-roots.py` refreshes it.

7. **The path flag is contextual risk only.** Signed drivers under `Program Files` are `Clean` (a normal vendor location). Unsigned ones there are `Warn`. `Temp` / `AppData` / `Downloads` / UNC paths are `Suspicious` with **low confidence**, precisely because location alone proves nothing.

8. **Image size tolerance.** A kernel `ImageSize` larger than the on-disk `SizeOfImage` by at most one page (`0x1000`) is `Warn/Low` (page rounding). Truncation (`kernel < on-disk`) is `Suspicious/High`. A larger divergence is `Suspicious/Medium`.

9. **PE structural checks run on the on-disk file only.** Section overlap/escape, entry point, alignment, checksum, timestamp and section names are all checked on the file, never on the in-memory image. Findings are worded *"consistent with" / "indicator of"*, never *"is"*. Timestamps are checked against a plausible window (`2000-01-01` to `now + 30 days`). Values outside that window are treated as reproducible-build (`/Brepro`) hashes and reported `Clean`, because many inbox drivers carry them. Only a zero timestamp is a `Warn`.

10. **The reported path, the on-disk file and the loaded image are not interchangeable.** Enumeration gives an image base and size. The reported path may not resolve, and the on-disk file may differ from what is executing. Signature verification covers the on-disk file and does not prove the in-memory image is identical. C3 `has_driver_entry` uses the import/export tables rather than a byte scan, but it is still a heuristic.

11. **Paths can contain personal data.** The JSON emits `kernelPath` / `normalizedPath` verbatim. A driver under `C:\Users\<name>\AppData\...` leaks the username. Use `--redact-paths` when sharing reports.

12. **The table dedupes recommendations.** Each evidence entry's `recommendation` is in the JSON. The table shows one deduped `next_step`, taken from the highest-severity evidence.

13. **Exit codes.** `0` clean, `1` warn, `2` suspicious, `3` scan failed / bad arguments. `--pid` also uses `4` for "no device handles". `--strict` promotes `Warn` to `2`. In this release, `--legacy-exit-codes` produces the same mapping as the default and is kept only so older scripts that pass it keep working.

14. **Warn rate on a stock machine is low.** On the reference Windows 10 machine, a non-elevated scan reports 163 of 164 drivers `clean` and 1 `warn` (an empty section name in a third-party driver). See [`docs/EVALUATION.md`](docs/EVALUATION.md).

15. **No cleaning, no monitoring.** drvscan runs a one-shot scan and exits. It is a triage tool: its output is the starting point for incident response, not a verdict of compromise. It does not replace EDR, AV or memory forensics.

16. **Per-process device coverage is limited to the device map.** `data/device_map.json` maps 30 `\Device\` names plus 4 wildcard patterns to driver files. Unmapped devices are reported as `<unknown>` / `unmapped`; they stay visible and are never dropped or counted as clean. Handles do not prove intent: a process holding `\Device\Capcom` proves an open handle, not malice. `NtQueryObject(ObjectNameInformation)` can hang on named pipes with no reader, so drvscan skips pipes (`GetFileType`) and queries names only for `File` objects (`ObjectTypeInformation`). It never uses a watchdog thread.

17. **`--pid` accepts a PID or a process name only.** Full paths (`--pid "C:\...\chrome.exe"`) and window titles are rejected. There is no behavioural or timing analysis.

18. **`\Driver\` enumeration requires Administrator.** `NtOpenDirectoryObject(\Driver\)` needs `DIRECTORY_QUERY`. Without elevation, Section 2 reports `\Driver\` as **not scanned** and orphaned-driver candidates are not computed. `\Device\` still enumerates.

19. **Several surfaces are stubs.** The global handle table, Code Integrity event log, ETW kernel providers, Amcache, prefetch, Sysmon, Defender and boot log are reported as `pending` in Section 3. They are not used in any verdict.

20. **Section 4 states what was not covered.** Every run prints it. A manual mapping that registers no `\Driver\` / `\Device\` object is not detectable by this build. With HVCI on, unsigned kernel code cannot run (barring a bypass). With HVCI off that gap is real. *No candidates found* means no **visible** candidates, not proof that nothing happened.
