# Retrospective — what v1.1.1 got wrong, what 1.1.2 fixes

> **Historical note.** This retrospective was written at the 1.1.2 milestone, before the project moved to 0.x version numbers (current release: 0.4.0). Two points have changed since:
> - **C6 (timestamp)** no longer uses the high-bit or signer heuristics described below. A zero timestamp is `Warn/Low`; a value outside `2000-01-01 … now+30d` is treated as a reproducible-build hash and reported `Clean`.
> - **There is no `Info` verdict.** The verdicts are `clean / warn / suspicious / unmapped`.
>
> See `CHANGELOG.md` for the details.

## The pattern: display fixes that weakened classification

v1.1.0 → v1.1.1 showed 71 warns on a clean Win10 box. The response was to downgrade severity — C5 `Suspicious/Medium` → `Warn/Low`, C6 future/pre-1990 → `Warn/Low` with high-bit suppression for all signers — so the summary line looked better. The underlying classifications became wrong: a checksum mismatch on a validated signed driver **is** a tamper indicator, and a high-bit future on an unsigned third-party driver **is** anomalous.

## What was actually noisy

Not C5/C6/C7 per se, but: (a) `Program Files` → `Warn` unconditionally (every gaming PC hit), (b) no `±0x1000` tolerance on `ImageSize`, (c) signer-blind timestamp, (d) table that showed every `Clean` evidence.

## What 1.1.2 restores and what it keeps

- **Reverted**: C5 signer-aware `Suspicious/Medium` (mismatch + `Valid`/`IsMicrosoftSigned`), C6 future `Suspicious/Medium` non-hash case, per-check downgrades removed. Tests assert the higher severity.
- **Kept**: `header_checksum==0` → `Clean` (many legit drivers omit checksum) and GFIDS allowlist are correct.
- **Fixed correctly**: `Program Files` + signed → `Clean`; `±0x1000` rounding vs truncation; signer-aware C6 high-bit; import/export `has_driver_entry`; thumbprint-pin `IsMicrosoftSigned`.
- **Flood fixed by display, not by weakening**: `--verbose` hides `Clean` evidence; table dedupes `next_step`; `--strict`/`--legacy-exit-codes` handle CI.

## Confidence now

Evidence-based, not marketing: each `Evidence` has `verdict` + `confidence` (High/Medium/Low) + `provenance` + structured `fields`. Confidence depends on corroboration in `risk::Assess`: a path-only hit is `Low`, a cert-only hit `Medium`, and a hash hit or bad signature `High`. `blocklist_is_sample:true` means the bundled placeholder hashes are still in use, so `clean` on the hash check is not evidence of absence until `drvscan --update-blocklist` has been run (see `docs/UPDATE.md`).
