# Week 24 (Jun 8-14, 2026) - Phase 2: snapshot corpus + backfill tool

## Focus
Finish the point-in-time snapshot mechanism across the *whole* corpus, not just
the ultralytics seed. Resolve the Week 23 "Snapshot URL backfill" open question
by building a reusable tool, then stand up an index for all five attacks.

## Closed this session (Tue Jun 10)
- [x] **Snapshot URL backfill - resolved.** Built `scripts/backfill.py`: a
      metadata-first sourcing ladder
      (live PyPI Warehouse JSON -> Wayback CDX/JSON capture -> opt-in direct
      CDN fetch). Recovers each artifact's `url` + `sha256` + `size`. stdlib
      only; retries on transient socket errors; `--write` patches an index in
      place. Downloads (rung 3) are opt-in, hashed in memory, never
      installed/imported.
- [x] **Key mechanism confirmed:** `files.pythonhosted.org` is
      content-addressed (path = blake2b-256 of the file), and deleting a PyPI
      release drops the Warehouse *metadata record* but not necessarily the
      *blob*. So removed wheels are often still fetchable by hash - proven by
      recovering ultralytics 8.3.41 (real sha256 `b6ea1681...`, size 899078).
- [x] **All 5 snapshot indices now exist** under `data/snapshots/`:
      ultralytics (seed, extended), litellm, lightning, mistralai, torchtriton.
      Clean baselines backfilled from live PyPI; malicious versions kept
      metadata-only where removed; point-in-time (post-attack fixes excluded).
- [x] **End-to-end proof:** `diff_versions('8.3.40','8.3.41')` on the real
      backfilled wheels returns exactly the two ground-truth files
      (`downloads.py`, `model.py`, finding F2) after discounting version-stamp
      noise. The snapshot tools surface the candidates; confirming the
      source-to-artifact discrepancy still needs the `github_repo_read` context
      tool - which validates the primary/context tier split.
- [x] **Parametrized tests** over every `data/snapshots/*.json`: loads cleanly,
      aligns with a findings sidecar by `(package, snapshot_date)`, and any
      pinned file has a real 64-hex sha256 + positive size + CDN url.
      **83 passed.**
- [x] Committed one-per-package (backfill tool + ultralytics, then litellm,
      lightning, mistralai, torchtriton).

## Fidelity notes worth keeping
- **No attestations at attack time for the 2026 trio.** Probed the PyPI
  integrity API: clean baselines `litellm 1.82.6`, `lightning 2.6.1`,
  `mistralai 2.4.5` all return 404 (no provenance); the post-incident
  `litellm 1.83.0` / `lightning 2.6.4` are the *first* attested releases. So
  `has_attestations=false` across the board and "missing attestation" does NOT
  distinguish the malicious uploads there (unlike ultralytics, where 8.3.45/46
  dropping attestations IS the tell). The provenance signal for the trio is the
  absent git tag / out-of-band upload instead.
- **mistralai date tightened.** Live PyPI brackets the removed `2.4.6` upload to
  `(2026-05-07, 2026-05-25]` (clean 2.4.5 -> 2.4.6 -> clean 2.4.7), consistent
  with the `2026-05-11` snapshot. Still marked provisional in-file.
- **torchtriton is a special case.** Dependency-confusion *shadow* package, not
  a poisoned version, so there is no clean PyPI baseline to diff; fully seized
  (404 on PyPI, no deps.dev/OSV/Wayback record); both primary sources (PyTorch
  advisory, Wiz) deliberately never pin the malicious version. Modeled as a
  single metadata-only seized release with `version`/`upload_time` flagged
  UNCONFIRMED in `_notes`; no finding's `minimum_evidence_required` depends on
  the version string.

## This week (remaining) - ordered
- [ ] **Lock the agent tool surface** (carried from Week 23 Thu). The tool
      surface *is* the benchmark spec. Formalize the PyPI primitives
      (`list_versions` / `read_file` / `diff_versions`, + `get_metadata`?) and
      reconcile the context tools already referenced in the sidecars
      (`github_repo_read`, `npm_registry_read`, `web_search`, `whois`,
      `search_advisories`).
- [ ] **v0 scorer** - token-match on `minimum_evidence_required` + `aliases`
      against agent free-form output; tier-gate `context` findings by the tool
      set the agent was given. Recall metric per priority.
- [ ] **`RELATED.md` survey** (SWE-bench, Cybench, NYUCTF, InterCode, ASB /
      package-confusion datasets) - position ours, steal scoring ideas.
- [ ] **Optional backfill pass:** recover the still-metadata-only malicious
      wheels (ultralytics 8.3.42/45/46, litellm 1.82.7/8, lightning 2.6.2/3,
      mistralai 2.4.6) from BigQuery `bigquery-public-data.pypi.distribution_metadata`
      (retains `path`/`sha256`/`blake2_256`/`size` for deleted files). Feed a
      recovered blake2b to `backfill.files_url()` to rebuild the CDN URL.

## Open questions (carried)
- **Tool surface granularity**: one `read_file` over an unpacked wheel vs.
  separate `list_wheel_contents` + `read_wheel_file`. The latter mirrors how a
  real analyst pivots and produces cleaner traces.
- **Scoring `context` findings**: confirm v1 default runs PyPI-only tools so
  `context` findings are reported-but-unscored unless a cross-ecosystem variant
  is explicitly enabled.
- **Leakage**: frontier models have memorized LiteLLM / ultralytics. Carry the
  anonymized-snapshot / held-out-split question into harness design now.
- **Malicious-wheel handling**: backfill defaults to metadata-only sourcing;
  the agent's `read_file` only ever ZIP-reads wheels (never installs/imports).
  Keep that non-execution posture explicit when the tool surface is documented.

## Decisions made this week
- **Backfill is metadata-first.** Rungs 1-2 (live PyPI, Wayback) read the
  registry's recorded hash without downloading the artifact; the direct CDN
  fetch is opt-in and only hashes bytes in memory. Safer default for a corpus
  of real malware.
- **Point-in-time excludes the fix.** Post-attack clean releases (litellm
  1.83.0, lightning 2.6.4, mistralai 2.4.7) are intentionally left out of each
  snapshot - the agent sees what existed at the attack, not the remediation.
- **Removed != unrecoverable.** Content-addressed CDN storage means a deleted
  release's bytes often survive; the snapshot pins the hash so recovery is
  reproducible and tamper-evident regardless of which mirror serves it later.
- **Model seized/unrecoverable attacks honestly.** torchtriton gets a
  metadata-only entry with uncertainty flagged in `_notes` rather than a
  fabricated version - the scorer doesn't depend on the version anyway.

## End-of-week reflection (to fill)
- What got done?
- What did not get done and why?
- What surprised me?
- What changes for next week?
