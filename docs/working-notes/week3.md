# Week 23 (Jun 1-7, 2026) - Phase 1 closeout + Phase 2 kickoff

## Focus
Phase 1 is done. Pivot to Phase 2 (agent harness): stand up the point-in-time
PyPI snapshot mechanism, lock the agent tool surface, and scaffold the repo as a
Python package with a findings.yaml loader and a v0 scorer.

## Closed this session (Phase 1 finish)
- [x] Authored all 5 `*.findings.yaml` sidecars with the locked schema
      (`meta` block + `tier` / `priority` / `type` / `claim` /
      `minimum_evidence_required` / `aliases` / `requires_tools`).
- [x] Normalized all 5 ground-truth sections to `**[Finding N, priority]**`
      tagging with `context/` markers for cross-ecosystem findings.
- [x] Tiered-findings model adopted: `primary` = derivable from the PyPI
      snapshot (scored by default); `context` = cross-ecosystem, scored only
      when the agent has the matching `requires_tools`.
- [x] Fixed LiteLLM timeline (separated ~16:00 quarantine / exposure-end from
      the 20:15 yank + un-quarantine).
- [x] Renamed `lightning-2026-04-30.md` -> `pytorch-lightning-2026-04-30.md`;
      refreshed README repo-layout and findings.yaml description.
- [x] Recorded the schema in `_template.md`; reworded ROADMAP "variety" to
      "spread + one correlated TeamPCP cluster".

## Still open from Phase 1 (carry, not blockers)
- [ ] Pin exact upload timestamps for `mistralai==2.4.6` and the npm `@mistralai/*`
      versions from PyPI Warehouse / npm registry metadata; `mistralai`'s dates
      are still provisional ("~May 2026"). Then de-provisionalize its findings.yaml.
- [ ] Primary-source attribution per investigative signal for LiteLLM, PyTorch
      Lightning, Mistral AI (torchtriton/ultralytics already cite inline).

## This week (Phase 2 kickoff) - ordered
- [x] **Mon Jun 1** (done Wed Jun 3, slipped 2 days): Repo scaffold as a
      Python package - `pyproject.toml` (hatchling, `src/` layout, py>=3.11),
      `src/agent_invest_bench/`, `tests/` with `conftest.py`. `pytest` wired
      via `[tool.pytest.ini_options]` so `pythonpath = ["src"]` (no editable
      install needed during dev).
- [x] **Tue Jun 2** (done Wed Jun 3, slipped 1 day): `findings.yaml` loader +
      validator at `src/agent_invest_bench/findings.py`. Frozen-slots
      dataclasses (`Meta`, `Finding`, `FindingsFile`); enums for `ecosystem`,
      `tier`, `priority`, `type`; `F\d+` id regex; date parser; partition
      helpers (`.primary()` / `.context()` / `.by_id()`). Golden test over all
      5 sidecars + 19 failure-mode unit tests. **55 passed in 1.37s.**
- [x] **Wed Jun 3** (on time): **Snapshot format decided + prototyped.**
      Chose the hybrid: a small JSON index (`data/snapshots/<pkg>-<date>.json`)
      pins every visible release + canonical URL + SHA-256 + size per artifact;
      wheels are fetched lazily by `Snapshot` on first access and cached by
      hash. Built `src/agent_invest_bench/snapshot.py` exposing the three v0
      tool primitives `list_versions` / `read_file` / `diff_versions`, with an
      injectable `Fetcher` so tests run fully offline against synthetic wheels.
      Seeded `data/snapshots/ultralytics-2024-12-07.json` covering 8.3.40 -
      8.3.46 (clean baseline + four malicious releases + clean fix).
      Currently only 8.3.41 has a verified file URL (yossarian.net footnote);
      the rest are metadata-only and surface via `MetadataOnlyError` at
      `read_file` time. 13 new snapshot tests, **68 passed in 2.32s.**
- [ ] **Thu Jun 4**: **Lock the agent tool surface** - the tool surface *is*
      the benchmark spec. Draft signatures and reconcile names with the
      `requires_tools` already referenced in the sidecars
      (`github_repo_read`, `npm_registry_read`, `web_search`) plus the PyPI
      primitives (`get_metadata`, `list_versions`, `read_file`,
      `diff_versions`, `whois`, `search_advisories`).
- [ ] **Fri Jun 5**: v0 scorer - token-match on `minimum_evidence_required` +
      `aliases` against agent free-form output; tier-gate `context` findings by
      the tool set the agent was given. Recall metric per priority.
- [ ] **Sat Jun 6**: `RELATED.md` survey (SWE-bench, Cybench, NYUCTF, InterCode,
      ASB / package-confusion datasets) - position ours, steal scoring ideas.
- [ ] **Sun Jun 7**: end-of-week reflection.

## Open questions
- **Snapshot URL backfill**: only `ultralytics==8.3.41` has a verified
  `files.pythonhosted.org` URL preserved in the published research. The other
  three malicious releases (8.3.42, 8.3.45, 8.3.46) and the clean baselines
  need URL + SHA-256 backfill from Sigstore transparency log entries and/or
  Internet Archive captures before `read_file` / `diff_versions` work on them.
  Same gap will repeat for every other attack snapshot. Defer to a dedicated
  backfill pass once the tool surface is locked Thu.
- **Tool surface granularity**: one `read_file` over an unpacked wheel vs.
  separate `list_wheel_contents` + `read_wheel_file`. The latter mirrors how a
  real analyst pivots and produces cleaner traces.
- **Scoring `context` findings**: confirm v1 default runs PyPI-only tools so
  `context` findings are reported-but-unscored unless a cross-ecosystem variant
  is explicitly enabled.
- **Leakage**: frontier models have memorized LiteLLM / ultralytics. Carry the
  anonymized-snapshot / held-out-split question into the harness design now so
  it is not bolted on later.

## Decisions made this week
- **Build backend = hatchling, `src/` layout, Python >=3.11.** Avoids
  setup.py boilerplate; `src/` keeps imports honest (tests cannot
  accidentally import via cwd).
- **pyyaml is the only runtime dep.** Schema is small enough that hand-rolled
  validation with stdlib `dataclasses` + frozensets beats pulling in pydantic
  for one file. Re-evaluate if a second schema lands.
- **Validator enforces tier ↔ requires_tools symmetry both ways.** `context`
  must declare `requires_tools`; `primary` must not. Catches drift in either
  direction (mis-tagged context, leaked-in tool requirement).
- **`F\d+` id regex + sequentiality check.** Findings must be `F1..Fn` in
  order. Pinned now so scorer output is stable across runs.
- **`snapshot_date` is in `[disclosure_date - 1, disclosure_date + 14]`.**
  Sanity guard against typos; ultralytics legitimately snapshots
  `disclosure + 3` to cover all four bad versions.
- **Snapshot format = hybrid (JSON index + lazy wheel cache).** The index is
  checked into `data/snapshots/`; wheel bytes are fetched on demand and
  cached by SHA-256 under `~/.cache/agent-invest-bench/wheels/`. Keeps the
  repo small, keeps `diff_versions` byte-faithful, keeps the fetcher
  injectable so CI runs offline. Yanked / removed releases are still pinned
  as long as `files.pythonhosted.org` resolves them (ultralytics 8.3.41
  proves this is the common case).
- **v0 agent tool surface = `list_versions` / `read_file` / `diff_versions`.**
  Locked Wed by the `Snapshot` API shape; Thu's task is to formalize the
  signatures and add the non-PyPI tools (`github_repo_read`,
  `npm_registry_read`, `web_search`, `whois`, `search_advisories`).

## End-of-week reflection (to fill Sunday)
- What got done?
- What did not get done and why?
- What surprised me?
- What changes for next week?
