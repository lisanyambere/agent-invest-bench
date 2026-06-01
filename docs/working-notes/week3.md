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
- [ ] **Mon Jun 1**: Repo scaffold as a Python package - `pyproject.toml`,
      `src/agent_invest_bench/`, `tests/`. Unblocked now that the findings
      schema is stable.
- [ ] **Tue Jun 2**: `findings.yaml` loader + validator - parse `meta` +
      `findings`, validate enums (`tier`, `priority`, `type`), assert every
      `context` finding has `requires_tools`. Golden test over all 5 sidecars.
- [ ] **Wed Jun 3**: **Decide snapshot format** (open question, see Decisions).
      Options: ship reconstructed PyPI tarballs vs. a JSON index + on-demand
      fetch from web.archive.org / ecosystems.dev. Prototype the chosen path
      for one package (`ultralytics`, cleanest).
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
- **Snapshot format** (decide Wed): tarball replay vs. JSON-index + on-demand
  fetch. Leaning JSON-index for storage/leakage reasons, but file diffs
  (`diff_versions`, the `.pth` / `_runtime/` tells) need real artifact bytes -
  may need a hybrid (metadata index + lazily cached wheels).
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
- (fill as they land)

## End-of-week reflection (to fill Sunday)
- What got done?
- What did not get done and why?
- What surprised me?
- What changes for next week?
