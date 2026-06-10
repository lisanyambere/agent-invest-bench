# agent-invest-bench

A benchmark for evaluating LLM agents on investigative reasoning over software
supply chain attacks. Given a point-in-time snapshot of package ecosystem
metadata, can an agent surface real, already-disclosed malicious patterns?

**Status:** WIP, Phase 2. The five-attack corpus (writeups + findings YAML) is
complete, and each attack now has a point-in-time PyPI snapshot index under
`data/snapshots/`. Next up: locking the agent tool surface and a v0 scorer.

## Repo layout

```
docs/
  attacks/
    _template.md                          # canonical structure for attack writeups
    litellm-2026-03-24.md                 # LiteLLM PyPI compromise (TeamPCP)
    litellm-2026-03-24.findings.yaml      # machine-scorable ground truth
    pytorch-lightning-2026-04-30.md       # PyTorch Lightning PyPI compromise (TeamPCP)
    pytorch-lightning-2026-04-30.findings.yaml
    mistralai-2026-05-11.md               # Mistral AI SDK compromise (TeamPCP / Mini Shai-Hulud)
    mistralai-2026-05-11.findings.yaml
    ultralytics-2024-12-04.md             # ultralytics CI cache-poisoning + token theft
    ultralytics-2024-12-04.findings.yaml
    torchtriton-2022-12-30.md             # torchtriton dependency confusion
    torchtriton-2022-12-30.findings.yaml
  working-notes/                          # weekly dev log
data/
  snapshots/                              # one point-in-time PyPI index per attack
    <package>-<YYYY-MM-DD>.json
src/agent_invest_bench/
  findings.py                             # findings.yaml loader + validator
  snapshot.py                             # snapshot index + lazy wheel cache + agent tools
scripts/
  backfill.py                             # recover snapshot file URLs/hashes (PyPI/Wayback/CDN)
tests/                                    # offline pytest suite
```

The v1 corpus is five PyPI attacks chosen for spread across time (2022, 2024,
2026) and mechanism (dependency confusion, CI cache poisoning, stolen-token
publish, import-time stealers). Three of the five (LiteLLM, PyTorch Lightning,
Mistral AI) are the same TeamPCP / Mini Shai-Hulud actor — kept deliberately as
a correlated cluster so the benchmark can also measure cross-attack reasoning.

## Attack writeup conventions

Each disclosed incident gets two files under `docs/attacks/`:

- `<package>-<YYYY-MM-DD>.md` — human-readable analysis. Required sections,
  in order: Summary, Timeline, Attack mechanism, Indicators of compromise,
  Investigative signals available before disclosure, Ground truth for
  benchmark, Sources.
- `<package>-<YYYY-MM-DD>.findings.yaml` — machine-scorable mirror of the
  Ground-truth section, used by the eval harness (Phase 2). Each finding has a
  `tier` (`primary` = derivable from the PyPI snapshot and scored by default;
  `context` = cross-ecosystem, scored only when the agent is given the matching
  `requires_tools`), a `priority`, a `type`, a one-line `claim`,
  `minimum_evidence_required` tokens, and `aliases`. Authored for all five
  corpus attacks.

See `docs/attacks/_template.md` for the canonical structure and inline
conventions (UTC timestamps, primary-source preference, signal-strength
labelling, etc.).

## Snapshots

Each attack has a point-in-time PyPI index at
`data/snapshots/<package>-<YYYY-MM-DD>.json` that pins the agent's view of the
package to the attack window, independent of what PyPI exposes today. Each
release entry records its upload time, yanked status, attestation status, and
per-artifact `url` + `sha256` + `size`. At runtime, `Snapshot` (in
`snapshot.py`) lazily fetches wheels, verifies them against the pinned hash,
caches them by SHA-256, and exposes the agent tools `list_versions`,
`read_file`, and `diff_versions`. Wheels are only ever read as inert ZIP
archives — never installed or imported.

Clean baselines are backfilled from the live PyPI Warehouse JSON. Malicious
releases are usually removed from PyPI, so they are kept *metadata-only*
(visible in `list_versions`, raising `MetadataOnlyError` on read) until their
bytes are recovered. `scripts/backfill.py` automates that recovery with a
metadata-first sourcing ladder (live PyPI → Wayback JSON capture → opt-in
direct CDN fetch), exploiting the fact that `files.pythonhosted.org` is
content-addressed and often still serves a deleted release's bytes by hash.

## Sourcing

Writeups draw on primary sources where possible:

- Project / vendor official advisories (e.g. `docs.litellm.ai`,
  `aquasec.com`).
- First-party technical analyses from domain experts (e.g. FutureSearch,
  Sonatype, Okta Threat Intelligence, Kaspersky GReAT).
- Registry metadata (PyPI Warehouse JSON, npm registry, OSV.dev) and
  public repository state (GitHub tags, releases, workflows).

Secondary aggregators are cited only where they add detail not present in
primaries.

## Roadmap

1. **Phase 1 (done)** — corpus of attack writeups + structured findings
   YAML.
2. **Phase 2 (current)** — snapshot reconstruction (point-in-time PyPI/npm
   metadata) — done across the corpus; agent tool surface, eval harness, and
   scoring against findings YAML next.
3. **Phase 3** — leakage mitigation (held-out / anonymized splits) and a
   baseline agent.
