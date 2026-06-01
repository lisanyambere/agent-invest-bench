# agent-invest-bench

A benchmark for evaluating LLM agents on investigative reasoning over software
supply chain attacks. Given a point-in-time snapshot of package ecosystem
metadata, can an agent surface real, already-disclosed malicious patterns?

**Status:** WIP. Currently assembling source material on individual incidents
(see `docs/attacks/`) before building the eval harness.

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

1. **Phase 1 (current)** — corpus of attack writeups + structured findings
   YAML.
2. **Phase 2** — snapshot reconstruction (point-in-time PyPI/npm metadata),
   agent tool surface, eval harness, scoring against findings YAML.
3. **Phase 3** — leakage mitigation (held-out / anonymized splits) and a
   baseline agent.
