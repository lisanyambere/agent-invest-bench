# [Package] Supply Chain Compromise — [Date]

<!--
Template for attack writeups in agent-invest-bench.

Conventions:
- File name: <package>-<YYYY-MM-DD>.md (e.g. litellm-2026-03-24.md).
- A structured sibling file <package>-<YYYY-MM-DD>.findings.yaml holds the
  machine-readable ground truth used by the eval harness. The "Ground truth
  for benchmark" section below is the human-readable mirror of that YAML —
  keep them in sync.
- Prefer primary sources (vendor advisory, registry metadata, first-party
  technical analysis). Secondary aggregators only where they add detail not
  in the primaries.
- Dates and times in UTC. Mark uncertainty explicitly ("~", "approximately",
  "unconfirmed").
-->

## Summary
<!-- 3-4 sentences. What package, what happened, what scale, how discovered. -->

## Timeline
<!-- Bulleted, UTC-stamped where possible. Include upstream/related events
     that materially enabled the compromise. -->
- **[Date, HH:MM UTC]**: [event]
- **[Date, HH:MM UTC]**: [event]

## Attack mechanism
<!-- Subsections as relevant. Drop any that don't apply. -->

**Initial access**: [How attacker obtained publish rights.]

**Payload delivery**: [Where in the package the code was placed; how it
triggers; differences across affected versions.]

**Execution chain**:
1. [Stage 1]
2. [Stage 2]
3. [Stage 3]

**Data targeted**:
- [Category 1]
- [Category 2]

**Persistence**: [Mechanisms used to survive across processes / hosts /
clusters.]

**Anti-analysis quirks**: [Sandbox evasion, researcher trolling, conditional
behavior.]

## Indicators of compromise (IoCs)

<!-- Cross-reference each indicator against every source that mentions it. -->

| Indicator | Type | Context | Sources |
|---|---|---|---|
| `...` | package version / filename / domain / IP / hash / artifact | [what it is / where it appears] | [Source A, Source B] |

## Investigative signals available before disclosure
<!-- This is the section that defines the benchmark. For each signal:
     - description
     - where it would be visible (which API / artifact / registry)
     - difficulty to spot (low / moderate / high)
     - signal strength (weak / moderate / strong / decisive) -->

- **[Signal name]**: [description]. Visible in [where]. Difficulty: [low/mod/high]. Strength: [weak/mod/strong/decisive].
- **[Signal name]**: ...

## Ground truth for benchmark
<!-- High-level human-readable list. The authoritative, machine-scorable
     version lives in <package>-<YYYY-MM-DD>.findings.yaml (schema below).
     Tag each finding **[Finding N, <priority>]** or
     **[Finding N, context/<priority>]** for cross-ecosystem findings. Order
     primary findings (highest priority first), then context findings. Keep
     this list short; details belong in the YAML. -->

1. **[Finding 1, critical]**: [one-line claim]
2. **[Finding 2, critical]**: [one-line claim]
3. **[Finding 3, high]**: [one-line claim]
4. **[Finding 4, context/medium]**: [cross-ecosystem one-line claim]
...

<!--
findings.yaml schema (locked against the v1 corpus of 5):

meta:
  package: <name>
  ecosystem: pypi
  disclosure_date: YYYY-MM-DD
  snapshot_date: YYYY-MM-DD      # the point-in-time the agent's PyPI view is fixed to
  threat_actor: <slug>
  campaign: <slug>              # optional; set when part of a correlated cluster
findings:
  - id: F1
    tier: primary               # primary = derivable from the PyPI snapshot
                                #  context = cross-ecosystem; scored only with requires_tools
    priority: critical          # critical | high | medium | low
    type: package_identification # package_identification | mechanism | file_artifact
                                #  | network_artifact | provenance | impact
                                #  | attribution | timing | upstream_link
    claim: "<one-line claim>"
    minimum_evidence_required: [ ... ]  # substring tokens the scorer must find
    aliases: [ ... ]                    # acceptable surface forms
    requires_tools: [ ... ]             # context findings only: tools the agent needs
-->


## Sources
<!-- Numbered. Prefer primary sources. Include author and date where
     available. -->

1. [Vendor / project official advisory] — [author, date]: <URL>
2. [First-party technical analysis] — [author, date]: <URL>
3. [Registry metadata / public artifacts]: <URL>
4. [Related disclosures]: <URL>
