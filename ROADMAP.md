# Roadmap

## Vision

A benchmark for evaluating LLM agents on investigative reasoning over
real software supply chain attacks. Existing supply chain security tools
detect known malicious patterns through classification. Investigative
analyst work — finding new patterns, connecting weak signals across
maintainer, dependency, and version history — is what agents could do
but has not been rigorously measured.

## Approach

Given a point-in-time snapshot of PyPI metadata, an agent is given
investigative tools and asked to surface anything suspicious. Ground
truth is constructed from real, already-disclosed attacks across
multiple threat actors and time periods. Scoring measures recall on
seeded findings, the reasoning paths agents take, and which
interventions improve investigative depth.

## Scope (v1)

**In scope:**
- PyPI ecosystem only
- 5 real disclosed attacks as ground truth, selected for spread in time
  period (2022, 2024, 2026) and attack mechanism (dependency confusion,
  CI cache poisoning, stolen-token publish, import-time stealers), plus one
  deliberately correlated cluster: three of the five (LiteLLM, PyTorch
  Lightning, Mistral AI) share the TeamPCP / Mini Shai-Hulud actor, kept so
  the benchmark can also measure cross-attack reasoning
- Direct LLM SDK with tool use (no framework — LangGraph, smolagents, etc.)
- Single-agent baselines; multi-agent variants if time permits
- Point-in-time PyPI metadata snapshots

**Out of scope for v1, documented as future work:**
- npm and GitHub Actions ecosystems
- Cross-ecosystem investigation (e.g. Mini Shai-Hulud / TeamPCP
  propagation patterns)
- Synthetic attack generation
- Adversarial agent scenarios

## Phases

### Phase 1 — Foundation (Weeks 1–3)
Document 5 real PyPI supply chain attacks in a structured format with
primary-source attribution. Build the point-in-time PyPI metadata
snapshot mechanism. Define benchmark task shape and scoring schema.

### Phase 2 — Agent Harness (Weeks 4–6)
Build the agent investigation system using direct LLM SDKs. Define
investigative tools (package metadata, dependencies, maintainer info,
package files, version history). Build the evaluation harness. Run
initial baselines across major models.

### Phase 3 — Investigation & Iteration (Weeks 7–11)
Test interventions: prompting strategies, planning stages, decomposition,
reflection loops, single vs multi-agent variants. Document what
moves the needle and what does not.

### Phase 4 — Writeup & Release (Weeks 12–16)
Repo polish, reproduction documentation, paper-style writeup.

## Methodology

Ground truth is constructed from publicly disclosed postmortems by
authoritative sources (Sonatype, Aqua Security, Okta, Kaspersky, official
project advisories, etc.). Each investigative signal in the ground truth
is annotated with the primary source establishing its pre-disclosure
visibility, to distinguish real signals from hindsight reconstruction.
AI tooling is used for factual extraction (timelines, IoCs, attack
mechanisms) under human review; the benchmark's evaluative core —
investigative signals — is grounded in primary-source evidence.

## Status

Phase 1 in progress. See `docs/working-notes/` for current week.
