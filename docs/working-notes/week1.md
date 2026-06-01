# Week 21 (May 18–24, 2026)

## Focus
Phase 1 — documenting attacks in structured format. Foundational scope
and methodology locked in.

## Tasks

- [x] Wed May 20: Create public GitHub repo with stub README, LICENSE,
      .gitignore. Star own repo. Add description and topics.
- [x] Thu May 21: LiteLLM 2026-03-24 attack writeup committed at
      `docs/attacks/litellm-2026-03-24.md`.
- [ ] Fri May 22: Add primary-source attribution to each investigative
      signal in the LiteLLM writeup. Commit ROADMAP.md to repo root and
      this working-notes file.
- [ ] Sat May 23: Research and pick the 2 historical attacks for slots
      4 and 5 (one from 2024–2025, one earlier if possible). Document
      reasoning in this file under "Decisions made this week." Begin
      Axios — wait, Axios is npm, out of scope. Begin PyTorch Lightning
      (April 30, 2026) writeup at `docs/attacks/pytorch-lightning-2026-04-30.md`.
- [ ] Sun May 24: Complete PyTorch Lightning writeup with
      primary-source attribution on the investigative signals section.
      Fill in end-of-week reflection.

## Decisions made this week

- **Project scope: package ecosystems, not single-campaign.** Benchmark
  framing is generic supply chain investigation across varied threat
  actors, not tracking one specific campaign (e.g. TeamPCP).
- **Ecosystem: PyPI only for v1.** npm and GitHub Actions documented
  as future work in `docs/related-attacks/` but not part of the
  benchmark dataset.
- **Attack count: 5.** Locked. No expansion in v1.
- **Agent harness: direct LLM SDK, no framework.** Full control over
  trace data for capability health measurement.
- **AI use methodology:** Acceptable for factual extraction
  (timelines, IoCs, mechanism). Investigative signals section requires
  primary-source attribution for each signal.
- **Attack selection so far:**
  - Slot 1: LiteLLM (PyPI, March 24, 2026) — TeamPCP — done
  - Slot 2: PyTorch Lightning (PyPI, April 30, 2026) — next
  - Slot 3: mistralai or guardrails-ai (PyPI, May 11–12, 2026) — TBD
  - Slot 4: TBD — 2024–2025, different actor — to research Saturday
  - Slot 5: TBD — older (2022–2023), classic mechanism — to research Saturday

## Open questions

- Exact YAML schema for `.findings.yaml` sidecar files. Defer until
  attack #2 is drafted — schema should be designed against ≥2 examples,
  not 1.
- How to implement point-in-time PyPI snapshots reliably. Defer to
  Week 23.
- Will mistralai vs guardrails-ai be a better fit for slot 3? Both
  are May 11–12 TeamPCP. Decide while drafting.

## Notes / links to follow up on

- Mini Shai-Hulud / TeamPCP cross-ecosystem propagation pattern —
  documented as future work, not in v1 scope.
- GitHub Actions imposter commit attack (May 19, 2026) — interesting
  but out of scope. May add to `docs/related-attacks/` later.
- Thinking Machines human-AI interactivity grants — saved to
  `docs/future-reading.md`, not on critical path.

## End-of-week reflection

- **What got done?** LiteLLM writeup landed; scope/methodology locked (PyPI-only,
  5 attacks, direct-SDK harness, primary-source attribution on signals).
- **What did not get done and why?** Per-signal source attribution and the
  findings.yaml schema slipped — deliberately deferred until ≥2 writeups existed
  to design the schema against real examples.
- **What surprised me?** Three of the strongest recent PyPI incidents are the
  same TeamPCP actor; turned that overlap into a feature (correlated cluster)
  rather than fighting it for actor diversity.
- **What changes for next week?** Draft the remaining four writeups first, then
  do schema + attribution as a batch across all five.
