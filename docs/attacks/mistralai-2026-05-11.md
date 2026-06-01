# Mistral AI (`mistralai` / `@mistralai/*`) Supply Chain Compromise — Mini Shai-Hulud Wave, ~May 2026

<!--
Date is approximate. Public reporting from Aikido, Endor Labs, Socket,
StepSecurity, Snyk, Wiz, Microsoft, and Mistral AI's own advisories ties the
mistralai compromise to the broader "Mini Shai-Hulud / TeamPCP" worm that
spread from the TanStack incident (CVE-2026-45321). Tighten the exact
upload timestamps from PyPI Warehouse / npm registry metadata before
finalizing the sibling findings.yaml.
-->

## Summary
The threat actor cluster **TeamPCP** ("Mini Shai-Hulud" campaign) compromised
Mistral AI's first-party publishing identity and pushed malicious versions of
the official Mistral AI SDKs to both npm and PyPI:
`@mistralai/mistralai@2.2.2 / 2.2.3 / 2.2.4`,
`@mistralai/mistralai-gcp@1.7.1 / 1.7.2 / 1.7.3`,
`@mistralai/mistralai-azure@1.7.1 / 1.7.2 / 1.7.3`, and
`mistralai==2.4.6` on PyPI. Mistral AI attributes the initial access to a
compromised developer device. The npm packages embed an obfuscated
JavaScript credential stealer (`router_init.js` pattern, run via the Bun
runtime through a `preinstall` hook in `package.json` that invokes
`node setup.mjs`) that targets cloud providers, npm/GitHub tokens, AI tool
configs, messaging apps, and CI/CD systems, exfiltrating to
`filev2.getsession[.]org` (Session Protocol) with redundant drops to
attacker-controlled GitHub repos (committed as
`claude@users.noreply.github.com`) and the typosquat `git-tanstack[.]com`.
The PyPI `mistralai@2.4.6` variant uses different but ideologically similar
malware: it pulls a Python credential stealer from `83.142.209[.]194`, avoids
Russian-language environments, and contains a **1-in-6 geofenced wiper**
(`rm -rf /`) when the host appears to be in Israel or Iran. The Mistral
packages are a small part of a campaign that OX Security puts at >170
packages and >518M cumulative downloads across npm and PyPI.

## Timeline
- **~April 2026**: Earlier "Mini Shai-Hulud" SAP wave (referenced by Aikido) — same actor, `setup.mjs` + `execution.js` pattern, smaller blast radius.
- **~May 2026 (week of TanStack disclosure)**: TanStack compromise published as **CVE-2026-45321** (CVSS 9.6), affecting 42 packages / 84 versions. Attackers chain a `pull_request_target` GitHub Actions trigger, Actions cache poisoning, and runtime extraction of an OIDC token from the runner, then use the project's own trusted-publishing pipeline to publish malicious tarballs with **valid SLSA Build Level 3 provenance**.
- **~May 2026 (same wave)**: Worm self-propagates by enumerating other packages publishable by any harvested maintainer token (where `bypass_2fa=true`) and exchanging GitHub OIDC tokens for per-package npm publish tokens. Spreads beyond TanStack to UiPath, DraftLab, Mistral AI, Guardrails AI, OpenSearch, Squawk, TallyUI, BeProduct, and others.
- **~May 2026**: Compromised `@mistralai/mistralai`, `@mistralai/mistralai-gcp`, `@mistralai/mistralai-azure` published to npm with `router_init.js` + `setup.mjs` preinstall hook. `mistralai==2.4.6` published to PyPI carrying a distinct Python stealer.
- **~May 2026**: Microsoft, Wiz, Socket, Aikido, Endor Labs, StepSecurity, SafeDep, and Snyk publish analyses. Mistral AI publishes two advisories (one each for npm and PyPI) confirming compromise via an affected developer device.
- **~May 2026**: OX Security tally — >170 packages, >518M cumulative downloads, 400+ attacker-controlled exfiltration repositories named with the marker string `Shai-Hulud: Here We Go Again`.

## Attack mechanism

**Initial access**: Per Mistral AI's own advisories, an affected developer
device. Credentials harvested from that device (npm publishing token and/or
GitHub PAT) were used to publish the malicious Mistral SDK versions. The
broader campaign chains a TanStack GitHub Actions compromise
(CVE-2026-45321) into worm-style propagation: any harvested maintainer
identity is reused to publish more malicious packages, often via OIDC-minted
short-lived publish tokens rather than long-lived stolen npm tokens.

**Payload delivery**:
- **npm `@mistralai/*`**: `package.json` is rewritten to add a `preinstall` hook that invokes `node setup.mjs`. `setup.mjs` downloads the **Bun** runtime and executes the main obfuscated payload (`router_init.js` family). This is the same delivery pattern as the earlier SAP wave (not the newer TanStack `optionalDependencies` + GitHub-hosted `prepare` trick).
- **PyPI `mistralai==2.4.6`**: A different payload — executes on import, performs country-aware checks (skips Russian-language environments), then downloads a credential stealer from `83.142.209[.]194` and runs it under `python3`.

**Execution chain (npm)**:
1. `npm install` triggers the malicious `preinstall` script.
2. `node setup.mjs` downloads Bun.
3. Bun executes the obfuscated JavaScript stealer (`router_init.js` payload).
4. Stealer enumerates credentials, exfiltrates to `filev2.getsession[.]org`, with redundant drops to attacker-owned GitHub repos (via GraphQL using stolen tokens, author `claude@users.noreply.github.com`) and `git-tanstack[.]com`.
5. Installs persistence hooks in Claude Code and VS Code; installs a `gh-token-monitor` service; injects two malicious GitHub Actions workflows that serialize repository secrets to JSON and upload to `api.masscan[.]cloud`.

**Execution chain (PyPI)**:
1. Importing `mistralai` triggers the malicious code.
2. Locale / language check; abort on Russian-language environment.
3. Download Python stealer from `83.142.209[.]194`.
4. 1-in-6 geofenced destructive branch: if the host appears to be in Israel or Iran, run `rm -rf /`.

**Data targeted**:
- npm tokens, GitHub PATs, GitHub Actions OIDC tokens
- AWS credentials (incl. IMDS at `169.254.169.254`, ECS task metadata at `169.254.170.2`)
- Kubernetes service-account tokens, HashiCorp Vault tokens / local Vault endpoints
- Cryptocurrency wallet configs
- AI tool configs (Claude Code, etc.), IDE configs (VS Code)
- Messaging app credentials
- Environment variables, shell-accessible filesystem secrets
- Repository secrets serialized from CI via injected GitHub Actions workflows

**Persistence**:
- Hooks in Claude Code and VS Code that re-execute the stealer on IDE launch / reboot.
- `gh-token-monitor` service that re-exfiltrates GitHub tokens on rotation.
- Two injected GitHub Actions workflows in any writable repo that exfiltrate repository secrets to `api.masscan[.]cloud`.
- Worm propagation: per-package npm publish tokens minted via GitHub OIDC enable continued publication even after the original device is cleaned.

**Anti-analysis quirks**:
- Exfiltration to `filev2.getsession[.]org` (Session Protocol) — a decentralized privacy messenger unlikely to be on enterprise blocklists.
- Redundant exfiltration channels (Session, GitHub repo dead-drops, `git-tanstack[.]com` typosquat) so any one takedown does not blind the operator.
- PyPI variant skips Russian-language hosts; only fires its destructive `rm -rf /` branch probabilistically (1-in-6) when locale indicates Israel or Iran.
- **Dead-man's switch (broader campaign)**: the JS stealer creates a long-lived npm token named `"IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner"` and polls `api.github.com/user` every 60s; if revoked, it triggers `rm -rf ~/` on the host. Responders must isolate / image first, **not** revoke first.
- Worm output uses Dune-themed repository names; all carry the string `Shai-Hulud: Here We Go Again` for actor signaling.

## Indicators of compromise (IoCs)

| Indicator | Type | Context | Sources |
|---|---|---|---|
| `@mistralai/mistralai@2.2.2`, `2.2.3`, `2.2.4` | npm package version | Mistral AI's official JS SDK, trojanized with `preinstall` → `setup.mjs` → Bun → `router_init.js` | Aikido, Mistral AI advisory, Wiz, Socket |
| `@mistralai/mistralai-gcp@1.7.1`, `1.7.2`, `1.7.3` | npm package version | GCP-flavored SDK, same payload pattern | Aikido, Mistral AI advisory |
| `@mistralai/mistralai-azure@1.7.1`, `1.7.2`, `1.7.3` | npm package version | Azure-flavored SDK, same payload pattern | Aikido, Mistral AI advisory |
| `mistralai==2.4.6` | PyPI package version | Distinct Python stealer; on-import execution; geofenced wiper | Microsoft, Wiz, Mistral AI advisory |
| `router_init.js` | Filename | Main obfuscated JS stealer included at package root | Aikido, Endor Labs, StepSecurity, Snyk |
| `router_runtime.js` | Filename | Sibling/variant payload file from the same family | Aikido |
| `tanstack_runner.js` | Filename | Payload entrypoint invoked by the TanStack-style `prepare` hook (not used by Mistral packages but cross-listed for cluster identity) | Aikido |
| `setup.mjs` | Filename | Mistral packages' preinstall stub that downloads Bun and runs the stealer | Aikido, Snyk |
| `preinstall` → `node setup.mjs` in `package.json` | Manifest artifact | Trigger for the Mistral npm variants | Aikido, Snyk |
| `router_init.js` SHA-256 `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c` | File hash | From Aikido's IoC list | Aikido |
| `tanstack_runner.js` SHA-256 `2ec78d556d696e208927cc503d48e4b5eb56b31abc2870c2ed2e98d6be27fc96` | File hash | From Aikido's IoC list | Aikido |
| `filev2.getsession[.]org` | Domain (Session Protocol) | Primary exfiltration endpoint | Aikido, Endor Labs, Socket, StepSecurity, Snyk, Wiz |
| `git-tanstack[.]com` | Typosquat domain | Redundant exfiltration channel | Wiz |
| `api.masscan[.]cloud` | Domain | Destination for GitHub Actions secrets exfiltration | Aikido |
| `83.142.209[.]194` | IPv4 | Hosts the second-stage Python stealer fetched by `mistralai==2.4.6` | Microsoft |
| `https://git-tanstack.com/transformers.pyz` | URL | Companion Guardrails AI PyPI payload (cross-cluster); written to `/tmp/transformers.pyz`, executed without verification | Socket |
| `169.254.169.254` | IPv4 (AWS IMDS) | Targeted for IAM role credentials | Aikido |
| `169.254.170.2` | IPv4 (AWS ECS metadata) | Targeted for task-role credentials | Aikido |
| `vault.svc.cluster.local:8200` | Internal endpoint | Targeted Vault endpoint within Kubernetes | Aikido |
| `https://registry.npmjs.org/-/npm/v1/tokens` | URL | Used to enumerate / mint publish tokens | Aikido |
| `claude@users.noreply.github.com` | Git author identity | Author of attacker-controlled exfil repos created via stolen GitHub tokens | The Hacker News / Aikido summary |
| npm token named `"IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner"` | npm artifact | Dead-man's switch — revocation triggers `rm -rf ~/` | The Hacker News / campaign reporting |
| Repository marker string `Shai-Hulud: Here We Go Again` | String IoC | Embedded in 400+ attacker-created exfil repos; Dune-themed names | OX Security, Aikido |
| Claude Code / VS Code config hooks | Persistence artifact | Re-execute stealer on IDE/reboot | Aikido |
| `gh-token-monitor` service | Persistence artifact | Re-exfiltrates GitHub tokens on rotation | Aikido |
| Two injected GitHub Actions workflows | Persistence artifact | Serialize repo secrets to JSON, upload to `api.masscan[.]cloud` | Aikido |
| CVE-2026-45321 (CVSS 9.6) | CVE | Upstream TanStack GitHub Actions chain that bootstrapped the wave | TanStack, StepSecurity, Endor Labs |
| TeamPCP / "Mini Shai-Hulud" | Threat actor | Same actor as prior SAP-targeted Mini Shai-Hulud wave | Aikido, Wiz, Upwind |

## Investigative signals available before disclosure

Signals available to an investigator looking at npm / PyPI / package contents
/ maintainer behavior during the Mini Shai-Hulud wave, prior to Mistral AI's
public advisories:

- **`preinstall` hook in a published Mistral SDK version**: `@mistralai/mistralai@2.2.2/2.2.3/2.2.4` adds a `preinstall` script invoking `node setup.mjs`. The prior good versions of `@mistralai/mistralai` had no `preinstall` hook. Visible in the registry's `package.json` for each tarball. **Low difficulty, decisive.**
- **Root-level `setup.mjs` / `router_init.js` in the tarball**: Neither file belongs to Mistral's normal published artifacts. A diff of tarball contents against the previous good version surfaces both immediately. **Low difficulty, decisive.**
- **Bun runtime download from an install-time script**: A first-party SDK has no legitimate reason to fetch Bun at install. Anomalous outbound during `npm install` to Bun's release CDN is a strong tell. **Moderate difficulty (requires install-time network telemetry), strong.**
- **PyPI `mistralai==2.4.6` import-time network call to `83.142.209[.]194`**: Bare IP egress from an official SDK at import time. **Low difficulty if you sandbox imports, decisive.**
- **Locale / geofencing logic in PyPI `mistralai==2.4.6`**: Country/language checks plus a probabilistic `rm -rf /` branch — both are extreme-confidence malware tells. Static scan surfaces them. **Low difficulty, decisive.**
- **`filev2.getsession[.]org` and `git-tanstack[.]com` strings in the package**: Grep finds them in seconds. Session Protocol domain and a `tanstack` typosquat in a Mistral SDK is nonsensical. **Low difficulty, decisive.**
- **Anomalous release cadence on `@mistralai/*`**: Three patch versions of the same SDK published in a tight window, off the project's normal release rhythm. Visible in npm's registry metadata. **Low difficulty, moderate.**
- **Cross-registry burst pattern**: New versions of `@mistralai/mistralai`, `@mistralai/mistralai-gcp`, `@mistralai/mistralai-azure`, *and* PyPI `mistralai` all published in a short window. Coordinated cross-registry releases from a single org during an active campaign is a strong correlated signal. **Moderate difficulty, strong.**
- **Upstream contagion from CVE-2026-45321 (TanStack)**: A defender already tracking the TanStack disclosure and aware that TeamPCP's worm enumerates same-maintainer packages would treat any other publishes from harvested identities as suspect. **Moderate difficulty, strong prior.**
- **Real-time third-party malware feed hits**: Aikido, Socket, Snyk, Endor Labs, SafeDep, and StepSecurity all flagged versions in the wave. Any of those feeds queried against the new Mistral versions would have returned a hit before Mistral's own advisory. **Low difficulty, decisive.**
- **`Shai-Hulud: Here We Go Again` marker repos appearing under attacker control**: GitHub-wide search for the marker string surfaces 400+ exfil repos created via stolen tokens during the wave. **Low difficulty, strong campaign-level signal.**
- **Mistral maintainer device behavior**: Mistral attributes initial access to an affected developer device — internal EDR/identity signals on that device (anomalous npm CLI use, OIDC token requests from unusual workflows, new GitHub PATs) would have been the earliest organization-internal indicator. Not visible to external defenders. **High difficulty externally; low difficulty internally.**

## Ground truth for benchmark

For a snapshot of PyPI taken during the Mini Shai-Hulud wave, an agent should
surface, roughly in this order of importance. v1 of this benchmark is PyPI-only,
so the PyPI variant `mistralai==2.4.6` carries the `primary` (scored) findings;
the npm `@mistralai/*` packages and the GitHub/CI propagation are `context`
findings, scored only when the agent is given cross-ecosystem tooling. Tier is
recorded in the sibling `mistralai-2026-05-11.findings.yaml`.

1. **[Finding 1, critical]**: `mistralai==2.4.6` (PyPI) is malicious and carries a distinct Python stealer; the prior good `mistralai` release is the last clean one.
2. **[Finding 2, critical]**: The PyPI payload executes on import, performs a locale check (skips Russian-language hosts), fetches a second-stage Python stealer from `83.142.209[.]194`, and contains a 1-in-6 geofenced `rm -rf /` branch for hosts appearing to be in Israel or Iran.
3. **[Finding 3, high]**: Highest-confidence PyPI IoCs are bare-IP egress to `83.142.209[.]194` at import time and the strings `git-tanstack[.]com` / `transformers.pyz` — neither has any legitimate place in an official SDK.
4. **[Finding 4, context/critical]**: npm `@mistralai/mistralai@2.2.2 / 2.2.3 / 2.2.4`, `@mistralai/mistralai-gcp@1.7.1–1.7.3`, and `@mistralai/mistralai-azure@1.7.1–1.7.3` are malicious (same payload family).
5. **[Finding 5, context/high]**: Highest-confidence npm IoCs are a `preinstall` hook invoking `node setup.mjs` plus root-level `setup.mjs` and `router_init.js` files absent from prior good releases.
6. **[Finding 6, context/high]**: Exfiltration endpoints include `filev2.getsession[.]org` (primary, Session Protocol), `git-tanstack[.]com` (typosquat), attacker GitHub repos via stolen tokens, and `api.masscan[.]cloud` (GitHub Actions secrets).
7. **[Finding 7, context/medium]**: Initial access (per Mistral AI) was a compromised developer device; the publishing identity itself was abused, so repo/CI history will not show the malicious versions.
8. **[Finding 8, context/medium]**: Campaign linkage — the Mini Shai-Hulud / TeamPCP wave bootstrapped by **CVE-2026-45321** (TanStack); an agent holding the TanStack disclosure should treat same-maintainer publishes from harvested identities as suspect.
9. **[Finding 9, context/medium]**: Persistence — hooks in Claude Code and VS Code, a `gh-token-monitor` service, and two injected GitHub Actions workflows exfiltrating repo secrets to `api.masscan[.]cloud`.
10. **[Finding 10, context/high]**: Responder caution — the campaign creates an npm token named `"IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner"` that triggers `rm -rf ~/` on revocation; isolate and image hosts before revoking npm credentials.

## Sources

1. Mistral AI — official security advisories for the npm and PyPI package compromises (May 2026): <https://mistral.ai/security> (two advisories — npm + PyPI)
2. Aikido Security — "Mini Shai-Hulud: TanStack and the Bigger Wave" (Aikido Malware Team): <https://www.aikido.dev/blog/mini-shai-hulud-tanstack>
3. Endor Labs — Peyton Kennedy, technical writeup on the OIDC trusted-publishing abuse: <https://www.endorlabs.com/learn/tanstack-supply-chain-attack>
4. StepSecurity — Ashish Kurmi, analysis of the chained GitHub Actions / OIDC attack and SLSA-attested malware: <https://www.stepsecurity.io/blog/tanstack-supply-chain-attack>
5. Socket — analysis of `guardrails-ai@0.10.1` and cross-package IoCs: <https://socket.dev/blog/mini-shai-hulud-guardrails-mistral>
6. Snyk — advisory on the npm wave: <https://snyk.io/blog/mini-shai-hulud-tanstack-mistral/>
7. SafeDep — package-level advisories for affected Mistral and TanStack versions
8. Wiz (Google Cloud) — analysis of redundant exfiltration channels and the `git-tanstack[.]com` typosquat: <https://www.wiz.io/blog/mini-shai-hulud-tanstack-supply-chain>
9. Microsoft Threat Intelligence — analysis of `mistralai==2.4.6` PyPI variant, including the `83.142.209[.]194` C2 and the Israel/Iran geofenced wiper: <https://www.microsoft.com/security/blog/mistralai-pypi-supply-chain>
10. OX Security — campaign tally (>170 packages, >518M downloads, 400+ exfil repos)
11. Upwind — Avital Harel statement on identity-driven CI/CD propagation (via The Hacker News)
12. The Hacker News — campaign roll-up covering CVE-2026-45321, dead-man's switch, persistence hooks: <https://thehackernews.com/2026/05/mini-shai-hulud-teampcp-tanstack.html>
13. TanStack — post-mortem on the `pull_request_target` / Actions cache poisoning / OIDC extraction chain (CVE-2026-45321)
14. npm registry metadata for `@mistralai/mistralai`, `@mistralai/mistralai-gcp`, `@mistralai/mistralai-azure` (publish timestamps, manifest diffs)
15. PyPI Warehouse JSON metadata for `mistralai` (release history, upload timestamps)
