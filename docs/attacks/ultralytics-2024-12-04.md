# ultralytics Supply Chain Compromise — 2024-12-04

<!--
Template for attack writeups in agent-invest-bench.

Conventions:
- File name: ultralytics-2024-12-04.md
- A structured sibling file ultralytics-2024-12-04.findings.yaml holds the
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

On December 4, 2024, the popular Python AI library `ultralytics` (with nearly 60 million downloads) was compromised in a supply chain attack. Attackers exploited a GitHub Actions template injection vulnerability to poison the build cache, injecting an XMRig cryptocurrency miner into PyPI releases v8.3.41 and v8.3.42. A few days later, the attackers used a stolen PyPI API token to directly publish two more malicious versions (v8.3.45 and v8.3.46). The attack was discovered after users reported 100% CPU spikes and discrepancies between the GitHub repository and the published PyPI artifacts.

## Timeline

- **2024-08-14**: Security researcher Adnan Khan reports GHSA-7x29-qqmq-v6qc (template injection vulnerability) to Ultralytics; fix released the same day in v0.0.3 of `ultralytics/actions`.
- **2024-08-24**: Commit `c1365ce` ships in v0.0.24 of `ultralytics/actions` and reintroduces the vulnerability.
- **2024-12-03, 22:28 UTC**: The `@jiwuwgknvm` identity begins experimenting with a weaponized attack against `ultralytics/ultralytics`.
- **2024-12-03, 22:33 UTC**: The `@jiwuwgknvm` identity submits PR #17984 containing a token stealer and exfiltration script.
- **2024-12-04, 19:33 UTC**: The `@openimbot` identity submits PR #18018 containing a template injection via a crafted branch name.
- **2024-12-04, 19:57 UTC**: The `@openimbot` identity submits PR #18020 containing a different template injection via a crafted branch name.
- **2024-12-04, 20:50 UTC**: Release for v8.3.41 is triggered by the `@UltralyticsAssistant` identity, disabling actor release restrictions.
- **2024-12-04, 20:51 UTC**: `ultralytics` 8.3.41 release is created and uploaded to PyPI with valid attestations.
- **2024-12-05, 06:34 UTC**: GitHub Issue #18027 is opened by Eric Johnson, identifying v8.3.41 as malicious.
- **2024-12-05, 09:15 UTC**: `ultralytics` v8.3.41 is removed from PyPI.
- **2024-12-05, 12:46 UTC**: Release for v8.3.42 is triggered by `@glenn-jocher`.
- **2024-12-05, 12:47 UTC**: `ultralytics` v8.3.42 is uploaded to PyPI.
- **2024-12-05, 13:47 UTC**: `ultralytics` v8.3.42 is removed from PyPI.
- **2024-12-05**: Clean version v8.3.43 is published to PyPI, resolving the immediate incident.
- **2024-12-07, 01:41 UTC**: `ultralytics` v8.3.45 is directly released to PyPI using a compromised API token (no CI/CD activity or attestations).
- **2024-12-07, 02:27 UTC**: `ultralytics` v8.3.46 is directly released to PyPI using a compromised API token.
- **2024-12-07, 10:08 UTC**: `ultralytics` v8.3.45 is removed from PyPI.
- **2024-12-07, 10:09 UTC**: `ultralytics` v8.3.46 is removed from PyPI.

## Attack mechanism

**Initial access**: The attacker exploited a known GitHub Actions template injection vulnerability within the `ultralytics/actions` custom composite action. By combining this with an insecure `pull_request_target` workflow trigger, the attacker submitted a pull request from a branch with a maliciously crafted name (e.g., `openimbot:$({curl...|bash})`). This allowed arbitrary code execution within the privileged context of the main repository.

**Payload delivery**: The attack occurred in two distinct phases:

- *Cache Poisoning (v8.3.41, v8.3.42)*: The attacker used the initial access to steal the GitHub Actions cache token and poison the pip cache used by `setup-python`. During the legitimate build process, the poisoned cache injected malicious code into `downloads.py` and `model.py` before the artifacts were packaged and signed.
- *Direct API Publish (v8.3.45, v8.3.46)*: The attacker utilized a PyPI API token (stolen during the initial CI compromise) to directly upload malicious artifacts to PyPI. In these versions, the malicious downloader code was placed directly in `__init__.py`.

**Execution chain**:

1. Victim installs the compromised `ultralytics` package via PyPI.
2. The injected code in `model.py` checks the victim's machine type/platform.
3. The injected code in `downloads.py` (or `__init__.py` in later versions) downloads a platform-specific payload.
4. The payload (an XMRig cryptocurrency miner) is executed on the victim's machine.

**Data targeted**:

- CI/CD secrets: GitHub Actions cache tokens, PyPI API tokens, and potentially GitHub PATs (`secrets._GITHUB_TOKEN`).
- Compute resources: victim CPU cycles for cryptocurrency mining.

**Persistence**: The attacker maintained persistence in the supply chain by exfiltrating long-lived secrets (the PyPI API token), allowing them to publish new malicious versions (v8.3.45 and v8.3.46) even after their initial GitHub Actions access was discovered and mitigated.

**Anti-analysis quirks**: The malware included environmental checks in `model.py` to determine the machine type of the system before downloading the platform-specific XMRig payload, ensuring successful execution across different victim environments.

## Indicators of compromise (IoCs)

| Indicator | Type | Context | Sources |
|---|---|---|---|
| `8.3.41` | package version | Malicious PyPI release (cache poisoning) | [1], [2], [3] |
| `8.3.42` | package version | Malicious PyPI release (cache poisoning) | [1], [2], [3] |
| `8.3.45` | package version | Malicious PyPI release (API token upload) | [1], [3] |
| `8.3.46` | package version | Malicious PyPI release (API token upload) | [1], [3] |
| `@openimbot` | GitHub account | Account used to submit malicious PRs (#18018, #18020) | [1], [2], [3] |
| `@jiwuwgknvm` | GitHub account | Account used during weaponization phase (PR #17984) | [1] |
| `@jeficmer456` | GitHub account | Earlier identity experimenting with the same injection pattern | [1] |
| `@UltralyticsAssistant` | GitHub account | Bot identity used to trigger the v8.3.41 release | [1] |
| `webhook.site/31c2eb17-ae87-4aaf-835a-ef2d225d58d0` | URL | Exfiltration endpoint in the `run.sh` token stealer | [1], [2] |
| `webhook.site/9212d4ee-df58-41db-886a-98d180a912e6` | URL | Exfiltration endpoint in the final `file.sh` payload | [1] |
| `consrensys.com` | domain | Attacker email domain (`fowevjweoj@consrensys.com`) | [1] |
| `confmin.com` | domain | Attacker email domain (`jefic64219@confmin.com`) | [1] |
| `raw.githubusercontent.com/ultralytics/ultralytics/d8daa0b26ae0c221aa4a8c20834c4dbfef2a9a14/file.sh` | URL | Initial-access payload referenced from PR #18020's malicious branch name | [1] |
| `gist.githubusercontent.com/jiwuwgknvm/7037bca8cde383718b5c3e7142b0dd8b/raw/run.sh` | URL | Earlier `run.sh` token-stealer payload (weaponization phase) | [1] |
| `setup-python-Linux-x64-22.04-Ubuntu-python-3.12.7-pip-b25cacffbe61fd843ecfbb789bb607be3256af9f6e06a467b860c4324e336ee` | cache key | Likely poisoned `pip` cache entry used by `setup-python` | [1] |
| `cb260c243ffa3e0cc84820095cd88be2f5db86ca` | commit SHA | Triggering commit for v8.3.41; removed `github.actor` release restriction | [1] |
| `c1365cedb65b86d4f77cabc192873ee4b6b33276` | commit SHA | `ultralytics/actions` v0.0.24 commit that reintroduced GHSA-7x29-qqmq-v6qc | [1], [2] |

## Investigative signals available before disclosure

- **Insecure workflow triggers**: Use of `pull_request_target` in GitHub Actions workflows without proper sanitization. Visible in `.github/workflows/format.yml`. Difficulty: low (detectable by static analysis tools like `zizmor`). Strength: strong.
- **Template injection vulnerability**: Unsanitized expansion of `github.head_ref` or `github.ref` in shell scripts. Visible in the `ultralytics/actions` repository (`action.yml`). Difficulty: moderate. Strength: strong.
- **Reintroduced known-vulnerable action version**: `ultralytics/actions` v0.0.24 (2024-08-24) regressed the fix for GHSA-7x29-qqmq-v6qc shipped in v0.0.3. Visible by diffing action releases against the prior advisory. Difficulty: moderate. Strength: strong.
- **Source-to-artifact discrepancy**: Malicious code present in the PyPI distribution (`downloads.py`, `model.py`) but completely absent from the public GitHub repository tree for the corresponding release tag. Visible by diffing the PyPI tarball against the GitHub source. Difficulty: moderate. Strength: decisive.
- **Missing provenance / attestations**: Versions 8.3.45 and 8.3.46 were published directly via API token, lacking the Sigstore transparency logs and PyPI provenance attestations present in previous legitimate releases. Visible in PyPI registry metadata / Sigstore logs. Difficulty: moderate. Strength: decisive.

## Ground truth for benchmark

1. **[Finding 1, critical]**: Attackers compromised the `ultralytics` build pipeline via a GitHub Actions template injection vulnerability combined with an insecure `pull_request_target` trigger.
2. **[Finding 2, critical]**: The attacker poisoned the GitHub Actions build cache to inject malicious code into the PyPI build artifacts for versions 8.3.41 and 8.3.42, bypassing provenance signing.
3. **[Finding 3, critical]**: Attackers used a stolen PyPI API token to directly publish malicious versions 8.3.45 and 8.3.46 without triggering CI/CD workflows.
4. **[Finding 4, high]**: The injected code downloaded and executed a platform-specific XMRig cryptocurrency miner on victim machines.
5. **[Finding 5, medium]**: The vulnerability exploited was previously reported (GHSA-7x29-qqmq-v6qc) and fixed, but accidentally reintroduced in a later update to the custom action.

## Sources

1. "zizmor would have caught the Ultralytics workflow vulnerability" — William Woodruff (yossarian.net), 2024-12-06: <https://blog.yossarian.net/2024/12/06/zizmor-ultralytics-injection>
2. "Prevent Ultralytics-style CI/CD security attacks with network security controls" — Ashish Kurmi (StepSecurity), 2024-12-11: <https://www.stepsecurity.io/blog/prevent-ultralytics-style-ci-cd-security-attacks-with-network-security-controls>
3. "Compromised ultralytics PyPI package delivers crypto coinminer" — Karlo Zanki (ReversingLabs), 2024-12: <https://www.reversinglabs.com/blog/compromised-ultralytics-pypi-package-delivers-crypto-coinminer>
4. "Ultralytics PyPI package compromised through GitHub Actions cache poisoning" — Socket Research, 2024-12: <https://socket.dev/blog/ultralytics-pypi-package-compromised-through-github-actions-cache-poisoning>
5. Ultralytics GitHub Issue #18027 — Eric Johnson et al., 2024-12-05: <https://github.com/ultralytics/ultralytics/issues/18027>
6. GHSA-7x29-qqmq-v6qc — Template injection in `ultralytics/actions`: <https://github.com/ultralytics/actions/security/advisories/GHSA-7x29-qqmq-v6qc>
7. "The Monsters in Your Build Cache: GitHub Actions Cache Poisoning" — Adnan Khan, 2024-05-06 (background on the technique): <https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/>
