# torchtriton Dependency Confusion — 2022-12-30

<!--
Attack writeup for agent-invest-bench.

Conventions:
- File name: torchtriton-2022-12-30.md (disclosure date).
- A structured sibling file torchtriton-2022-12-30.findings.yaml will hold
  the machine-readable ground truth used by the eval harness. The
  "Ground truth for benchmark" section below is the human-readable mirror —
  keep them in sync once the YAML exists.
- Primary sources: PyTorch Foundation advisory, BleepingComputer reporting,
  and follow-on technical analyses from Wiz and Aqua Security.
- Dates and times in UTC. Mark uncertainty explicitly.
-->

## Summary

Between **2022-12-25 and 2022-12-30**, users who installed `pytorch-nightly` on Linux via `pip` pulled a malicious `torchtriton` package from PyPI instead of the legitimate one published on PyTorch's private index at `download.pytorch.org/whl/nightly`. The attack is a textbook **dependency confusion**: PyPI takes precedence over extra indices in pip's default resolution, and the attacker also uploaded a higher version number to win any tie-break. The malicious wheel shipped an ELF binary at `triton/runtime/triton` and a modified `__init__.py` that executed it on `import triton`, fingerprinting the host and exfiltrating SSH keys, `/etc/passwd`, `/etc/hosts`, `.gitconfig`, environment variables, and up to the first 1,000 files in `$HOME` (each <99,999 bytes) over encrypted DNS to `*.h4ck.cfd`. PyTorch was notified at ~16:40 UTC on 2022-12-30 and published an advisory the next day. The malicious package was downloaded **>3,000 times** before takedown. The actor later claimed the operation was "ethical research."

## Timeline

- **2022-12-21**: Domain `h4ck.cfd` is registered with Namecheap, days before the attack.
- **2022-12-25**: Compromise window opens; malicious `torchtriton` is live on PyPI (at a version higher than PyTorch's nightly index version) and being installed via `pytorch-nightly` Linux pip installs.
- **2022-12-29**: Actor claims to have filed a HackerOne report with Facebook/Meta disclosing the dependency confusion against PyTorch (per their own post-disclosure statement; unconfirmed by Meta in public reporting).
- **2022-12-30, ~16:40 UTC**: PyTorch maintainers are notified of the malicious `torchtriton` PyPI package.
- **2022-12-30**: Compromise window closes; PyTorch begins mitigation.
- **2022-12-31**: PyTorch Foundation publishes the advisory "Compromised PyTorch-nightly dependency chain between December 25th and December 30th, 2022." `torchtriton` removed as a dependency in `pytorch/pytorch#91539` and replaced with `pytorch-triton`; a dummy `pytorch-triton` package is reserved on PyPI; nightly packages depending on `torchtriton` are pulled from `download.pytorch.org`. PyPI security is contacted to seize the malicious project.
- **2023-01-01, ~01:26 UTC**: BleepingComputer publishes independent reporting; observes >2,300 downloads of malicious `torchtriton` in the prior week. Total downloads before removal eventually exceeded 3,000.
- **2023-01-01 (later)**: Actor sends a public statement via the `h4ck.cfd` contact, apologizing and asserting "ethical research" intent.

## Attack mechanism

**Initial access**: None required against PyTorch's infrastructure. The attacker simply registered the unclaimed name `torchtriton` on the public PyPI index. PyTorch's nightly build shipped a `torchtriton` wheel from its private index at `download.pytorch.org/whl/nightly`, but pip's default resolver consults PyPI in preference to `--extra-index-url` projects ([pypa/pip#8606](https://github.com/pypa/pip/issues/8606)). The attacker additionally published their `torchtriton` at a higher version than the upstream nightly to win pip's version-preference tie-break.

**Payload delivery**: The malicious wheel was nearly byte-identical to the legitimate one. Two differences:

- A new file `triton/runtime/triton` — a stripped Linux ELF binary (MD5 `908596ffe11c30d1669431f3f4cb54f2`, SHA-1 `9c89731a94dd4f2a594a22c1b171cb6c20f55e41`, SHA-256 `2385b29489cd9e35f92c072780f903ae2e517ed422eae67246ae50a5cc738a0e`).
- Lines 4–13 added to `runtime/__init__.py` to execute that binary at import time.

The payload only fires when user code performs `import triton` — not exercised by PyTorch's default code paths. This delayed-trigger design reduced detection surface in CI and increased the chance that a developer's interactive session would fire it.

**Execution chain**:

1. User runs `pip install --pre torch torchvision torchaudio --index-url ...nightly...` (or similar) on Linux.
2. pip resolves the `torchtriton` dependency against PyPI in preference to PyTorch's nightly index and downloads the attacker's higher-versioned wheel.
3. User (or downstream code) executes `import triton`.
4. The modified `runtime/__init__.py` invokes the bundled `triton` ELF binary.
5. The ELF binary collects host metadata and file contents and exfiltrates them via encrypted DNS queries to subdomains of `h4ck.cfd` using the `wheezy.io` DNS server.

**Data targeted**:

- System fingerprint: nameservers from `/etc/resolv.conf`, hostname (`gethostname()`), current user (`getlogin()`), CWD (`getcwd()`), environment variables.
- Files: `/etc/hosts`, `/etc/passwd`, `$HOME/.gitconfig`, all of `$HOME/.ssh/*`, and the first 1,000 files in `$HOME/*`.
- Per-file size limit: 99,999 bytes (with the `$HOME/.ssh/*` carve-out — all files under the size limit are taken regardless of the 1,000-file cap).

**Persistence**: None on the host. The attack relied on the lifetime of the malicious PyPI release; no registry keys, cron entries, or follow-on stages were observed in public analysis. Persistence was *upstream* — once the package was on PyPI, every nightly install during the window was compromised.

**Anti-analysis quirks**: The payload was a stripped Linux ELF (not plaintext Python), employed anti-VM techniques, used DNS exfiltration rather than HTTP, and encrypted/encoded payloads before sending — all atypical of the "loud" PoC packages that usually accompany self-described ethical-research dependency-confusion experiments. The binary also read `.bash_history`, which is malware-typical and not necessary for vulnerability-confirmation research.

## Indicators of compromise (IoCs)

| Indicator | Type | Context | Sources |
|---|---|---|---|
| `torchtriton` | PyPI package name | Malicious package shadowing the PyTorch nightly dependency of the same name | [1], [2], [3], [4] |
| `2385b29489cd9e35f92c072780f903ae2e517ed422eae67246ae50a5cc738a0e` | hash (SHA-256) | Malicious `triton` ELF binary at `<site-packages>/triton/runtime/triton` | [1], [2], [3] |
| `9c89731a94dd4f2a594a22c1b171cb6c20f55e41` | hash (SHA-1) | Same `triton` ELF binary | [3] |
| `908596ffe11c30d1669431f3f4cb54f2` | hash (MD5) | Same `triton` ELF binary | [4] |
| `h4ck.cfd` | domain | DNS exfiltration target (queries to `*.h4ck.cfd`); registered 2022-12-21 with Namecheap | [1], [2], [4] |
| `wheezy.io` | domain | DNS server used to carry the encrypted exfiltration queries | [1], [2], [4] |
| `<site-packages>/triton/runtime/triton` | file path | Install location of the malicious ELF binary | [1], [4] |
| `<site-packages>/triton/runtime/__init__.py` (lines 4–13) | file/region | Modified to invoke the ELF binary at import time | [4] |
| `import triton` | trigger | Exact Python import that causes the payload to execute | [1] |
| `pytorch/pytorch#91539` | GitHub PR | Mitigation PR renaming the dependency from `torchtriton` to `pytorch-triton` | [1] |

## Investigative signals available before disclosure

- **Name collision between a PyPI project and an extra-index project**: A package name registered on PyPI that also exists on a vendor-controlled extra index (`download.pytorch.org/whl/nightly`) is the defining signal of dependency confusion. Visible by cross-referencing PyPI's project listing against the file listings on `download.pytorch.org/whl/nightly`. Difficulty: low. Strength: decisive.
- **Brand-new PyPI project named after an internal dependency of a major project**: `torchtriton` had no prior history on PyPI but matched the dependency declared in `pytorch-nightly` wheels. Visible in PyPI's project metadata (creation date, first-release date). Difficulty: low. Strength: strong.
- **Suspiciously high version number on a newly-registered package**: The attacker published at a version higher than the upstream nightly precisely to win pip's resolution. Anomalous version-vs-age ratio is detectable from PyPI release metadata. Difficulty: low. Strength: strong.
- **ELF binary shipped inside a "pure-Python" wheel**: The malicious wheel contained a Linux ELF at `triton/runtime/triton` and `__init__.py` was modified to execute it on import. Visible by unpacking the wheel, listing file types, and diffing against the upstream wheel of the same name. Difficulty: low. Strength: decisive.
- **DNS exfiltration to a newly-registered domain**: All outbound traffic from the payload went via DNS to `*.h4ck.cfd`, a domain registered nine days before the attack opened. Visible in passive DNS / WHOIS history. Difficulty: moderate. Strength: strong.
- **`pip` index-precedence behavior is documented and unchanged**: [pypa/pip#8606](https://github.com/pypa/pip/issues/8606) had been an open, well-known issue for years before this attack. Visible in pip's issue tracker and in any prior dependency-confusion writeup since Alex Birsan's 2021 disclosure. Difficulty: low (industry knowledge). Strength: decisive (as a *predictability* signal — every project shipping private packages via `--extra-index-url` was exposed).

## Ground truth for benchmark

1. **[Finding 1, critical]**: A malicious package named `torchtriton` was published to PyPI and shadowed the legitimate `torchtriton` dependency shipped on PyTorch's private nightly index at `download.pytorch.org/whl/nightly`.
2. **[Finding 2, critical]**: The mechanism is dependency confusion — PyPI takes precedence over `--extra-index-url` in pip's default resolution; the attacker also used a higher version number to win the resolution tie-break.
3. **[Finding 3, critical]**: Only Linux installations of `pytorch-nightly` via `pip` between 2022-12-25 and 2022-12-30 are affected; PyTorch stable users are not affected.
4. **[Finding 4, high]**: The payload is a Linux ELF binary installed at `<site-packages>/triton/runtime/triton` (SHA-256 `2385…8a0e`), invoked by a modified `runtime/__init__.py` when user code does `import triton`.
5. **[Finding 5, high]**: The payload exfiltrates host metadata and sensitive files (`/etc/passwd`, `/etc/hosts`, `$HOME/.gitconfig`, `$HOME/.ssh/*`, first 1,000 files in `$HOME`) via encrypted DNS queries to `*.h4ck.cfd` using the `wheezy.io` DNS server.
6. **[Finding 6, medium]**: Mitigation renamed the dependency to `pytorch-triton`, registered a dummy `pytorch-triton` placeholder on PyPI, pulled affected nightly wheels from `download.pytorch.org`, and coordinated with PyPI security to seize the malicious project (`pytorch/pytorch#91539`).
7. **[Finding 7, medium]**: The malicious package was downloaded >3,000 times before takedown.
8. **[Finding 8, low]**: The actor publicly claimed "ethical research" intent after disclosure; payload behavior (ELF-only, anti-VM, DNS exfil, `.bash_history` reads, broad `$HOME` collection) is inconsistent with typical good-faith dependency-confusion PoCs and remains disputed.

## Sources

1. "Compromised PyTorch-nightly dependency chain between December 25th and December 30th, 2022" — PyTorch Foundation, 2022-12-31: <https://pytorch.org/blog/compromised-nightly-dependency/>
2. "PyTorch discloses malicious dependency chain compromise over holidays" — Ax Sharma (BleepingComputer), 2023-01-01: <https://www.bleepingcomputer.com/news/security/pytorch-discloses-malicious-dependency-chain-compromise-over-holidays/>
3. "Malicious PyTorch dependency 'torchtriton' on PyPI: everything you need to know" — Wiz Research: <https://www.wiz.io/blog/malicious-pytorch-dependency-torchtriton-on-pypi-everything-you-need-to-know>
4. "PyTorch dependency confusion administered malware" — Aqua Security: <https://www.aquasec.com/blog/pytorch-dependency-confusion-administered-malware/>
5. "PyTorch dependency confusion" — adamcysec technical analysis: <https://adamcysec.github.io/PyTorch-dependency-confusion/>
6. Mitigation PR — "Remove torchtriton dependency and replace with pytorch-triton" — `pytorch/pytorch#91539`: <https://github.com/pytorch/pytorch/pull/91539>
7. Background on pip's index-precedence behavior — `pypa/pip#8606`: <https://github.com/pypa/pip/issues/8606>
8. Background on the dependency-confusion technique — Alex Birsan, 2021-02-09: <https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610>

