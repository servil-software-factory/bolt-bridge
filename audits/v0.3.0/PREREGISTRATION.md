# Pre-Registration: v0.3.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/bolt-bridge
- **Release:** `v0.3.0`
- **Base ref:** [`initial-release`](https://github.com/servil-software-factory/bolt-bridge/tree/initial-release)
- **Candidate commit:** [`f7e7d8dfb5bda57ce504078c78fd73e622d738bd`](https://github.com/servil-software-factory/bolt-bridge/tree/f7e7d8dfb5bda57ce504078c78fd73e622d738bd)
- **Canonical `git-bolt` BLAKE3 ID:** `fkgngjascbhaga87ncn82xvnp0ranwrw9qhp64dtggz8bv19qbtg`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=64,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `256,000` | `effort=high` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p01-bridge-git-cli` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 92942 | `abf21d400497af84539533cc6ab6ca1dd06c0499b80045ee6d9e11daaa67840d` | `08f658bf4b8b23a5910a032cbbd61b7efb98ede1db9f9273e36102a9ececebfc` |
| `p02-store-translate-migrate` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 85808 | `df1b0284a8555885cd60c78fe67cfa03eb481c64ffff27073533427e198a554f` | `4f5ce9a4ed5def861b016d726f1a55c3578b150bc54eca8c10fe47f6d9e64e29` |

## Exact Context Files per Partition
- **`p01-bridge-git-cli`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/lib.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/error.rs)
  - [`src/git.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/git.rs)
  - [`src/bridge.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/bridge.rs)
  - [`src/main.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/main.rs)
  - [`SPEC.md`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/SPEC.md)
  - [`SECURITY.md`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/SECURITY.md)
- **`p02-store-translate-migrate`** (`git-files`):
  - [`src/store.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/store.rs)
  - [`src/translate.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/translate.rs)
  - [`src/migrate.rs`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/src/migrate.rs)
  - [`tools/mirror_ci.py`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/tools/mirror_ci.py)
  - [`SPEC.md`](https://github.com/servil-software-factory/bolt-bridge/blob/f7e7d8dfb5bda57ce504078c78fd73e622d738bd/SPEC.md)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `bolt-bridge` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, depending on `git-bolt 5.0.0`) implementing a linearizable bidirectional SHA-1 <-> SHA-256 Git bridge and wave-parallel Packfile v2 migrator verified by canonical 256-bit BLAKE3 H3 digests.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H3): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`bolt-bridge` runs on Git servers handling untrusted client pushes across paired SHA-1 and native SHA-256 bare repositories, and performs offline full-history Packfile v2 migrations and independent cross-format verification. It is designed so that:
- Concurrent SHA-1 vs. SHA-256 pushes, multi-ref pushes with partial conflicts, force pushes, ref deletions, and crashed `post-receive` hooks cannot cause split-brain, partial peer updates, CAS bypasses, or post-crash lockouts/wedges.
- Malicious or unusual Git objects (historical octal modes, huge or truncated payloads, symlinks, non-UTF-8 filenames, `160000` submodule gitlinks, nested/cyclic annotated tags, foreign `gpgsig`/`gpgsig-sha256` signatures, `mergetag`, custom headers, `bolt-links blake3-v3`, `gpgsig`-deduplicated twins, unreachable dangling objects, malformed packfiles) cannot bypass canonical 256-bit BLAKE3 H3 parity checks, panic, deadlock, corrupt repositories, or produce wrong exit codes (`0/1/2/3/4`).
- Local checksummed binary reverse shards (`BBRV` v1 under `bolt-rev/` and `bolt-obj-b3/`), `refs/bolt/index` (`GBIX` v2), lockfiles, temp staging directories, and Git subprocess pipes cannot be subverted by symlinks, bit flips, conflicting digests, concurrent writers, environment variable injection (`GIT_*`, `GIT_QUARANTINE_PATH`), argument/shell injection, or cross-platform (Linux/macOS/Windows) quirks.

Audit EVERY file in this partition carefully with fresh eyes — looking for concrete defects across:
1. **Linearizability, CAS, & crash-only atomicity (`src/bridge.rs`, `src/git.rs`):** Any race, CAS bypass, `post-receive` lag/crash wedge, partial ref mutation, `refs/bolt/index` desync or CAS conflict, lockfile mismatch, or `sync --all --prune` deletion/mapping edge case.
2. **Cryptographic parity & object translation (`src/translate.rs`, `src/bridge.rs`, `src/migrate.rs`):** Any divergence between SHA-1 and SHA-256 canonical BLAKE3 H3 verification, tautological check, `bolt-links` translation flaw, foreign signature stripping gap or false strip, annotated/nested tag verification gap, submodule bypass, or `verify` false negative / false positive.
3. **Packfile v2 migrator (`src/migrate.rs`):** Any Packfile v2 encoding bug, `u32`/size overflow, `gpgsig`-dedup header rewrite bug, Kahn topological sort / cycle / missing-object bug, crash-only staging / `index-pack` race, `--ref` reachability bug, or memory/resource exhaustion / deadlock.
4. **Checksummed local reverse stores & `GBIX` v2 index (`src/store.rs`):** Any binary codec bug, checksum bypass, symlink/TOCTOU race, `ShardCache` staleness bug, crash-only rebuild bug, or `refs/bolt/index` corruption/overflow.
5. **Subprocess, OS, CLI, & `tools/mirror_ci.py` boundaries (`src/git.rs`, `src/main.rs`, `tools/mirror_ci.py`):** Any command/flag/shell injection (e.g. `init-pair` hooks, refnames, `--peer`), `GIT_*` / quarantine leak, pipe deadlock, exit-code misclassification (`0/1/2/3/4`), or Windows/macOS/Linux portability defect.

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and specification-conformance defects** (skip purely cosmetic style nits).
- For each finding, provide:
  1. **Severity** (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`)
  2. **Exact location** (`file:line` / function name)
  3. **Concrete trigger / exploit scenario** (step-by-step inputs, exact code path)
  4. **Impact** (what invariant breaks)
  5. **Minimal concrete fix**
- If no defects are found in a category, say so plainly — do not invent speculative issues.

---

### Files Under Review

{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v0.3.0/manifest.json --repo . --out-dir audits/v0.3.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
