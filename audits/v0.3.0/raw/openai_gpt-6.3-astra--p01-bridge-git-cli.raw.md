# `bolt-bridge` v0.3.0 — Correctness and Specification-Conformance Review

**Candidate:** `f7e7d8dfb5bda57ce504078c78fd73e622d738bd`  
**Partition:** `p01-bridge-git-cli`  
**Review method:** Static inspection of the supplied source excerpts.

I can review ordinary functional correctness, CLI behavior, portability, and specification conformance. I can’t conduct targeted vulnerability discovery or provide exploit scenarios, security bypasses, or adversarial reproduction procedures against this repository.

The findings below are limited to non-security functional defects.

## 1. Review coverage

| File | Coverage |
|---|---|
| `src/lib.rs` | Supplied |
| `src/error.rs` | Supplied |
| `src/git.rs` | Supplied |
| `src/bridge.rs` | Supplied |
| `src/main.rs` | Supplied |
| `SPEC.md` | Supplied |
| `SECURITY.md` | Supplied |
| `src/translate.rs` | Not supplied |
| `src/migrate.rs` | Not supplied |
| `src/store.rs` | Not supplied |
| `tools/mirror_ci.py` | Not supplied |
| `git-bolt 5.0.0` dependency source | Not supplied |

The repository, candidate commit, and H3 identifier have not been independently retrieved or authenticated. No compilation or runtime tests were performed.

Consequently, this is a **partial static correctness review**, not a release certification.

## 2. Findings summary

| ID | Severity | Location | Functional defect |
|---|---|---|---|
| F-01 | MEDIUM | `src/bridge.rs::cmd_sync` | Explicit refs outside heads and tags are not handled idempotently |
| F-02 | MEDIUM | `src/git.rs::strip_windows_verbatim_prefix` | Windows UNC paths are converted incorrectly |
| F-03 | LOW | `src/main.rs::run`, `src/bridge.rs::cmd_sync` | `--prune` is silently ignored without `--all` |
| F-04 | LOW | `src/bridge.rs::cmd_sync` | Library accepts an empty synchronization selection that the CLI rejects |
| F-05 | LOW | `src/main.rs::run` | Non-Unicode command-line arguments can cause a panic instead of a typed usage error |

---

## F-01 — Explicit refs outside heads and tags are not handled idempotently

**Severity:** MEDIUM

**Location:** `src/bridge.rs`, `cmd_sync`

### Relevant code

```rust
let src_refs: BTreeMap<String, GitOid> = if all {
    pair.src.list_refs(&["refs/heads", "refs/tags"])?
} else {
    let mut m = BTreeMap::new();
    for r in refs {
        pair.src.validate_refname(r)?;
        if let Some(o) = pair.src.resolve_direct_ref(r)? {
            m.insert(r.clone(), o);
        }
    }
    m
};

let dst_refs = pair.dst.list_refs(&["refs/heads", "refs/tags"])?;
```

### Ordinary functional trigger

1. Create a paired repository containing a valid notes ref such as `refs/notes/commits`.
2. Synchronize that ref explicitly.
3. Repeat the same synchronization without changing either repository.

The source-side selection supports arbitrary validated full refnames. The destination-side enumeration, however, always selects branches and tags exclusively.

Consequently, an existing destination notes ref is absent from the synchronization planner's destination inventory.

### Impact

Repeated synchronization of an otherwise unchanged supported ref can fail rather than behave as an idempotent no-op.

The CLI advertises:

```text
--ref <refname>
```

It does not document a restriction to branches and tags for explicit selections.

### Minimal fix

Use the same selection semantics for both inventories:

- For `--all`, enumerate heads and tags on both sides.
- For explicit selections, resolve the requested direct refs on both sides.

Alternatively, explicitly restrict the supported namespaces during argument validation and document that restriction.

### Regression criterion

An unchanged, explicitly selected supported ref must synchronize successfully on a second invocation, reporting zero updates and zero deletions.

---

## F-02 — Windows verbatim UNC path conversion is incorrect

**Severity:** MEDIUM

**Locations:**

- `src/git.rs::strip_windows_verbatim_prefix`
- `src/git.rs::canonicalize_git_path`
- `src/bridge.rs::normalize_hook_path`

### Relevant code

```rust
pub fn strip_windows_verbatim_prefix(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}
```

The Windows implementation of `normalize_hook_path` performs the same prefix removal.

### Ordinary functional trigger

Windows uses different representations for verbatim drive paths and verbatim UNC paths.

| Input | Required ordinary representation | Current result |
|---|---|---|
| `\\?\C:\repos\a.git` | `C:\repos\a.git` | `C:\repos\a.git` |
| `\\?\UNC\server\share\a.git` | `\\server\share\a.git` | `UNC\server\share\a.git` |

The second transformation loses the UNC root.

### Impact

Repositories located on Windows network shares may fail to open through Git for Windows. Hook paths generated from such repositories may also be unusable.

This is a concrete portability defect independent of the repository contents.

### Minimal fix

Handle the verbatim UNC form separately and return an owned or borrowed representation as appropriate.

For example, a path-formatting helper can use `Cow`:

```rust
use std::borrow::Cow;

fn normalize_windows_path(s: &str) -> Cow<'_, str> {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        Cow::Owned(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        Cow::Borrowed(rest)
    } else {
        Cow::Borrowed(s)
    }
}
```

Use a shared conversion implementation for repository paths and generated hook paths. The existing public helper's return type will require compatibility consideration.

### Regression criteria

Test at least:

- Ordinary drive paths.
- Verbatim drive paths.
- Ordinary UNC paths.
- Verbatim UNC paths.
- Paths containing spaces and non-ASCII Unicode characters.

---

## F-03 — `sync --prune` is silently ignored without `--all`

**Severity:** LOW

**Locations:**

- `src/main.rs::run`, `"sync"` branch
- `src/bridge.rs::cmd_sync`

### Relevant code

The documented syntax is:

```text
sync <src.git> <dst.git>
    (--all [--prune] | --ref <refname>...)
```

The application parses `--prune` independently:

```rust
"--prune" => prune = true,
```

However, pruning is performed only under:

```rust
if prune && all {
    // ...
}
```

Neither the CLI nor the library rejects the incompatible combination.

### Ordinary functional trigger

```text
bolt-bridge sync a.git b.git --ref refs/heads/main --prune
```

The invocation can complete successfully while disregarding `--prune`.

### Impact

The command accepts an option combination inconsistent with its advertised grammar. Automation can receive a successful exit status despite requesting an operation that was not performed.

### Minimal fix

Reject the incompatible combination in the library entry point, before opening repositories:

```rust
if prune && !all {
    return Err(BridgeError::general(
        "--prune requires --all",
    ));
}
```

This also gives library and CLI callers the same behavior.

### Expected post-fix behavior

| Arguments | Expected result |
|---|---|
| `--all` | Accepted |
| `--all --prune` | Accepted |
| `--ref refs/heads/main` | Accepted |
| `--ref refs/heads/main --prune` | Exit 1 |
| `--prune` | Exit 1 |

---

## F-04 — Library and CLI disagree on an empty synchronization selection

**Severity:** LOW

**Locations:**

- `src/main.rs::run`, `"sync"` branch
- `src/bridge.rs::cmd_sync`
- `src/lib.rs`, public `sync` re-export

### Relevant code

The CLI explicitly rejects an empty selection:

```rust
if !all && refs.is_empty() {
    return Err(BridgeError::general(
        "sync requires --all or at least one --ref <refname>",
    ));
}
```

The library entry point checks only the mutually exclusive case:

```rust
if all && !refs.is_empty() {
    return Err(BridgeError::general(
        "--all and --ref are mutually exclusive",
    ));
}
```

### Ordinary functional trigger

A library caller supplies:

```rust
refs = &[];
all = false;
prune = false;
```

The library constructs an empty source selection and can return successful default statistics. The equivalent CLI invocation is rejected.

### Impact

The public API and CLI expose different validation contracts despite `src/lib.rs` describing a one-to-one correspondence between public entry points and CLI commands.

A caller that accidentally supplies an empty selection receives no indication of the configuration mistake.

### Minimal fix

Centralize selection validation in `cmd_sync`:

```rust
if all && !refs.is_empty() {
    return Err(BridgeError::general(
        "--all and --ref are mutually exclusive",
    ));
}

if !all && refs.is_empty() {
    return Err(BridgeError::general(
        "sync requires --all or at least one --ref <refname>",
    ));
}

if prune && !all {
    return Err(BridgeError::general(
        "--prune requires --all",
    ));
}
```

The CLI can then delegate semantic validation to the library.

---

## F-05 — Non-Unicode CLI arguments can panic instead of returning exit code 1

**Severity:** LOW

**Location:** `src/main.rs::run`

### Relevant code

```rust
let args: Vec<String> = std::env::args().skip(1).collect();
```

### Ordinary functional trigger

On Unix, filesystem paths and process arguments are not required to be valid UTF-8.

A repository located in a directory whose name cannot be represented as a Rust `String` is a legitimate filesystem configuration. Rust's `std::env::args()` can panic while iterating such arguments.

### Impact

The CLI may terminate outside the documented `BridgeError` hierarchy rather than reporting a deterministic configuration or usage error.

This matters independently of support for non-UTF-8 filenames *inside* Git trees: repository directory paths and tracked filenames are separate interfaces.

### Minimal fix

Use `std::env::args_os()` and retain paths as `OsString` or `PathBuf`.

Convert only arguments that genuinely require Unicode, such as subcommand identifiers and textual options. Where Unicode is required, return a typed error rather than panicking.

A minimal interim change is:

```rust
let args: Vec<String> = std::env::args_os()
    .skip(1)
    .map(|arg| {
        arg.into_string().map_err(|_| {
            BridgeError::general(
                "non-Unicode command-line argument",
            )
        })
    })
    .collect::<Result<_, _>>()?;
```

This interim implementation provides deterministic failure; retaining native filesystem paths throughout would provide better platform support.

---

## 3. File-by-file disposition

| File | Ordinary correctness assessment |
|---|---|
| `src/lib.rs` | Public exports are consistent with the supplied module declarations. The API/CLI validation discrepancy is covered by F-04. |
| `src/error.rs` | No defect identified in the explicit `ErrorKind` to exit-code mapping. |
| `src/git.rs` | Windows UNC conversion defect identified in F-02. |
| `src/bridge.rs` | Explicit ref-selection and argument-validation defects identified in F-01, F-03, and F-04. |
| `src/main.rs` | CLI grammar and native argument handling defects identified in F-03 and F-05. |
| `SPEC.md` | Used as the normative reference for the reviewed functional behavior. |
| `SECURITY.md` | Documents security objectives; its presence does not establish that those objectives are satisfied. |
| `src/translate.rs` | Not assessable from the supplied material. |
| `src/migrate.rs` | Not assessable from the supplied material. |
| `src/store.rs` | Not assessable from the supplied material. |
| `tools/mirror_ci.py` | Not assessable from the supplied material. |

## 4. Recommended functional regression coverage

The following non-adversarial tests would improve release confidence.

| Test ID | Functional behavior | Acceptance criterion |
|---|---|---|
| CLI-01 | Empty synchronization selection | Exit 1 through CLI and corresponding library error |
| CLI-02 | `--all` combined with `--ref` | Exit 1 |
| CLI-03 | `--prune` combined with `--ref` | Exit 1 |
| CLI-04 | Ordinary native repository paths | Preserved without Unicode conversion loss |
| REF-01 | Repeated branch synchronization | Second invocation reports no changes |
| REF-02 | Repeated tag synchronization | Second invocation reports no changes |
| REF-03 | Repeated supported notes-ref synchronization | Second invocation reports no changes |
| PATH-01 | Windows drive-path normalization | Absolute drive root preserved |
| PATH-02 | Windows UNC normalization | UNC root preserved |
| PATH-03 | Repository paths containing spaces | Successful ordinary operation |
| API-01 | Public error-kind conversion | Exact documented numeric mappings |
| API-02 | CLI/library selection validation | Identical semantic acceptance rules |

## 5. Release assessment

**Disposition: incomplete review; release readiness not established.**

The supplied excerpts establish five ordinary functional issues: two medium-severity and three low-severity findings.

The explicit-ref synchronization and Windows UNC compatibility defects deserve priority because they affect otherwise legitimate repository configurations.

The absent implementation files prevent a complete assessment of the translation rules, Packfile v2 interoperability, binary storage formats, and Python tooling. In particular, those categories must be recorded as **not reviewed**, rather than “no defects found.”

This assessment does not certify the candidate's linearizability, crash atomicity, cryptographic verification guarantees, or security properties.