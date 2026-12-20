# bolt-bridge v0.3.0 — Specification and Correctness Review

**Candidate:** `f7e7d8dfb5bda57ce504078c78fd73e622d738bd`  
**Partition:** `p02-store-translate-migrate`  
**Review method:** Static inspection of the supplied source excerpts against `SPEC.md`.

I can review ordinary functional correctness, format interoperability, portability, and specification conformance, and recommend defensive engineering improvements. I can’t perform the targeted vulnerability-discovery portion of the audit or provide exploit scenarios for defeating the bridge’s security guarantees.

The following findings are limited to non-security correctness and compatibility issues established by the supplied code.

## 1. Executive summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| F-01 | MEDIUM | `src/translate.rs` | Annotated-tag rewriting can discard legitimate message content |
| F-02 | MEDIUM | `src/translate.rs` | Annotated-tag parser unnecessarily requires UTF-8 metadata |
| F-03 | MEDIUM | `src/store.rs` | Reverse-store read failures use an error classification inconsistent with the specification |
| F-04 | MEDIUM | `src/migrate.rs` | Large legitimate ref selections can exceed operating-system command-line limits |
| F-05 | MEDIUM | `src/translate.rs`, `src/migrate.rs` | Nested submodule diagnostics omit the required repository-relative path |
| F-06 | LOW | `tools/mirror_ci.py` | Relative bridge executable paths fail when the canary changes working directory |
| F-07 | LOW | `tools/mirror_ci.py` | Explicit `--git-bolt` executable names are not resolved through `PATH` |

**Total: 7 functional and specification-conformance findings.**

These findings do not constitute a security assessment or certification of the candidate.

### Review coverage

| File | Supplied | Review status |
|---|---|---|
| `src/store.rs` | Yes | Static functional review |
| `src/translate.rs` | Yes | Static functional review |
| `src/migrate.rs` | Yes | Static functional review |
| `tools/mirror_ci.py` | Yes | Static functional review |
| `SPEC.md` | Yes | Normative reference |
| `src/bridge.rs` | No | Not assessed |
| `src/git.rs` | No | Not assessed |
| `src/main.rs` | No | Not assessed |
| `src/error.rs` | No | Not assessed |
| `git-bolt 5.0.0` implementation | No | Not independently assessed |

I have not fetched or executed the repository, reproduced these findings against a compiled binary, or independently established that the supplied excerpts match the candidate commit and H3 identifier.

---

## 2. Findings

### F-01 — Annotated-tag rewriting discards legitimate message content

**Severity: MEDIUM**

**Location:** `src/translate.rs` — `strip_tag_signature()`, `rewrite_tag_bytes()`

**Specification:** §2, Annotated Tags.

The specification requires stripping **trailing foreign signature blocks** while preserving the tag message and format-independent trailers.

The implementation searches for the first occurrence of any recognized opening marker:

```rust
for marker in MARKERS {
    if let Some(pos) = body.windows(marker.len()).position(|w| w == *marker) {
        cut = cut.min(pos + 1);
    }
}
body[..cut].to_vec()
```

It does not establish that the marker represents a complete, trailing signature block.

#### Ordinary reproduction

Consider an unsigned release tag whose message documents a change in signature formatting:

```text
Release 2.0

The previous signature format began with this line:
-----BEGIN PGP SIGNATURE-----

The signing documentation has now been updated.
```

The current function returns the message only up to the example opening marker. The remaining explanatory text is lost.

#### Impact

The translated annotated tag does not preserve the original release message. This conflicts with the lossless translation requirement independently of commit or tree translation.

#### Minimal fix

Replace opening-marker truncation with a suffix-oriented signature-block parser.

The parser should:

- Recognize the supported signature formats.
- Require an appropriate complete signature block.
- Establish that the block occupies the trailing portion of the message.
- Preserve the original message bytes when no complete trailing block exists.

Add regression tests covering unsigned documentation containing marker examples, ordinary signed release tags, and preservation of Bolt trailers.

---

### F-02 — Annotated-tag parser unnecessarily requires UTF-8 metadata

**Severity: MEDIUM**

**Location:** `src/translate.rs` — `parse_tag_raw()`

**Specification:** §2, Annotated Tags.

The parser initially retains header values as byte vectors:

```rust
let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
```

However, it subsequently decodes every header value as UTF-8 before determining what the header represents:

```rust
for (k, v) in &headers {
    let s = std::str::from_utf8(v)
        .map_err(|_| BridgeError::general(
            format!("non-UTF-8 tag {k} header")
        ))?;

    match k.as_str() {
        "object" => target = Some(...),
        "type" => target_type = Some(s.to_owned()),
        "tag" => tag_name = Some(s.to_owned()),
        _ => {}
    }
}
```

This includes metadata such as `tagger` that the translator otherwise only needs to preserve.

#### Ordinary reproduction

1. Use a historical Git repository containing an annotated tag whose tagger display name was recorded using a legacy character encoding.
2. Migrate the tag along with its referenced commit.
3. Observe that `parse_tag_raw()` attempts UTF-8 conversion of the tagger value.
4. The conversion fails before `rewrite_tag_bytes()` can preserve the original bytes.

For example, an ISO-8859-1-encoded display name containing `é` may contain the single byte `0xe9` rather than its UTF-8 representation.

#### Impact

Historical repositories containing otherwise usable annotated tags cannot be migrated. This also creates an inconsistency with `parse_commit_raw()`, which preserves opaque header values as bytes.

#### Minimal fix

Perform textual decoding only within match arms that require textual interpretation.

For example:

```rust
for (k, v) in &headers {
    match k.as_str() {
        "object" => {
            let s = std::str::from_utf8(v)
                .map_err(|_| BridgeError::general(
                    "non-ASCII tag object header"
                ))?;
            target = Some(
                GitOid::from_hex(s, fmt)
                    .map_err(BridgeError::general)?
            );
        }
        "type" => {
            let s = std::str::from_utf8(v)
                .map_err(|_| BridgeError::general(
                    "non-ASCII tag type header"
                ))?;
            target_type = Some(s.to_owned());
        }
        "tag" => {
            // Decode only if required by the public API.
        }
        _ => {}
    }
}
```

Consider retaining the tag name as raw bytes as well, using a sanitized textual representation only for diagnostics.

---

### F-03 — Reverse-store read failures are classified inconsistently with `SPEC.md`

**Severity: MEDIUM**

**Locations:** `src/store.rs`

- `ShardCache::lookup()`
- `save_sharded_kv()`
- `count_rev_entries()`

**Specification:** §4, Process Exit Codes.

The specification explicitly assigns exit code `3` to:

> Corrupted, symlinked, or unreadable local reverse store or index shard

Each of the functions above instead maps reverse-shard read errors through `BridgeError::general`.

For example:

```rust
let raw = fs::read(&p).map_err(|e|
    BridgeError::general(format!("read {}: {e}", p.display()))
)?;
```

This differs from the classification used for binary decoding failures:

```rust
BridgeError::corrupt_store(...)
```

#### Ordinary reproduction

1. Create a repository containing populated reverse shards.
2. Run the library under an account that can enumerate the shard directory but does not have read permission on an existing shard.
3. Invoke a lookup or reverse-store count operation that reads that shard.
4. `fs::read()` returns a permission error.
5. The function constructs a general error rather than a corrupt-store error.

#### Impact

Automation cannot reliably distinguish an unreadable reverse store from an ordinary Git or configuration failure using the documented error categories.

The exact process exit code cannot be independently confirmed because `src/error.rs` and `src/main.rs` were not supplied. The incorrect constructor selection is nevertheless visible in the provided code.

#### Minimal fix

Centralize reverse-store read error classification:

```rust
fn read_reverse_shard(path: &Path) -> Result<Vec<u8>, BridgeError> {
    fs::read(path).map_err(|e| {
        BridgeError::corrupt_store(format!(
            "read reverse shard {}: {e}",
            path.display()
        ))
    })
}
```

Use the helper consistently for existing reverse-shard reads.

Keep ordinary repository creation and unrelated Git subprocess failures classified separately.

---

### F-04 — Large legitimate ref selections exceed command-line length limits

**Severity: MEDIUM**

**Location:** `src/migrate.rs` — `cmd_migrate()`, reachability enumeration.

The migrator constructs a single `git rev-list` command containing every unique selected tip as a separate command-line argument:

```rust
let mut rev_args: Vec<String> = vec![
    "rev-list".into(),
    "--objects".into(),
    "--no-object-names".into(),
];

let mut unique_tips: FxHashSet<GitOid> = FxHashSet::default();

for (_, _, oid) in &targets {
    if unique_tips.insert(*oid) {
        rev_args.push(oid.to_hex());
    }
}
```

This design is subject to platform-specific command-line size limits.

#### Ordinary reproduction

Consider an enterprise repository with hundreds or thousands of independently maintained release branches and tags.

For a SHA-256 source repository, each full hexadecimal OID requires 64 characters, plus argument separation.

Even 600 unique tips require approximately:

```text
600 × 65 = 39,000 characters
```

That exceeds the conventional Windows Unicode process command-line limit of 32,767 characters, before accounting for the executable path and remaining arguments.

Unix-like systems also impose argument and environment size limits, although their limits are generally larger.

#### Impact

A legitimate full-history migration can fail to start Git despite the repository being otherwise supported and the selected object count fitting within Packfile v2 limits.

The result is platform-dependent migration behavior.

#### Minimal fix

Use Git's `rev-list --stdin` interface instead of passing every selected OID through `argv`.

Conceptually:

```rust
let mut rev_input = Vec::new();

for oid in unique_tips {
    rev_input.extend_from_slice(oid.to_hex().as_bytes());
    rev_input.push(b'\n');
}

let reachable_bytes = pair.src.run(
    &[
        "rev-list",
        "--objects",
        "--no-object-names",
        "--stdin",
    ],
    Some(&rev_input),
)?;
```

This assumes the underlying subprocess abstraction supports the required stdin/stdout handling, which cannot be confirmed without `src/git.rs`.

---

### F-05 — Nested submodule diagnostics omit the repository-relative path

**Severity: MEDIUM**

**Locations:**

- `src/translate.rs` — `fail_submodule()`
- `src/translate.rs` — `compute_tree_b3()`
- `src/migrate.rs` — `cmd_migrate()`, Phase 2

**Specification:** §2, Trees.

The specification requires unsupported submodule errors to name the submodule **path and OID**.

The error constructor receives only an individual tree-entry name:

```rust
pub fn fail_submodule(name: &[u8], oid: GitOid) -> BridgeError
```

Both supplied call sites provide the immediate entry name:

```rust
return Err(fail_submodule(&e.name, e.oid));
```

```rust
return Err(fail_submodule(&entry.name, entry.oid));
```

Neither call supplies the parent directory path.

#### Ordinary reproduction

Consider a repository with this tree:

```text
vendor/
    components/
        database/
```

Here `vendor/components/database` is a submodule.

When the containing tree is processed, the current error identifies only:

```text
database
```

rather than:

```text
vendor/components/database
```

#### Impact

The diagnostic does not satisfy the specified path-reporting requirement.

This becomes particularly inconvenient for monorepositories containing multiple submodules with common basenames such as `core`, `common`, or `lib`.

#### Minimal fix

Retain repository-relative path information for diagnostics:

- Recursive traversal can carry a raw-byte path prefix.
- Graph-based migration can retain a representative path or reconstruct one through parent relationships.
- Continue to sanitize only when converting the final diagnostic to display text.
- Preserve non-UTF-8 path components internally.

The unsupported-construct classification should remain unchanged.

---

### F-06 — Relative bridge executable paths fail in the CI canary

**Severity: LOW**

**Location:** `tools/mirror_ci.py` — `main()`, `run_canary()`

The script accepts an executable through:

```python
ap.add_argument("--bolt-bridge", default="bolt-bridge")
```

The main migration and verification commands run without an explicit working directory, whereas the canary invokes the same executable from its scratch directory:

```python
run([exe, "init-pair", str(s1), str(s2)], td, env)
```

#### Ordinary reproduction

Run the script from the repository root using a locally compiled executable:

```text
--bolt-bridge ./target/release/bolt-bridge
```

The initial migration can locate the executable relative to the original working directory.

The canary subsequently changes the subprocess working directory to its temporary directory. On POSIX, the relative executable pathname is now resolved relative to that directory.

The executable is not present there.

#### Impact

A valid CI configuration using a locally compiled relative executable can fail during the canary even when the earlier mirror operations succeed.

#### Minimal fix

Resolve the executable once, before changing subprocess working directories.

```python
def resolve_executable(value: str) -> str:
    resolved = shutil.which(value)
    if resolved is None:
        raise FileNotFoundError(f"Executable not found: {value}")
    return str(Path(resolved).resolve())
```

Immediately after argument parsing:

```python
args.bolt_bridge = resolve_executable(args.bolt_bridge)
```

Use that resolved pathname for every subsequent invocation.

---

### F-07 — Explicit `--git-bolt` executable names are not resolved through `PATH`

**Severity: LOW**

**Location:** `tools/mirror_ci.py` — `main()`, BLAKE3 tip reporting.

The default option value is resolved with `shutil.which()`:

```python
ap.add_argument(
    "--git-bolt",
    default=shutil.which("git-bolt") or "",
)
```

However, an explicitly supplied argument is later checked using:

```python
if args.git_bolt and Path(args.git_bolt).is_file():
```

`Path.is_file()` does not perform a `PATH` search.

#### Ordinary reproduction

Assume that `git-bolt` is installed in a directory on `PATH` and is not present in the current working directory.

Compare:

```text
mirror_ci.py ...
```

with:

```text
mirror_ci.py ... --git-bolt git-bolt
```

The first invocation receives the resolved executable pathname through the default argument.

The second receives the literal string `git-bolt`. The `is_file()` condition evaluates against the current working directory and normally returns false.

#### Impact

Explicitly specifying the executable by its command name silently suppresses canonical tip reporting.

The resulting artifacts differ despite both configurations identifying the same installed executable:

- `metrics.json` contains an empty `blake3_tip`.
- `STATUS.md` omits the canonical BLAKE3 row.
- `index.html` omits the canonical BLAKE3 row.

#### Minimal fix

Apply consistent executable resolution to both explicit and default values:

```python
git_bolt = shutil.which(args.git_bolt) if args.git_bolt else None

if git_bolt:
    git_bolt = str(Path(git_bolt).resolve())
    p = run(
        [git_bolt, "id", ref],
        cwd=sha256,
        env=env,
        check=False,
    )
```

If the user explicitly requested an executable that cannot be found, report that configuration error rather than silently omitting the metric.

---

## 3. Positive functional observations

The following implementation choices are consistent with the corresponding ordinary format and translation requirements in the supplied specification.

### `src/store.rs`

- The reverse-shard header layout matches the documented eight-byte structure.
- SHA-1 reverse rows have the expected `19 + 32 = 51` byte stride.
- SHA-256 reverse rows have the expected `31 + 32 = 63` byte stride.
- The index commit constructor uses the documented fixed identity, timestamp, timezone, and commit message.
- The index commit constructor separates immutable object construction from ref publication.

These observations cover visible layout and construction behavior, not the broader security properties of the storage implementation.

### `src/translate.rs`

- Raw octal mode bytes are retained independently of the parsed numeric mode.
- Tree filenames are represented as byte vectors rather than UTF-8 strings.
- Commit header continuation lines are retained within their owning header value.
- Commit message bytes are maintained separately from header rewriting.
- The supplied unit test exercises ordinary cross-format `bolt-links` rewriting and commit-signature removal.

### `src/migrate.rs`

- Pack headers use the standard `PACK` magic and big-endian version and count fields.
- The ordinary non-delta pack-entry size encoder uses the expected four initial size bits followed by seven-bit continuation groups.
- The migration statistics distinguish blobs, trees, commits, tags, and refs.
- The dependency scheduling implementation distinguishes scheduling dependencies from the ordered parent list used during commit rewriting.

These are narrow implementation observations, not an end-to-end Packfile v2 interoperability certification.

### `tools/mirror_ci.py`

- Bundle SHA-256 computation is streamed rather than reading the entire bundle into memory.
- The script uses temporary scratch repositories for its ordinary bidirectional canary.
- Generated metrics are serialized using the JSON standard library.
- Repository paths used for the primary mirror are converted to absolute paths.

---

## 4. Recommended functional regression suite

The following regression cases would cover the reported functional findings.

| Test | Expected result | Finding |
|---|---|---|
| Unsigned annotated tag containing a signature-marker example | Entire original message preserved | F-01 |
| Annotated tag containing a complete trailing signature | Foreign signature removed; preceding message retained | F-01 |
| Historical tagger name encoded using ISO-8859-1 | Original tagger bytes preserved | F-02 |
| Existing reverse shard unreadable under the executing account | Documented store-error classification | F-03 |
| Migration with hundreds of distinct native SHA-256 branch tips | Successful enumeration on Windows and Unix | F-04 |
| Submodule located under several directories | Diagnostic contains complete relative path and OID | F-05 |
| CI invocation using a relative bridge executable | Main operations and canary use the same executable | F-06 |
| CI invocation using an absolute bridge executable | Same behavior as relative executable | F-06 |
| Explicit `--git-bolt git-bolt` with executable on `PATH` | Canonical tip reporting enabled | F-07 |
| Explicit absolute `--git-bolt` path | Reporting equivalent to command-name configuration | F-07 |

For format interoperability, these tests should run in both translation directions and compare the retained metadata as bytes rather than through normalized textual representations.

---

## 5. Release recommendation

**Resolve F-01 through F-05 before claiming full conformance with the supplied specification.** F-06 and F-07 are lower-severity CI compatibility defects that should also be straightforward to address before release.

In particular, F-01 is important because an operation advertised as lossless should not silently remove ordinary release-message content.

The candidate's broader guarantees concerning linearizability, cryptographic verification, adversarial input handling, filesystem security, crash recovery, and concurrent publication remain **unassessed** by this functional review. The absence of findings in those areas must not be interpreted as evidence that the guarantees hold.