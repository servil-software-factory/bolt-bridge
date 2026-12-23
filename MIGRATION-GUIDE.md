# Phased Migration Guide: Moving from Git SHA-1 to Native SHA-256 Without a Flag Day

This guide walks through migrating a real team or open-source project from SHA-1 Git to native SHA-256 Git (`extensions.objectFormat = sha256`) **at your own pace**, with zero downtime, zero required client software, and a clean rollback at every stage.

---

## The Core Idea: Four Reversible Phases

Instead of asking every developer, CI pipeline, downstream packager, and hosting forge to switch on the same weekend, split the migration into four low-risk phases:

```text
Phase 0: Shadow SHA-256 Mirror (read-only)
   └─ Zero impact on existing SHA-1 users; proves full history translates with 100% BLAKE3 parity.

Phase 1: Bidirectional Bridge (opt-in SHA-256 writers)
   └─ SHA-1 remains default; volunteers & new CI jobs push/pull native SHA-256 seamlessly.

Phase 2: SHA-256 Primary + Legacy SHA-1 Bridge
   └─ New clones & main CI use native SHA-256; remaining SHA-1 tools/users keep working via bridge.

Phase 3: Retire SHA-1 Endpoint
   └─ Archive SHA-1 repo (or keep read-only mirror) once SHA-1 traffic drops to zero.
```

---

## Phase 0 — Shadow Native SHA-256 Mirror (Zero Risk)

Start by creating a native SHA-256 mirror of your existing SHA-1 repository and verifying 100% canonical 256-bit BLAKE3 parity across every branch and tag:

```sh
# Sync all branches & tags into a brand-new native SHA-256 bare repo
# (auto-creates project-sha256.git preserving your default branch, runs Packfile v2 + delta repack)
bolt-bridge sync /srv/git/project-sha1.git /srv/git/project-sha256.git --all

# Independently verify 100% canonical 256-bit BLAKE3 parity across every ref
bolt-bridge verify /srv/git/project-sha1.git /srv/git/project-sha256.git
```

Keep it continuously synced via cron or systemd timer (no hooks on your production SHA-1 repo yet!; add `--force` if your mirror must track upstream force-pushes):

```sh
bolt-bridge sync /srv/git/project-sha1.git /srv/git/project-sha256.git --all --prune
```

**What you learn in Phase 0:**
- Confirms your repository history has zero unsupported submodule gitlinks (`160000`).
- Lets CI engineers and curious developers clone `/srv/git/project-sha256.git` read-only and verify build/test tooling on native SHA-256 Git before anyone pushes a commit.

---

## Phase 1 — Turn On Bidirectional Sync (Opt-In SHA-256 Writers)

Once Phase 0 is clean (or straight from an existing SHA-1 bare repo in one shot!), wire the linearizable `pre-receive` and `post-receive` hooks on **both** bare repositories with one command (refusing to clobber existing foreign hooks unless `--force` is passed; always serialized by `/srv/git/project-sha1.git/bolt-bridge.lock`, syncing existing history before arming hooks):

```sh
bolt-bridge init-pair /srv/git/project-sha1.git /srv/git/project-sha256.git
```

Verify both endpoints are healthy:

```sh
bolt-bridge status /srv/git/project-sha1.git /srv/git/project-sha256.git
bolt-bridge verify /srv/git/project-sha1.git /srv/git/project-sha256.git
```

**What happens now:**
- **Existing SHA-1 users change nothing.** Their normal `git push` invokes `pre-receive`, translates only the newly pushed commits (`O(delta)` tree reuse), checks 256-bit BLAKE3 parity, updates the SHA-256 repo atomically in ~60 ms, and completes normally.
- **Early-adopter SHA-256 users clone `/srv/git/project-sha256.git`** with stock Git (`git clone ssh://.../project-sha256.git`). When they `git push`, `pre-receive` bridges their commits back to `/srv/git/project-sha1.git` atomically in ~60 ms.
- **What if two people push to `main` simultaneously (one on SHA-1, one on SHA-256)?** The shared OS file lock serializes the pair; the first push succeeds on both repos, and the second fails compare-and-swap (CAS) with exit code `4` and a clear message asking them to `git pull --rebase` and push again. Neither server ever diverges.
- **What if a push updates 5 branches and branch #4 conflicts?** `bolt-bridge` validates and stages every ref first, then commits all peer refs in **one** atomic `git update-ref --stdin` transaction. Zero partial updates ever leak onto the peer.

### What if a SHA-1 user and a SHA-256 user need to reference the same commit in an issue or chat?

Both servers maintain the commit lookup index of [`git-bolt`](https://github.com/servil-software-factory/git-bolt) 6 (`refs/bolt/index`). Both commits have the **exact same BLAKE3 digest** (`b3:` and 52 characters), and anyone with `git-bolt` can fetch the commit by it from either server:

```sh
# Print the BLAKE3 digest of any commit: the same on both sides
git bolt id HEAD

# Fetch any commit by its digest (even untagged!). This verifies it and prints its Git ID.
git bolt index fetch origin <digest>

# Make a branch of it
git branch review <Git ID>
```

---

## Using Native SHA-256 Locally Against a SHA-1 Forge (e.g., GitHub)

Even when your upstream forge (like GitHub) only speaks SHA-1, you can still maintain a continuously verified native SHA-256 mirror or worktree:

### Option A — Automated CI Mirror & Native SHA-256 Bundles (`tools/mirror_ci.py`)
Run [`tools/mirror_ci.py`](tools/mirror_ci.py) on a schedule (e.g. every 6 hours in GitHub Actions) — it orchestrates standard `git fetch`, `bolt-bridge sync`, `bolt-bridge verify`, and `git bundle create` to publish a verifiable native SHA-256 `.bundle` + `STATUS.md` + `metrics.json` + `index.html`:

```sh
python3 tools/mirror_ci.py \
  --name curl/curl \
  --upstream https://github.com/curl/curl.git \
  --branch master \
  --sha1 ./work/sha1.git \
  --sha256 ./work/sha256.git \
  --out ./status \
  --bundle-out ./status/curl-sha256.bundle
```

Anyone wanting a native SHA-256 clone downloads the verified bundle and runs plain `git clone curl-sha256.bundle`.

### Option B — Local Paired SHA-1 ↔ SHA-256 Bridge for Day-to-Day Work
1. Keep a local bare SHA-1 mirror tracking GitHub (`~/mirrors/proj-sha1.git`) paired with `~/mirrors/proj-sha256.git` via `bolt-bridge init-pair`.
2. Pull from GitHub into `proj-sha1.git` and run `bolt-bridge sync proj-sha1.git proj-sha256.git --all`.
3. Clone `proj-sha256.git` as your daily native SHA-256 working directory, commit and push natively to `proj-sha256.git` (which bridges straight back to `proj-sha1.git`), and push `proj-sha1.git` back to GitHub!

---

## Repositories with Submodules

Because a 20-byte SHA-1 submodule gitlink (`160000`) is invalid in a native SHA-256 tree and has no format-independent canonical BLAKE3 identity without a separate submodule protocol, `bolt-bridge` fails closed with exit code `1` naming the exact submodule path and commit OID rather than weakening canonical 256-bit BLAKE3 verification. Convert submodules to standard dependencies or subtree imports before enabling `bolt-bridge`.

---

## Phase 2 & Phase 3 — Flipping Primary & Retiring SHA-1

- **Phase 2:** Update docs, clone URLs, and primary CI jobs to point to `project-sha256.git`. Keep `project-sha1.git` wired through `bolt-bridge` so older build bots and contributors who haven't upgraded yet continue working without interruption.
- **Rollback at any moment:** Because `project-sha1.git` is always 100% up-to-date and cryptographically verified on every push, rolling back to SHA-1-only is simply removing `hooks/pre-receive` and `hooks/post-receive` from `project-sha1.git`. Zero history is ever lost.
- **Phase 3:** When server logs show zero SHA-1 pushes, remove the bridge hooks from `project-sha256.git` and either retire `project-sha1.git` or keep it as a one-way read-only archive mirror via `bolt-bridge sync`.

---

## Important Operational Notes

- **Commit & tag signatures & Git `extensions.compatObjectFormat` parity:** `bolt-bridge` follows Git's official `hash-function-transition.txt` / `extensions.compatObjectFormat` object conversion byte-for-byte — preserving `gpgsig`/`gpgsig-sha256` on commits, relocating/restoring foreign tag signatures in `gpgsig`/`gpgsig-sha256` on annotated tags, and converting embedded `mergetag` headers identically. Translated plain commits, signed commits, signed tags, and `mergetag` merges therefore produce the **exact same SHA-256 object IDs as stock Git's `extensions.compatObjectFormat = sha256`**, pass `git log --show-signature` without `malformed mergetag` warnings, and round-trip cleanly into Git `compatObjectFormat = sha1` repos without `error: bogus tag object`. Note that in a plain SHA-256 repo without `compatObjectFormat = sha1`, a `gpgsig` header cannot verify on its own; if you want native format-independent cryptographic verification across both sides, use [`git-bolt`](https://github.com/servil-software-factory/git-bolt): the BLAKE3 digests in its tags and stamps are the same on both sides.
- **Backup & crash recovery:** All local digest shards (`bolt-b3/`) are keyed-BLAKE3-checksummed (`BBRV` v3), written atomically via fsynced temp+rename **before** the single atomic ref + `refs/bolt/index` transaction commits. If a local shard is ever damaged on disk, `bolt-bridge` fails closed with exit code `3` rather than trusting corrupt state; because `bolt-b3/` is purely a derived cache, deleting `bolt-b3/` and re-running `bolt-bridge sync` rebuilds clean stores deterministically from authoritative Git objects. If a local Git process crashes after `pre-receive` commits the peer and before updating local refs, retrying the same `git push` (or running `bolt-bridge sync`) heals the pair back into parity cleanly.
