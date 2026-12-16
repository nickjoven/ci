# ci

Shared CI for `nickjoven/*`. One definition, referenced everywhere, audited into place.

## Why this exists

CI kept surfacing as a task. The reason is structural: a workflow copied into
each repository is a workflow that must be *maintained* in each repository, and
maintenance is precisely what you notice — a red X per repo, a stale action
version per repo, the same fix applied twenty times.

The account before this repo existed:

```
0    ket            ← the flagship
0    canon.d
13   harmonics
```

Coverage was uncorrelated with importance. It tracked which repo I happened to
be in the mood to wire. That is the signature of reproduction.

Archivist Law 4 already had the answer: **reference over reproduction. Never
store content that can be referenced.**

## Three layers

**1 · Reference.** The workflows here are `on: workflow_call`. Each repo carries
an eight-line stub that calls one. Bump an action version here and every caller
inherits it; no repository accumulates CI of its own.

```yaml
jobs:
  ci:
    uses: nickjoven/ci/.github/workflows/rust.yml@main
```

**2 · Convergence.** `scripts/audit.py` enumerates the account, detects each
repo's language, and opens a PR adding the stub wherever it is missing.
Scaffolding at creation time fails because you can forget to use the scaffold.
An audit that reconciles cannot be forgotten — a new repo appears, the next run
wires it. Coverage stops being something you do and becomes something that is
true.

**3 · Silence.** A `pre-push` hook (shipped via chezmoi's `init.templateDir`)
runs the same checks locally. CI only surfaces when it *discovers* something; if
local caught it thirty seconds earlier, CI is confirming, and confirmation is
quiet.

Net effect: you notice CI twice — when you set it up, and if it ever legitimately
catches a bug.

## Reusable workflows

| Workflow | Checks | Notable inputs |
|---|---|---|
| `rust.yml` | `cargo fmt --check`, `clippy -D warnings`, `cargo test` | `strict-fmt`, `run-tests`, `test-args`, `clippy-args`, `toolchain` |
| `python.yml` | `compileall`, `ruff`, `pytest` if a suite exists | `strict`, `run-tests`, `python-version` |
| `privacy.yml` | home directories, machine-generated commit identities, agent scratch paths, tailnet addresses, in what a change adds | `full-tree`, `require-noreply`, secret `PRIVACY_TOKENS` |

Defaults are deliberately tolerant. **A rollout that turns eight repos red at
once trains you to ignore the notification** — which is the failure mode this
whole system exists to prevent. Tighten per-repo once a repo is actually clean.

## Privacy guard

Public repositories kept picking up details of the machines the work was done
on: absolute home directories in docs and recorded evidence, a
`user@<host>.localdomain` commit identity from a box with no git identity set,
per-session scratch paths written by coding agents. None is a secret, so secret
scanning never fires, and each is permanent once pushed: GitHub keeps every
commit pushed to a pull request under `refs/pull/N/head`, which only GitHub
Support can remove.

`scripts/privacy_scan.py` is one rule set with two callers.

**The guard is local.** A `pre-push` hook (dotfiles, `~/.config/git/hooks`)
runs the script on exactly the commits a push would publish and refuses the
push. It adds what only the machine knows, its own host name and an optional
token file, so those strings never have to be written down in a public
repository to be refused.

**CI is the backstop.** `privacy.yml` runs the same script on the pull request.
It cannot un-publish anything; it keeps a miss out of the default branch.

```yaml
jobs:
  privacy:
    uses: nickjoven/ci/.github/workflows/privacy.yml@main
```

Three properties matter more than the pattern list:

- **Commit by commit, not net diff.** A detail added in one commit and scrubbed
  in the next is still published with the history, and a merge commit or rebase
  merge carries it onto the default branch. The scan fails that pull request;
  the way out is a squash. For a merge commit, what the merge itself adds
  (a conflict resolution, or anything slipped in) is scanned as well, and
  nothing else: lines the merged branches already had are not reported again.
- **Identity and messages, not just files.** Author and committer addresses and
  commit messages are checked. `require-noreply: true` additionally requires a
  GitHub noreply address on every commit.
- **Findings never echo a supplied token.** `PRIVACY_TOKENS` (an optional
  repository secret, one literal per line) is matched case-insensitively and
  redacted from everything the scan prints: the finding, the file path in its
  location, and any other rule's excerpt. The logs of a public repository are
  public, and the runner only masks the exact spelling of a secret.

Deliberate exceptions stay visible in review: `privacy:allow` on a line of a
file, or a path glob in `.privacy-allow` at the repository root (for retained
evidence that must stay byte-identical). Neither exempts commit messages,
commit identities or file names.

Known limits: on a push with nothing to bound the range (a new branch, a
rewritten history) CI checks the tip commit and the whole tree, not every
commit; the local hook has no such gap, because it asks the remote what it
holds at that moment (remote-tracking refs would only say what it held at the
last fetch, and after a history rewrite they vouch for commits that are gone).
When the remote has moved since the last fetch, the hook fetches those commits
(objects only, no ref of the clone moves) so that the range has a bound; when
the remote cannot be asked at all it falls back to the tracking refs. Text in
encodings other than UTF-8 and UTF-16 is not seen, and neither is anything
inside an encoded payload such as a base64-embedded binary: scan the binary
before it is embedded.

```bash
python3 scripts/privacy_scan.py --tree HEAD                 # everything in the tree
python3 scripts/privacy_scan.py --commits origin/main..HEAD # what a push would add
python3 scripts/privacy_scan.py --commits=--all             # the whole history
python3 -m unittest discover -s tests                       # the tests
```

What it does not do: find secrets (GitHub push protection does that, and it is
free on public repositories), or remove anything already published.

## The audit

```bash
python3 scripts/audit.py                    # dry run, report only
python3 scripts/audit.py --apply            # open PRs
python3 scripts/audit.py --only ket canon.d # restrict
python3 scripts/audit.py --max-age 90       # ignore repos dormant >90d
```

It classifies every repo as **adopted** (references this repo), **own** (has
workflows of its own — left alone), **actionable** (no workflows, has a Rust or
Python marker), **dormant**, or **not applicable**.

The `own` category is load-bearing. An earlier version checked for a file named
literally `ci.yml`, which flagged `harmonics` — thirteen workflows, gate named
`ci-gates.yml` — as uncovered. That would have opened a noise PR against the most
rigorously tested repo in the account.

Nothing merges automatically. Same discipline as
`harmonics/substrate-maintenance.yml`: the bot reconciles what is mechanical and
refuses anything requiring judgment.

## Setup

The scheduled audit needs **`CI_AUDIT_TOKEN`** — a fine-grained PAT with
Contents: read/write, Pull requests: read/write, and Metadata: read, across all
repositories. The default `GITHUB_TOKEN` will not do: it is scoped to this
repository alone and cannot write to others.

That secret is tracked by [`tokenctl`](https://github.com/nickjoven/tokenctl),
which owns credential state for the fleet — exact minting scopes, a live probe,
and the consequence of its absence:

```bash
tokenctl info CI_AUDIT_TOKEN     # exact scopes, and why GITHUB_TOKEN can't work
tokenctl set nickjoven/ci CI_AUDIT_TOKEN   # prompt → probe → store, never in argv
tokenctl status                  # referenced-vs-set across every repo
```

`audit.yml` guards on the empty token and exits 1 before examining anything, so
a missing secret fails **red** rather than auditing zero repositories and
reporting success. That is deliberate: a coverage audit that no-ops green would
under-report coverage while looking healthy — the exact inversion this repo
exists to prevent. tokenctl catches it beforehand; the guard catches rotation or
deletion later. Different layers, both kept.

Runs Mondays 09:00 UTC, or on demand via `workflow_dispatch` with a `dry-run`
toggle. **Until the secret is set, the Monday run will fail loudly** — set it or
disable the schedule.
