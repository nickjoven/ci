#!/usr/bin/env python3
"""privacy_scan: refuse identifying details before they are published.

One rule set, two callers: the reusable workflow in this repository
(.github/workflows/privacy.yml) and a local pre-push hook. The hook is the
real guard, because a push to a public repository is already published by the
time CI sees it (the pull-request ref keeps every pushed commit for good). CI
is the backstop that keeps a miss out of the default branch.

What it looks for, in added lines, commit messages and commit identities:

  home-path         an absolute home directory with a real-looking user name
  windows-home      the Windows and WSL spellings of the same
  agent-scratch     per-session scratch and transcript paths of coding agents
  machine-identity  addresses at a .localdomain or .local host (unset git identity)
  tailnet           addresses in the CGNAT range and tailnet DNS names
  denylist          literal tokens supplied at run time, never stored here
  lan-address       RFC 1918 192.168.x.x addresses          (warning only)
  session-id        a UUID labelled as a session id         (warning only)

It scans commit by commit, not just the net diff: a detail added in one commit
and removed in the next is still published with the history.

Modes (combine freely):
  --commits <rev-list args>   each commit: added lines, message, identity
                              (for a merge: only what the merge itself adds)
  --commit SHA                exactly that one commit, the same way
  --net BASE HEAD             added lines of the net diff (three-dot, merge base)
  --tree [REV]                every blob in REV (default HEAD), binaries included
  --staged                    added lines in the index (pre-commit)
  --pre-push REMOTE           read pre-push ref lines on stdin, scan what is new
                              (--push-url URL: where the push really goes)

Escapes, both visible in review:
  a line of a file containing  privacy:allow  is skipped
  .privacy-allow at the repository root lists path globs exempt from content
  scanning
  Neither applies to commit messages, commit identities or file names.

Exit status: 0 clean (warnings do not fail), 1 findings, 2 usage or git error.
Python 3.8+, standard library only.
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys

ZERO = "0" * 40
MAX_BLOB = 20 * 1024 * 1024
PRAGMA = "privacy:allow"

# Names that stand for "some user" in documentation and container images.
PLACEHOLDERS = {
    "user", "username", "usr", "you", "me", "name", "yourname", "myname",
    "someone", "somebody", "example", "alice", "bob", "carol", "jane", "john",
    "foo", "bar", "dev", "developer", "admin", "root", "runner", "runneradmin",
    "ubuntu", "debian", "ec2-user", "pi", "vscode", "codespace", "node", "app",
    "git", "docker", "builder", "build", "nonroot", "nobody", "linuxbrew",
    "circleci", "travis", "work", "shared", "public", "default", "guest",
    "test", "tester", "demo", "x", "xxx", "u",
}
ROUTE_SUFFIX = re.compile(
    r"\.(html?|js|jsx|ts|tsx|css|php|json|md|txt|png|jpe?g|svg|gif|xml|ya?ml)$", re.I
)

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
MACHINE_DOMAIN = r"(?:localdomain|local|lan|internal|home\.arpa)"

# (rule id, level, pattern, True when group 1 is a user name to vet)
RULES = [
    ("home-path", "block",
     re.compile(r"(?:(?<![A-Za-z0-9_.$}~])|(?<=\\[nrt])|(?<=-[ILD]))/(?:home|Users)/([A-Za-z0-9._-]+)"), True),
    ("windows-home", "block",
     re.compile(r"(?:(?<![A-Za-z0-9])[A-Za-z]:\\{1,2}Users\\{1,2}|/mnt/[a-z]/Users/)([A-Za-z0-9._-]+)"), True),
    ("agent-scratch", "block",
     re.compile(r"/tmp/claude-[0-9]+|\.claude/projects/-[A-Za-z0-9-]+"), False),
    # In content only the unmistakable default (an address at a .localdomain
    # host) is refused: fixtures legitimately use made-up .local addresses. Commit
    # identities get the stricter check in check_email().
    ("machine-identity", "block",
     re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.localdomain\b"), False),
    ("tailnet", "block",
     re.compile(r"(?<![0-9.])(?!100\.64\.0\.)100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9.])"
                r"|\b[a-z0-9-]+\.ts\.net\b"), False),
    ("lan-address", "warn",
     re.compile(r"(?<![0-9.])192\.168\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9.])"), False),
    ("session-id", "warn",
     re.compile(r"session[_ -]?id[\"' :=]{1,4}" + UUID, re.I), False),
]

BOT_EMAILS = {"noreply@github.com", "noreply@anthropic.com"}
NOREPLY_SUFFIX = "@users.noreply.github.com"


class GitError(Exception):
    pass


def git(*args, check=True, stdin=None):
    """Run git, return stdout as bytes."""
    proc = subprocess.run(
        # Pin every setting that could change the output this script parses:
        # a signature block ahead of the format (log.showSignature) once made a
        # signed commit look like a merge, and its content went unscanned.
        # --no-replace-objects: a push sends the real object, so scan the real
        # object, not whatever refs/replace says stands in for it.
        ("git", "--no-replace-objects", "-c", "core.quotePath=false", "-c", "log.showSignature=false",
         "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
         "-c", "diff.srcPrefix=a/", "-c", "diff.dstPrefix=b/") + args,
        input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        raise GitError("git %s: %s" % (" ".join(args), proc.stderr.decode("utf-8", "replace").strip()))
    return proc.stdout


def have_commit(sha):
    return subprocess.call(("git", "--no-replace-objects", "cat-file", "-e", sha + "^{commit}"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0


_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def unquote_path(name):
    """A path as git prints it in a diff header: quoted C-style when it holds a
    quote, a backslash or a control character. Returns the real path, spaces
    at either end included (they are part of the name)."""
    if not (len(name) >= 2 and name.startswith('"') and name.endswith('"')):
        return name
    raw, out, i = name[1:-1].encode("utf-8", "surrogateescape"), bytearray(), 0
    while i < len(raw):
        c = raw[i]
        if c != 0x5C or i + 1 >= len(raw):
            out.append(c)
            i += 1
            continue
        nxt = chr(raw[i + 1])
        if nxt in _C_ESCAPES:
            out.append(_C_ESCAPES[nxt])
            i += 2
        elif nxt in "01234567":
            j = i + 1
            while j < len(raw) and j < i + 4 and chr(raw[j]) in "01234567":
                j += 1
            out.append(int(raw[i + 1:j], 8) & 0xFF)
            i = j
        else:
            out.append(c)
            i += 1
    return out.decode("utf-8", "replace")


def placeholder(name):
    low = name.lower().strip(".")
    return (
        not low
        or low in PLACEHOLDERS
        or low.startswith("your")
        or bool(ROUTE_SUFFIX.search(low))
    )


class Scanner:
    def __init__(self, tokens=(), allow_globs=(), require_noreply=False, allow_emails=()):
        self.findings = []          # (level, rule, where, excerpt)
        self._seen = set()
        self.allow_globs = list(allow_globs)
        self.require_noreply = require_noreply
        self.allow_emails = {e.lower() for e in allow_emails} | BOT_EMAILS
        toks = sorted({t.strip() for t in tokens if len(t.strip()) >= 3}, key=len, reverse=True)
        self.deny = re.compile("|".join(re.escape(t) for t in toks), re.I) if toks else None

    # -- reporting ---------------------------------------------------------
    def clean(self, text):
        """What may be printed: no supplied token (matched the way the scan
        matches, case-insensitively: the Actions runner only masks the exact
        spelling of a secret), no control characters (a file name with a
        newline could otherwise forge a workflow command)."""
        if self.deny is not None:
            text = self.deny.sub("<redacted>", text)
        return re.sub(r"[\x00-\x1f\x7f]", "?", text)

    def add(self, level, rule, where, excerpt, key=None):
        where, excerpt = self.clean(where), self.clean(excerpt)[:80]
        k = (rule, key if key is not None else where, excerpt)
        if k in self._seen:
            return
        self._seen.add(k)
        self.findings.append((level, rule, where, excerpt))

    def blocked(self):
        return [f for f in self.findings if f[0] == "block"]

    # -- text --------------------------------------------------------------
    def scan_line(self, line, where, key=None, pragma=True):
        if pragma and PRAGMA in line:
            return
        for rule, level, pat, vet in RULES:
            for m in pat.finditer(line):
                if vet and placeholder(m.group(1)):
                    continue
                self.add(level, rule, where, m.group(0), key)
        if self.deny is not None and self.deny.search(line):
            # Never echo a denylisted token: CI logs of a public repo are public.
            self.add("block", "denylist", where, "<denylisted token>", key)

    def scan_name(self, path, origin=""):
        """A file's own path is published too. No pragma, no exemption."""
        self.scan_line(path, "%s%s (file name)" % (origin, path), key=("name", path), pragma=False)

    def path_exempt(self, path):
        return any(fnmatch.fnmatchcase(path, g) for g in self.allow_globs)

    def scan_blob(self, data, label):
        """Whole file. Binary data is scanned too (build artefacts embed paths)."""
        binary = b"\0" in data[:8192]
        text = data.decode("latin-1" if binary else "utf-8", "replace")
        if binary:
            # No meaningful line numbers; report once per distinct match.
            for chunk in re.split(r"[\0\n]", text):
                if chunk:
                    self.scan_line(chunk, "%s (binary)" % label, key=label)
            # UTF-16 text (Windows tools, media metadata) is ASCII with a NUL
            # after every character: squeeze the NULs out and look again.
            for chunk in data.replace(b"\0", b"").decode("latin-1").split("\n"):
                if chunk:
                    self.scan_line(chunk, "%s (binary)" % label, key=label)
            return
        for n, line in enumerate(text.split("\n"), 1):
            self.scan_line(line, "%s:%d" % (label, n), key=(label, line))

    @staticmethod
    def _new_path(raw):
        """Path from a '+++ b/path' header line; None for a deletion."""
        name = raw[4:].decode("utf-8", "replace")
        if name.endswith("\t"):
            name = name[:-1]                  # git appends a tab to names with spaces
        name = unquote_path(name)
        if name == "/dev/null":
            return None
        return name[2:] if name[:2] in ("b/", "w/", "i/") else name

    def scan_patch(self, patch, origin=""):
        """Added lines of a unified diff produced with -U0."""
        path, header, lineno = None, False, 0
        for raw in patch.split(b"\n"):
            if raw.startswith(b"diff --git "):
                path, header = None, True
                continue
            if header and raw.startswith(b"+++ "):
                path = self._new_path(raw)
                if path is not None:
                    self.scan_name(path, origin)
                continue
            if raw.startswith(b"@@ "):
                header = False
                m = re.match(rb"@@ -\S+ \+(\d+)", raw)
                lineno = int(m.group(1)) if m else 0
                continue
            if header or path is None:
                continue
            if raw.startswith(b"+"):
                if not self.path_exempt(path):
                    line = raw[1:].decode("utf-8", "replace")
                    where = "%s%s:%d" % (origin, path, lineno)
                    self.scan_line(line, where, key=(path, line))
                lineno += 1

    def scan_combined(self, patch, nparents, origin=""):
        """Lines a merge commit adds that none of its parents had (a combined
        diff from `diff-tree --cc -U0`): conflict resolutions and anything
        slipped into the merge itself."""
        path, header, lineno = None, False, 0
        section, opaque = None, set()
        marker = b"@" * (nparents + 1) + b" "
        for raw in patch.split(b"\n"):
            if raw.startswith(b"diff --cc ") or raw.startswith(b"diff --combined "):
                path, header = None, True
                section = unquote_path(raw.split(b" ", 2)[2].decode("utf-8", "replace"))
                continue
            if header and section and raw.startswith(b"Binary files "):
                opaque.add(section)           # binary content, or a -diff attribute
                continue
            if header and raw.startswith(b"+++ "):
                path = self._new_path(raw)
                continue
            if raw.startswith(marker):
                header = False
                m = re.search(rb" \+(\d+)", raw)
                lineno = int(m.group(1)) if m else 0
                continue
            if header or path is None or len(raw) < nparents:
                continue
            flags = raw[:nparents]
            if b"-" in flags:
                continue                      # not in the merge result
            if flags == b"+" * nparents and not self.path_exempt(path):
                line = raw[nparents:].decode("utf-8", "replace")
                self.scan_line(line, "%s%s:%d" % (origin, path, lineno), key=(path, line))
            lineno += 1
        return opaque

    # -- commits -----------------------------------------------------------
    def check_email(self, email, where):
        low = email.lower()
        domain = low.rpartition("@")[2]
        if "@" not in low:
            self.add("block", "commit-identity", where, "malformed address <%s>" % email)
        elif "." not in domain or re.search(r"\." + MACHINE_DOMAIN + r"$", domain):
            self.add("block", "commit-identity", where, "machine-generated address <%s>" % email)
        elif self.require_noreply and not (low.endswith(NOREPLY_SUFFIX) or low in self.allow_emails):
            # The address is the finding; say which side, not what it is.
            self.add("block", "commit-identity", where, "address is not a GitHub noreply address")
        if self.deny is not None and self.deny.search(email):
            self.add("block", "denylist", where, "<denylisted token>")

    def scan_commit(self, sha):
        """Identity, message and added content of one commit, merge or not."""
        short = sha[:9]
        meta = git("show", "-s", "--no-show-signature",
                   "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", sha).decode("utf-8", "replace")
        an, ae, cn, ce, body = (meta.split("\0", 4) + [""] * 5)[:5]
        # rev-list is plumbing: "<sha> <parent>..." and nothing else.
        nparents = len(git("rev-list", "--parents", "--no-walk", sha).decode().split()) - 1
        self.check_email(ae, "commit %s author" % short)
        self.check_email(ce, "commit %s committer" % short)
        for who, name in (("author", an), ("committer", cn)):
            if self.deny is not None and self.deny.search(name):
                self.add("block", "denylist", "commit %s %s name" % (short, who), "<denylisted token>")
        for n, line in enumerate(body.split("\n"), 1):
            # No pragma here: a commit message cannot be reviewed line by line.
            self.scan_line(line, "commit %s message:%d" % (short, n), pragma=False)
        if nparents > 1:
            # What the merged commits add is scanned with those commits. Here:
            # only what the merge itself introduces.
            patch = git("diff-tree", "--cc", "-U0", "-r", "--no-commit-id", "--no-color",
                        "--no-ext-diff", "--no-textconv", sha)
            opaque = self.scan_combined(patch, nparents, origin="%s:" % short)
            names = git("diff-tree", "--cc", "--name-only", "-r", "-z", "--no-commit-id", sha)
            for raw in names.split(b"\0"):
                if not raw:
                    continue
                path = raw.decode("utf-8", "replace")
                self.scan_name(path, "%s:" % short)
                # Where git will not diff the file (binary content, or a -diff
                # attribute) there are no added lines to look at: scan it whole.
                # Not every file without hunks: a file both sides edited and
                # git merged cleanly has none either, and its old content is
                # not something this merge adds.
                if path in opaque and not self.path_exempt(path):
                    self.scan_object("%s:%s" % (sha, path), "%s:%s" % (short, path))
            return
        patch = git("diff-tree", "-p", "-U0", "-r", "--root", "--no-commit-id", "--no-color",
                    "--no-ext-diff", "--no-textconv", "--no-renames", sha)
        self.scan_patch(patch, origin="%s:" % short)
        # Binary files have no added lines in a patch: scan the new blob whole.
        stat = git("diff-tree", "-r", "--root", "--no-commit-id", "--no-renames",
                   "--diff-filter=ACMR", "--numstat", "-z", sha)
        for entry in stat.split(b"\0"):
            parts = entry.split(b"\t", 2)
            if len(parts) != 3:
                continue
            path = parts[2].decode("utf-8", "replace")
            self.scan_name(path, "%s:" % short)      # empty files have no patch header
            if parts[0] == b"-" and not self.path_exempt(path):
                self.scan_object("%s:%s" % (sha, path), "%s:%s" % (short, path))

    def scan_object(self, spec, label):
        size = git("cat-file", "-s", spec, check=False).strip()
        if not size.isdigit():
            return
        if int(size) > MAX_BLOB:
            self.add("warn", "too-large", label, "not scanned (%s bytes)" % size.decode())
            return
        self.scan_blob(git("cat-file", "blob", spec), label)

    def scan_commits(self, revargs):
        out = git("rev-list", *revargs).decode().split()
        for sha in out:
            self.scan_commit(sha)
        return len(out)

    def scan_net(self, base, head):
        for spec in ("%s...%s" % (base, head), "%s..%s" % (base, head)):
            try:
                patch = git("diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
                            "--no-renames", spec)
            except GitError:
                continue
            self.scan_patch(patch)
            stat = git("diff", "--no-renames", "--diff-filter=ACMR", "--numstat", "-z", spec)
            for entry in stat.split(b"\0"):
                parts = entry.split(b"\t", 2)
                if len(parts) == 3 and parts[0] == b"-":
                    path = parts[2].decode("utf-8", "replace")
                    if not self.path_exempt(path):
                        self.scan_object("%s:%s" % (head, path), path)
            return
        raise GitError("cannot diff %s and %s" % (base, head))

    def scan_tree(self, rev):
        listing = git("ls-tree", "-r", "-z", rev)
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            meta, _, path = entry.partition(b"\t")
            _mode, kind, sha = meta.decode().split()
            path = path.decode("utf-8", "replace")
            if kind != "blob":
                continue                      # gitlinks (submodules) have no content here
            self.scan_name(path)
            if not self.path_exempt(path):
                self.scan_object(sha, path)

    def scan_staged(self):
        self.scan_patch(git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff",
                            "--no-textconv", "--no-renames"))

    def scan_pre_push(self, remote, lines, url=None):
        """What a push would newly publish: for an update, the range from the
        remote's tip; for a new ref, everything the remote does not hold.

        "Does not hold" is asked of the remote itself. Remote-tracking refs only
        say what it held at the last fetch: after a history rewrite on the
        remote they still vouch for the old commits, and a push from a stale
        clone would put those back unscanned."""
        target = url or remote
        target_shown = re.sub(r"://[^/@\s]+@", "://", target)    # never print credentials
        todo = []
        for line in lines:
            parts = line.split()
            if len(parts) == 4 and parts[1] != ZERO:   # a delete publishes nothing
                todo.append((parts[1], parts[3]))
        need_bound = any(rsha == ZERO or not have_commit(rsha) for _l, rsha in todo)
        published = ["--remotes=%s" % remote]
        # (the tracking refs describe the fetch side; with a separate pushurl
        # they are the best available guess when the push side cannot be asked)
        if need_bound and not os.environ.get("PRIVACY_OFFLINE"):
            refs = remote_refs(target)
            if refs is not None:
                # refs holds only names that are valid ref names (remote_refs):
                # a name like "refs/heads/x:refs/heads/main" would otherwise be
                # a refspec and let a hostile remote move a ref of this clone.
                missing = sorted(ref for ref, sha in refs.items()
                                 if ref.startswith("refs/heads/") and not have_commit(sha))
                if missing:
                    # The remote moved since the last fetch. Without those
                    # commits nothing bounds the range and the whole history
                    # would be scanned (and blamed on this push). Get the
                    # objects; no ref of this clone is moved.
                    # --refmap= : without it git "opportunistically" updates the
                    # remote-tracking refs of a matching configured remote.
                    remote_git(("fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                                "--no-recurse-submodules", "--refmap=", target) + tuple(missing),
                               timeout=120)
                    if any(not have_commit(refs[ref]) for ref in missing):
                        raise GitError(
                            "%s holds commits this clone does not have, so what this push would "
                            "newly publish cannot be worked out. Run `git fetch %s` and push again."
                            % (target_shown, target_shown))
                published = sorted({sha for sha in refs.values() if have_commit(sha)})
        total = 0
        for lsha, rsha in todo:
            if rsha != ZERO and have_commit(rsha):
                revargs = ["%s..%s" % (rsha, lsha)]
            else:
                revargs = [lsha, "--not"] + published
            total += self.scan_commits(revargs)
        return total


def remote_git(args, timeout):
    """Run a git command that talks to a remote: no credential prompt (the push
    itself already authenticated; a second prompt inside a hook is a trap), and
    on timeout the whole process group goes, transport helper included.
    Returns stdout, or None when it failed or timed out."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        proc = subprocess.Popen(("git",) + tuple(args), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                env=env, start_new_session=True)
    except OSError:
        return None
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            pass
        proc.wait()
        return None
    return out if proc.returncode == 0 else None


def remote_refs(target):
    """{refname: sha} for the remote's branches and tags, or None if it cannot be asked."""
    out = remote_git(("ls-remote", "--heads", "--tags", target), timeout=20)
    if out is None:
        return None
    refs = {}
    for ln in out.decode("utf-8", "replace").splitlines():
        sha, _, ref = ln.partition("\t")
        if re.fullmatch(r"[0-9a-f]{40,64}", sha) and valid_ref(ref):
            refs[ref] = sha
    return refs


_BAD_REF = re.compile(r"[:*?\[\\^~\s\x00-\x1f\x7f]|\.\.|@\{|//|/\.|\.lock(/|$)|[/.]$")


def valid_ref(ref):
    """A real, fully qualified ref name (the rules of git-check-ref-format):
    nothing git would read as a refspec (":"), a pattern ("*"), a revision
    expression or an option."""
    return ref.startswith("refs/") and len(ref) < 1024 and not _BAD_REF.search(ref)


def load_allow_globs(rev=None):
    data = b""
    try:
        top = git("rev-parse", "--show-toplevel").decode().strip()
        fp = os.path.join(top, ".privacy-allow")
        if os.path.isfile(fp):
            with open(fp, "rb") as fh:
                data = fh.read()
    except (GitError, OSError):
        pass
    if not data:
        data = git("show", "%s:.privacy-allow" % (rev or "HEAD"), check=False)
    globs = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        globs.append(line + "*" if line.endswith("/") else line)
    return globs


def load_tokens(files, env_value, with_self):
    toks = []
    for fp in files:
        try:
            with open(os.path.expanduser(fp), encoding="utf-8") as fh:
                toks += [ln for ln in fh.read().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError:
            pass
    if env_value:
        toks += re.split(r"[\n,]", env_value)
    if with_self:
        import socket
        host = socket.gethostname().split(".")[0]
        if host and host.lower() not in ("localhost", "runner"):
            toks.append(host)
    return toks


def emit(findings, github):
    for level, rule, where, excerpt in findings:
        tag = "BLOCK" if level == "block" else "warn "
        print("%s  %-16s %s  %s" % (tag, rule, where, excerpt))
        if github:
            esc = lambda s: s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            kind = "error" if level == "block" else "warning"
            print("::%s title=privacy/%s::%s %s" % (kind, rule, esc(where), esc(excerpt)))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Refuse identifying details before they are published.")
    ap.add_argument("--commits", nargs="+", metavar="REVARG", action="append", default=[])
    ap.add_argument("--commit", metavar="SHA", action="append", default=[])
    ap.add_argument("--net", nargs=2, metavar=("BASE", "HEAD"), action="append", default=[])
    ap.add_argument("--tree", nargs="?", const="HEAD", metavar="REV")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--pre-push", metavar="REMOTE")
    ap.add_argument("--push-url", metavar="URL",
                    help="with --pre-push: the URL being pushed to (a remote's pushurl can differ from its url)")
    ap.add_argument("--tokens-file", action="append", default=[],
                    help="file of literal tokens to refuse, one per line (kept out of the repository)")
    ap.add_argument("--self", dest="with_self", action="store_true",
                    help="also refuse this machine's host name")
    ap.add_argument("--require-noreply", action="store_true",
                    help="commit identities must use a GitHub noreply address")
    ap.add_argument("--allow-email", action="append", default=[])
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    if not (args.commits or args.commit or args.net or args.tree or args.staged or args.pre_push):
        ap.error("pick at least one of --commits, --commit, --net, --tree, --staged, --pre-push")

    require = args.require_noreply or os.environ.get("PRIVACY_REQUIRE_NOREPLY", "") in ("1", "true")
    try:
        sc = Scanner(
            tokens=load_tokens(args.tokens_file, os.environ.get("PRIVACY_TOKENS", ""), args.with_self),
            allow_globs=load_allow_globs(args.tree),
            require_noreply=require,
            allow_emails=args.allow_email,
        )
        n = 0
        for revargs in args.commits:
            n += sc.scan_commits(revargs)
        for sha in args.commit:
            n += sc.scan_commits(["--no-walk", sha])
        for base, head in args.net:
            sc.scan_net(base, head)
        if args.tree:
            sc.scan_tree(args.tree)
        if args.staged:
            sc.scan_staged()
        if args.pre_push:
            n += sc.scan_pre_push(args.pre_push, sys.stdin.read().splitlines(), args.push_url)
    except GitError as exc:
        print("privacy_scan: %s" % exc, file=sys.stderr)
        return 2

    emit(sc.findings, os.environ.get("GITHUB_ACTIONS") == "true")
    blocked = sc.blocked()
    if blocked:
        print("\nprivacy_scan: %d finding(s) would publish identifying details." % len(blocked), file=sys.stderr)
        print("Use a relative path, $HOME, or a placeholder; set a noreply git identity; or, for a\n"
              "deliberate exception, add  %s  to the line or a glob to .privacy-allow." % PRAGMA,
              file=sys.stderr)
        return 1
    if not args.quiet:
        warns = len(sc.findings)
        print("privacy_scan: clean (%d commit(s) checked%s)" % (n, ", %d warning(s)" % warns if warns else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
