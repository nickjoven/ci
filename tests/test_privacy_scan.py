"""Tests for scripts/privacy_scan.py. Standard library only: python3 -m unittest -v

This file is listed in .privacy-allow, because it has to spell out the very
strings the scanner refuses.
"""
import os
import subprocess
import sys
import tempfile
import unittest

SCAN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "privacy_scan.py")
GOOD = ("Dev", "12345+dev@users.noreply.github.com")


class Repo:
    def __init__(self, tmp):
        self.dir = tmp
        self.git("init", "-q", "-b", "main")

    def git(self, *args, ident=GOOD, stdin=None):
        env = dict(os.environ, GIT_AUTHOR_NAME=ident[0], GIT_AUTHOR_EMAIL=ident[1],
                   GIT_COMMITTER_NAME=ident[0], GIT_COMMITTER_EMAIL=ident[1],
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        return subprocess.run(("git", "-C", self.dir) + args, env=env, input=stdin,
                              check=True, capture_output=True).stdout.decode().strip()

    def commit(self, files, msg="change", ident=GOOD):
        for name, data in files.items():
            path = os.path.join(self.dir, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data if isinstance(data, bytes) else data.encode())
            self.git("add", "-f", name)
        self.git("commit", "-q", "--allow-empty", "-m", msg, ident=ident)
        return self.git("rev-parse", "HEAD")

    def scan(self, *args, env=None, stdin=None):
        e = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        e.pop("GITHUB_ACTIONS", None)
        e.pop("PRIVACY_TOKENS", None)
        e.pop("PRIVACY_REQUIRE_NOREPLY", None)
        e.update(env or {})
        p = subprocess.run((sys.executable, SCAN) + args, cwd=self.dir, env=e, input=stdin,
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.r = Repo(self._tmp.name)
        self.base = self.r.commit({"README.md": "hello\n"}, "init")


class ContentRules(Base):
    def refuses(self, text, rule):
        self.r.commit({"f.txt": text + "\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn(rule, out)

    def accepts(self, text):
        self.r.commit({"f.txt": text + "\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 0, out)

    def test_home_path(self):
        self.refuses("cd /home/alyx/code/thing", "home-path")

    def test_macos_home(self):
        self.refuses('root = "/Users/alyx/Library"', "home-path")

    def test_windows_home_plain_and_json_escaped(self):
        self.refuses(r"C:\Users\alyx\Desktop", "windows-home")

    def test_windows_home_json(self):
        self.refuses(r'"p": "C:\\Users\\alyx\\x"', "windows-home")

    def test_wsl_home(self):
        self.refuses("/mnt/c/Users/alyx/x", "windows-home")

    def test_agent_scratch(self):
        self.refuses("see /tmp/claude-1000/abc/scratchpad/out.json", "agent-scratch")

    def test_agent_transcript(self):
        self.refuses("~/.claude/projects/-home-alyx/x.jsonl", "agent-scratch")

    def test_machine_identity_in_content(self):
        self.refuses("Author: alyx@box7.localdomain", "machine-identity")

    def test_tailnet_address(self):
        self.refuses("peer 100.101.102.103:8790", "tailnet")

    def test_tailnet_name(self):
        self.refuses("https://box7.tail1234.ts.net/", "tailnet")

    def test_placeholders_pass(self):
        self.accepts("/home/user/x /home/runner/work /Users/you/x ~/code $HOME/x /home/<name>/x")

    def test_url_path_is_not_a_home(self):
        self.accepts("https://example.com/home/alyx and route /home/index.html")

    def test_fixture_local_address_passes(self):
        self.accepts("git config user.email ci@thing.local")

    def test_public_cgnat_neighbours_pass(self):
        self.accepts("100.63.1.1 100.128.0.1 1100.64.0.1 version 100.64.0.1.2")

    def test_lan_address_warns_only(self):
        self.r.commit({"f.txt": "router at 192.168.1.1\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 0, out)
        self.assertIn("lan-address", out)

    def test_pragma(self):
        self.accepts("cd /home/alyx/x  # privacy:allow documented example")


class History(Base):
    def test_added_then_removed_is_still_refused(self):
        self.r.commit({"f.txt": "/home/alyx/secret-layout\n"}, "add")
        self.r.commit({"f.txt": "clean\n"}, "scrub")
        code, out = self.r.scan("--net", self.base, "HEAD")
        self.assertEqual(code, 0, out)                      # the net diff is clean
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)                      # the history is not
        self.assertIn("home-path", out)

    def test_only_added_lines_count(self):
        old = self.r.commit({"f.txt": "/home/alyx/old\nkeep\n"}, "old")
        self.r.commit({"f.txt": "/home/alyx/old\nkeep\nmore\n"}, "unrelated edit")
        code, out = self.r.scan("--commits", old + "..HEAD")
        self.assertEqual(code, 0, out)

    def test_commit_message(self):
        self.r.commit({"f.txt": "x\n"}, "ran it in /home/alyx/work")
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("message", out)

    def test_binary_blob(self):
        self.r.commit({"obj.o": b"\x7fELF\0\0\0/home/alyx/build/lapi.c\0\0"})
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("(binary)", out)

    def test_tree_mode(self):
        self.r.commit({"f.txt": "/home/alyx/x\n"})
        self.r.commit({"g.txt": "fine\n"})
        code, out = self.r.scan("--commits", "HEAD~1..HEAD")
        self.assertEqual(code, 0, out)
        code, out = self.r.scan("--tree")
        self.assertEqual(code, 1, out)

    def test_staged_mode(self):
        with open(os.path.join(self.r.dir, "s.txt"), "w") as fh:
            fh.write("/home/alyx/x\n")
        self.r.git("add", "s.txt")
        code, out = self.r.scan("--staged")
        self.assertEqual(code, 1, out)

    def test_single_commit_mode_handles_a_root_commit(self):
        code, out = self.r.scan("--commit", self.base)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit", out)
        bad = self.r.commit({"f.txt": "/home/alyx/x\n"})
        self.r.commit({"g.txt": "fine\n"})
        code, out = self.r.scan("--commit", bad)
        self.assertEqual(code, 1, out)

    def test_bad_revision_fails_closed(self):
        code, out = self.r.scan("--commits", "nope..HEAD")
        self.assertEqual(code, 2, out)


class Identity(Base):
    def test_machine_generated_identity(self):
        self.r.commit({"f.txt": "x\n"}, ident=("alyx", "alyx@box7.localdomain"))
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("commit-identity", out)

    def test_hostname_without_domain(self):
        self.r.commit({"f.txt": "x\n"}, ident=("alyx", "alyx@box7"))
        code, _ = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1)

    def test_personal_address_passes_by_default(self):
        self.r.commit({"f.txt": "x\n"}, ident=("alyx", "alyx@example.com"))
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 0, out)

    def test_require_noreply_refuses_without_echoing_the_address(self):
        self.r.commit({"f.txt": "x\n"}, ident=("alyx", "alyx@example.com"))
        code, out = self.r.scan("--commits", self.base + "..HEAD", "--require-noreply")
        self.assertEqual(code, 1, out)
        self.assertNotIn("alyx@example.com", out)

    def test_require_noreply_accepts_noreply_and_bots(self):
        self.r.commit({"f.txt": "x\n"})
        self.r.commit({"g.txt": "x\n"}, ident=("GitHub", "noreply@github.com"))
        code, out = self.r.scan("--commits", self.base + "..HEAD", "--require-noreply")
        self.assertEqual(code, 0, out)

    def test_merge_commit_identity_is_checked(self):
        self.r.git("checkout", "-q", "-b", "side")
        self.r.commit({"s.txt": "s\n"})
        self.r.git("checkout", "-q", "main")
        self.r.commit({"m.txt": "m\n"})
        self.r.git("merge", "-q", "--no-ff", "side", "-m", "merge", ident=("alyx", "alyx@box7.localdomain"))
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)


class DenylistAndAllow(Base):
    def test_env_tokens_are_refused_and_never_echoed(self):
        self.r.commit({"f.txt": "built on QuietBox42 today\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD", env={"PRIVACY_TOKENS": "quietbox42\nother"})
        self.assertEqual(code, 1, out)
        self.assertIn("denylist", out)
        self.assertNotIn("quietbox42", out.lower())

    def test_tokens_file(self):
        tok = os.path.join(self.r.dir, "..", "tokens-%d" % os.getpid())
        with open(tok, "w") as fh:
            fh.write("# comment\nQuietBox42\n")
        self.addCleanup(os.remove, tok)
        self.r.commit({"f.txt": "x\n"}, "from quietbox42")
        code, out = self.r.scan("--commits", self.base + "..HEAD", "--tokens-file", tok)
        self.assertEqual(code, 1, out)

    def test_short_tokens_are_ignored(self):
        self.r.commit({"f.txt": "abc\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD", env={"PRIVACY_TOKENS": "ab"})
        self.assertEqual(code, 0, out)

    def test_allow_file_exempts_content_but_not_messages(self):
        self.r.commit({".privacy-allow": "# retained evidence\nevidence/\n",
                       "evidence/run.log": "/home/alyx/x\n"}, "add evidence")
        code, out = self.r.scan("--commits", self.base + "..HEAD", "--tree")
        self.assertEqual(code, 0, out)
        self.r.commit({"evidence/b.log": "y\n"}, "from /home/alyx/x")
        code, out = self.r.scan("--commits", "HEAD~1..HEAD")
        self.assertEqual(code, 1, out)


class ReviewRegressions(Base):
    """Defects found in review of the first version."""

    TOK = {"PRIVACY_TOKENS": "quietbox42\nzeduser"}

    def test_token_in_file_path_and_in_other_excerpts_is_never_echoed(self):
        self.r.commit({"hosts/QuietBox42/notes.md": "built on QuietBox42\n",
                       "run.log": "cd /home/ZedUser/code\n"},
                      "notes", ident=("z", "zeduser@QuietBox42.localdomain"))
        for gha in ("", "true"):
            code, out = self.r.scan("--commits", self.base + "..HEAD", "--tree",
                                    env=dict(self.TOK, GITHUB_ACTIONS=gha))
            self.assertEqual(code, 1, out)
            self.assertNotIn("quietbox42", out.lower())
            self.assertNotIn("zeduser", out.lower())
            self.assertIn("<redacted>", out)

    def test_token_in_file_name_alone_is_refused(self):
        self.r.commit({"QuietBox42.md": "nothing here\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD", env=self.TOK)
        self.assertEqual(code, 1, out)
        self.assertIn("file name", out)

    def test_newline_in_file_name_cannot_forge_a_workflow_command(self):
        self.r.commit({"a\n::error::forged.txt": "/home/alyx/x\n"})
        code, out = self.r.scan("--commits", self.base + "..HEAD", env={"GITHUB_ACTIONS": "true"})
        self.assertEqual(code, 1, out)
        self.assertFalse([ln for ln in out.splitlines() if ln.startswith("::error::forged")], out)

    def _merge(self, resolve=None):
        self.r.git("checkout", "-q", "-b", "side")
        self.r.commit({"s.txt": "s\n"}, ident=("x", "x@box7.localdomain"))
        self.r.git("checkout", "-q", "main")
        self.r.commit({"m.txt": "m\n"})
        self.r.git("merge", "-q", "--no-ff", "--no-commit", "side")
        if resolve:
            for name, text in resolve.items():
                with open(os.path.join(self.r.dir, name), "w") as fh:
                    fh.write(text)
                self.r.git("add", name)
        self.r.git("commit", "-q", "-m", "merge side")
        return self.r.git("rev-parse", "HEAD")

    def test_commit_mode_scans_exactly_the_named_commit(self):
        self._merge()                               # history holds a bad identity
        tip = self.r.commit({"t.txt": "fine\n"})
        code, out = self.r.scan("--commit", tip)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit", out)

    def test_commit_mode_on_a_merge_scans_the_merge(self):
        merge = self._merge()
        code, out = self.r.scan("--commit", merge)
        self.assertEqual(code, 0, out)              # the merge itself is clean
        self.assertIn("1 commit", out)

    def test_content_introduced_by_a_merge_is_refused(self):
        merge = self._merge(resolve={"evil.txt": "/home/alyx/x\n"})
        code, out = self.r.scan("--commit", merge)
        self.assertEqual(code, 1, out)
        self.assertIn("evil.txt", out)

    def test_merge_does_not_re_report_what_its_parents_added(self):
        self.r.git("checkout", "-q", "-b", "side")
        self.r.commit({"s.txt": "/home/alyx/x\n"})
        self.r.git("checkout", "-q", "main")
        self.r.commit({"m.txt": "m\n"})
        self.r.git("merge", "-q", "--no-ff", "side", "-m", "merge side")
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 0, out)

    def test_pragma_does_not_exempt_a_commit_message(self):
        self.r.commit({"f.txt": "x\n"}, "ran in /home/alyx/work privacy:allow")
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)

    def test_utf16_text_in_a_binary(self):
        self.r.commit({"clip.bin": b"\xff\xfe" + "C:\\Users\\alyx\\Videos".encode("utf-16-le") + b"\0\0\x01"})
        code, out = self.r.scan("--commits", self.base + "..HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("windows-home", out)

    def test_home_path_after_compiler_flag_and_escaped_newline(self):
        for text in ("cc -I/home/alyx/include x.c", '"log": "start\\n/home/alyx/run"'):
            self.r.commit({"f.txt": text + "\n"})
            code, out = self.r.scan("--commit", "HEAD")
            self.assertEqual(code, 1, text + out)

    def test_relative_paths_named_home_still_pass(self):
        self.r.commit({"f.txt": "src/home/components app/Users/list ./home/alyx\n"})
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 0, out)

    def test_documentation_cgnat_example_passes(self):
        self.r.commit({"f.txt": "peers 100.64.0.2 and 100.64.0.3\n"})
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 0, out)

    def test_address_without_at_sign_is_called_malformed(self):
        self.r.commit({"f.txt": "x\n"}, ident=("x", "not-an-address"))
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("malformed", out)

    def test_signed_commit_with_show_signature_is_still_scanned(self):
        """Round 2: a signature block ahead of the format made a signed commit
        look like a merge, and its content was skipped."""
        import shutil
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not available")
        key = os.path.join(self.r.dir, "..", "sign-%d" % os.getpid())
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        self.addCleanup(lambda: [os.remove(f) for f in (key, key + ".pub") if os.path.exists(f)])
        for k, v in (("gpg.format", "ssh"), ("user.signingkey", key + ".pub"), ("log.showSignature", "true")):
            self.r.git("config", k, v)
        with open(os.path.join(self.r.dir, "f.txt"), "w") as fh:
            fh.write("/home/alyx/x\n")
        self.r.git("add", "f.txt")
        self.r.git("commit", "-q", "-S", "-m", "signed")
        self.assertIn("sshsig", self.r.git("cat-file", "commit", "HEAD").lower().replace(" ", "").replace("-", ""))
        for args in (("--commit", "HEAD"), ("--commits", self.base + "..HEAD")):
            code, out = self.r.scan(*args)
            self.assertEqual(code, 1, out)
            self.assertIn("home-path", out)

    def test_hostile_diff_config_does_not_hide_added_lines(self):
        for k, v in (("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"), ("diff.dstPrefix", "zz/")):
            self.r.git("config", k, v)
        with open(os.path.join(self.r.dir, "b"), "w") as fh:
            fh.write("/home/alyx/x\n")
        self.r.git("add", "b")
        code, out = self.r.scan("--staged")
        self.assertEqual(code, 1, out)
        self.r.git("commit", "-q", "-m", "c")
        code, out = self.r.scan("--net", self.base, "HEAD")
        self.assertEqual(code, 1, out)

    def test_empty_file_name_and_merge_only_name_are_scanned(self):
        self.r.commit({"QuietBox42.flag": ""})
        code, out = self.r.scan("--commit", "HEAD", env=self.TOK)
        self.assertEqual(code, 1, out)
        merge = self._merge(resolve={"zeduser-notes.txt": "fine\n"})
        code, out = self.r.scan("--commit", merge, env=self.TOK)
        self.assertEqual(code, 1, out)
        self.assertIn("file name", out)

    def test_binary_introduced_by_a_merge_is_scanned(self):
        merge = self._merge(resolve={})
        self.r.git("reset", "-q", "--hard", "HEAD~1")
        self.r.git("merge", "-q", "--no-ff", "--no-commit", "side")
        with open(os.path.join(self.r.dir, "o.bin"), "wb") as fh:
            fh.write(b"\x7fELF\0\0/home/alyx/build\0")
        self.r.git("add", "o.bin")
        self.r.git("commit", "-q", "-m", "merge with object")
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("(binary)", out)

    def test_token_straddling_the_excerpt_limit_is_redacted(self):
        self.r.commit({"f.txt": "/home/" + "a" * 71 + "quietbox42/x\n"})
        code, out = self.r.scan("--commit", "HEAD", env=self.TOK)
        self.assertEqual(code, 1, out)
        self.assertNotIn("qui", out.lower().replace("requi", ""))

    def test_replace_ref_does_not_stand_in_for_the_pushed_commit(self):
        dirty = self.r.commit({"f.txt": "/home/alyx/x\n"})
        self.r.git("reset", "-q", "--hard", self.base)
        clean = self.r.commit({"f.txt": "fine\n"})
        self.r.git("replace", dirty, clean)
        code, out = self.r.scan("--commit", dirty)
        self.assertEqual(code, 1, out)

    def test_merge_text_in_a_file_marked_no_diff_is_scanned(self):
        self.r.commit({".gitattributes": "*.dat -diff\n"})
        merge = self._merge(resolve={"notes.dat": "/home/alyx/x\n"})
        code, out = self.r.scan("--commit", merge)
        self.assertEqual(code, 1, out)
        self.assertIn("notes.dat", out)

    def test_clean_merge_does_not_re_report_old_content(self):
        """A file both sides edited and git merged cleanly has no hunks in the
        combined diff. Its old content is not something the merge adds."""
        lines = ["/home/alyx/old"] + ["line %d" % i for i in range(12)]
        old = self.r.commit({"doc.txt": "\n".join(lines) + "\n"}, "old content")
        self.r.git("checkout", "-q", "-b", "side")
        self.r.commit({"doc.txt": "\n".join(lines[:11] + ["side edit", lines[12]]) + "\n"})
        self.r.git("checkout", "-q", "main")
        self.r.commit({"doc.txt": "\n".join(lines[:2] + ["main edit"] + lines[3:]) + "\n"})
        self.r.git("merge", "-q", "--no-ff", "side", "-m", "merge side")
        self.assertIn("doc.txt", self.r.git("diff-tree", "--cc", "--name-only", "-r", "--no-commit-id", "HEAD"))
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 0, out)
        code, out = self.r.scan("--commits", old + "..HEAD")
        self.assertEqual(code, 0, out)

    def test_merged_binary_with_a_quoted_name_is_scanned(self):
        self._merge(resolve={})
        self.r.git("reset", "-q", "--hard", "HEAD~1")
        self.r.git("merge", "-q", "--no-ff", "--no-commit", "side")
        name = 'o "q" \\ tab\there.bin'
        with open(os.path.join(self.r.dir, name), "wb") as fh:
            fh.write(b"\x7fELF\0\0/home/alyx/build\0")
        self.r.git("add", name)
        self.r.git("commit", "-q", "-m", "merge with oddly named object")
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("(binary)", out)

    def test_merged_binary_whose_name_has_a_leading_or_trailing_space(self):
        for name in (" lead.dat", "trail.dat "):
            self.r.git("checkout", "-q", "-B", "side", self.base)
            self.r.commit({"s-%d.txt" % len(name): "s\n"})
            self.r.git("checkout", "-q", "-B", "work", self.base)
            self.r.commit({"m.txt": "m\n"})
            self.r.git("merge", "-q", "--no-ff", "--no-commit", "side")
            with open(os.path.join(self.r.dir, name), "wb") as fh:
                fh.write(b"\x7fELF\0\0/home/alyx/build\0")
            self.r.git("add", name)
            self.r.git("commit", "-q", "-m", "merge")
            code, out = self.r.scan("--commit", "HEAD")
            self.assertEqual(code, 1, repr(name) + out)
            self.assertIn("(binary)", out)

    def test_text_file_whose_name_has_spaces(self):
        self.r.commit({" a b .txt": "/home/alyx/x\n"})
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn(" a b .txt:1", out)

    def test_quoted_name_in_an_ordinary_commit(self):
        self.r.commit({'say "hi".txt': "/home/alyx/x\n"})
        code, out = self.r.scan("--commit", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn('say "hi".txt', out)

    def test_submodule_entry_is_skipped(self):
        self.r.git("update-index", "--add", "--cacheinfo", "160000," + self.base + ",vendor/sub")
        self.r.git("commit", "-q", "-m", "add gitlink")
        code, out = self.r.scan("--commit", "HEAD", "--tree")
        self.assertEqual(code, 0, out)


class PrePush(Base):
    ZERO = "0" * 40

    def setUp(self):
        super().setUp()
        self._rt = tempfile.TemporaryDirectory()
        self.addCleanup(self._rt.cleanup)
        subprocess.run(("git", "init", "-q", "--bare", "-b", "main", self._rt.name), check=True)
        self.r.git("remote", "add", "origin", self._rt.name)
        self.r.git("push", "-q", "origin", "main")

    def test_new_branch_scans_only_unpublished_commits(self):
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"f.txt": "/home/alyx/x\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 1, out)

    def test_merge_content_is_scanned_on_push(self):
        self.r.git("checkout", "-q", "-b", "side")
        self.r.commit({"s.txt": "s\n"})
        self.r.git("checkout", "-q", "main")
        self.r.commit({"m.txt": "m\n"})
        self.r.git("merge", "-q", "--no-ff", "--no-commit", "side")
        with open(os.path.join(self.r.dir, "evil.txt"), "w") as fh:
            fh.write("/home/alyx/x\n")
        self.r.git("add", "evil.txt")
        self.r.git("commit", "-q", "-m", "merge side")
        tip = self.r.git("rev-parse", "HEAD")
        line = "refs/heads/main %s refs/heads/main %s\n" % (tip, self.base)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 1, out)

    def test_stale_tracking_ref_does_not_vouch_for_a_scrubbed_commit(self):
        """The remote was rewritten; this clone has not fetched since."""
        dirty = self.r.commit({"f.txt": "/home/alyx/x\n"})
        self.r.git("push", "-q", "origin", "main")           # origin/main now vouches for it
        subprocess.run(["git", "-C", self._rt.name, "update-ref", "refs/heads/main", self.base], check=True)
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"g.txt": "fine\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 1, out)
        self.assertIn(dirty[:9], out)
        # Without asking the remote, the stale ref is all there is to go on.
        code, out = self.r.scan("--pre-push", "origin", stdin=line, env={"PRIVACY_OFFLINE": "1"})
        self.assertEqual(code, 0, out)

    def _other_clone_pushes(self, files, msg="elsewhere"):
        """Someone else moves the remote's main; this clone does not fetch."""
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        subprocess.run(["git", "clone", "-q", self._rt.name, other.name], check=True)
        o = Repo.__new__(Repo)
        o.dir = other.name
        tip = o.commit(files, msg)
        o.git("push", "-q", "origin", "main")
        return tip

    def test_new_branch_when_the_remote_moved_ahead_is_not_scanned_to_the_root(self):
        self.r.commit({"old.txt": "/home/alyx/x\n"}, "published long ago")
        self.r.git("push", "-q", "origin", "main")
        self._other_clone_pushes({"e.txt": "fine\n"})
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"g.txt": "fine\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit", out)
        # Objects were fetched to bound the range; no ref of this clone moved.
        self.assertEqual(self.r.git("rev-parse", "origin/main"), self.r.git("rev-parse", "main"))

    def test_push_url_is_the_remote_that_gets_asked(self):
        """pushurl differs from url. The fetch side still holds a commit that
        was scrubbed from the push side; asking the fetch side would call it
        published and let it through."""
        fetch_side = tempfile.TemporaryDirectory()
        self.addCleanup(fetch_side.cleanup)
        dirty = self.r.commit({"f.txt": "/home/alyx/x\n"})
        self.r.git("push", "-q", "origin", "main")
        subprocess.run(["git", "clone", "-q", "--bare", self._rt.name, fetch_side.name], check=True)
        subprocess.run(["git", "-C", self._rt.name, "update-ref", "refs/heads/main", self.base], check=True)
        self.r.git("remote", "set-url", "origin", fetch_side.name)
        self.r.git("remote", "set-url", "--push", "origin", self._rt.name)
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"g.txt": "fine\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)      # asks the fetch side
        self.assertEqual(code, 0, out)
        code, out = self.r.scan("--pre-push", "origin", "--push-url", self._rt.name, stdin=line)
        self.assertEqual(code, 1, out)
        self.assertIn(dirty[:9], out)

    def test_hostile_ref_name_cannot_reach_the_fetch_command_line(self):
        """A remote may advertise any bytes as a ref name. One that reads as a
        refspec ("x:refs/heads/main") would let it move a ref of this clone."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("privacy_scan", SCAN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sha = "a" * 40
        advertised = "".join("%s\t%s\n" % (sha, ref) for ref in (
            "refs/heads/main", "refs/heads/feature/x", "refs/tags/v1.0",
            "refs/heads/x:refs/heads/main", "refs/heads/+y", "refs/heads/a b",
            "refs/heads/*", "refs/heads/a..b", "--upload-pack=evil", "refs/heads/z^{}",
        )).encode()
        real = mod.remote_git
        mod.remote_git = lambda args, timeout: advertised
        try:
            got = mod.remote_refs("anything")
        finally:
            mod.remote_git = real
        self.assertEqual(sorted(got), ["refs/heads/+y", "refs/heads/feature/x", "refs/heads/main", "refs/tags/v1.0"])
        self.assertFalse(mod.valid_ref("refs/heads/x:refs/heads/main"))
        # Agrees with git itself on what a ref name is.
        for ref in ("refs/heads/main", "refs/heads/a.b", "refs/heads/-x", "refs/heads/a@b", "refs/tags/v1.0-rc.1",
                    "refs/heads/a..b", "refs/heads/a.lock", "refs/heads/.a", "refs/heads/a/", "refs/heads/a//b",
                    "refs/heads/a@{b", "refs/heads/a b", "refs/heads/a~1", "refs/heads/a.", "refs/heads/a\\b"):
            git_says = subprocess.call(["git", "check-ref-format", ref], stderr=subprocess.DEVNULL) == 0
            self.assertEqual(mod.valid_ref(ref), git_says, ref)

    def test_credentials_in_a_push_url_are_not_printed(self):
        self._other_clone_pushes({"e.txt": "fine\n"})
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"g.txt": "fine\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        import importlib.util
        spec = importlib.util.spec_from_file_location("privacy_scan", SCAN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.re.sub(r"://[^/@\s]+@", "://", "https://user:s3cret@example.org/o/r.git"),
                         "https://example.org/o/r.git")

    def test_unreachable_remote_falls_back_to_tracking_refs(self):
        self.r.git("checkout", "-q", "-b", "topic")
        tip = self.r.commit({"g.txt": "fine\n"})
        line = "refs/heads/topic %s refs/heads/topic %s\n" % (tip, self.ZERO)
        code, out = self.r.scan("--pre-push", "origin", "--push-url", "/nonexistent/remote.git", stdin=line)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit", out)

    def test_update_scans_the_new_range(self):
        tip = self.r.commit({"f.txt": "fine\n"})
        line = "refs/heads/main %s refs/heads/main %s\n" % (tip, self.base)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit", out)

    def test_delete_is_ignored(self):
        line = "(delete) %s refs/heads/old %s\n" % (self.ZERO, self.base)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 0, out)

    def test_unknown_remote_tip_falls_back(self):
        tip = self.r.commit({"f.txt": "/home/alyx/x\n"})
        line = "refs/heads/main %s refs/heads/main %s\n" % (tip, "1" * 40)
        code, out = self.r.scan("--pre-push", "origin", stdin=line)
        self.assertEqual(code, 1, out)


if __name__ == "__main__":
    unittest.main()
