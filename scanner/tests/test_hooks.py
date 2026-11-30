"""Tests for the global git hook dispatcher (scanner/hooks/dispatch), run against throwaway repositories in a
temporary HOME, so your own git configuration is never touched.  Run:  python3 scanner/tests/test_hooks.py
Needs git and bash (skipped otherwise). Payloads are assembled at runtime; this file holds no malware markers."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KIT_SCANNER = os.path.join(HERE, "..")
FAKE_FONT = "function _0x" + "3327(a){while(!![]){}}\n"     # JavaScript disguised as a font


@unittest.skipUnless(shutil.which("git") and shutil.which("bash") and os.name != "nt", "needs git and bash")
class PrePush(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ardvane-hooks-")
        hooks = os.path.join(self.tmp, "hooks")
        os.makedirs(hooks)
        shutil.copy(os.path.join(KIT_SCANNER, "hooks", "dispatch"), os.path.join(hooks, "dispatch"))
        os.chmod(os.path.join(hooks, "dispatch"), 0o755)          # the installer does this too
        for name in ("pre-push", "post-checkout"):
            os.symlink("dispatch", os.path.join(hooks, name))
        self.env = dict(os.environ, HOME=self.tmp, GIT_CONFIG_GLOBAL=os.path.join(self.tmp, "gitconfig"),
                        GIT_CONFIG_NOSYSTEM="1", CHECKREPO=os.path.join(KIT_SCANNER, "checkrepo.py"))
        for k, v in (("core.hooksPath", hooks), ("user.email", "t@t"), ("user.name", "t"), ("init.defaultBranch", "main"),
                     ("commit.gpgsign", "false")):
            self.git(self.tmp, "config", "--global", k, v)
        self.git(self.tmp, "init", "-q", "--bare", "remote.git")
        self.git(self.tmp, "clone", "-q", "remote.git", "work")
        self.work = os.path.join(self.tmp, "work")
        self.commit({"README.md": "hi\n"}, "init")
        self.git(self.work, "push", "-q", "origin", "main")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True, timeout=120)

    def commit(self, files, msg):
        for rel, text in files.items():
            p = os.path.join(self.work, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        self.git(self.work, "add", "-A")
        self.git(self.work, "commit", "-qm", msg)

    def remote_has(self, branch):
        return bool(self.git(self.work, "ls-remote", "origin", branch).stdout.strip())

    def test_infected_branch_is_blocked_even_when_a_clean_branch_is_checked_out(self):
        self.git(self.work, "checkout", "-qb", "infected")
        self.commit({"public/fonts/fa-solid-900.woff2": FAKE_FONT}, "bad")
        self.git(self.work, "checkout", "-q", "main")
        r = self.git(self.work, "push", "origin", "infected")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PUSH BLOCKED", r.stderr)
        self.assertIn("(being pushed)", r.stderr)          # names the commit, not a temporary folder
        self.assertFalse(self.remote_has("infected"))

    def test_untracked_files_do_not_block_an_unrelated_push(self):
        self.commit({"README.md": "more\n"}, "more")
        os.makedirs(os.path.join(self.work, "public", "fonts"))
        with open(os.path.join(self.work, "public", "fonts", "x.woff2"), "w") as f:   # on disk, never committed
            f.write(FAKE_FONT)
        r = self.git(self.work, "push", "origin", "main")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_repo_own_pre_push_hook_still_gets_the_ref_list(self):
        hook = os.path.join(self.work, ".git", "hooks", "pre-push")
        proof = os.path.join(self.tmp, "refs-seen")
        with open(hook, "w") as f:
            f.write('#!/bin/sh\ncat > "%s"\n' % proof)
        os.chmod(hook, os.stat(hook).st_mode | stat.S_IEXEC)
        self.commit({"README.md": "more\n"}, "more")
        self.assertEqual(self.git(self.work, "push", "origin", "main").returncode, 0)
        with open(proof) as f:
            self.assertIn("refs/heads/main", f.read())

    def test_branch_deletion_needs_no_scan(self):
        self.git(self.work, "push", "-q", "origin", "main:tmp")
        r = self.git(self.work, "push", "origin", ":tmp")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.remote_has("tmp"))

    # ---- the push check scans every new commit, and fails closed
    def test_bad_commit_followed_by_a_cleanup_commit_is_blocked(self):
        self.git(self.work, "checkout", "-qb", "feature")
        self.commit({"public/fonts/fa-solid-900.woff2": FAKE_FONT}, "add the payload")
        self.commit({"public/fonts/fa-solid-900.woff2": "removed\n"}, "clean it up again")       # the tip itself is clean
        r = self.git(self.work, "push", "origin", "feature")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PUSH BLOCKED", r.stderr)
        self.assertIn("(being pushed)", r.stderr)
        self.assertFalse(self.remote_has("feature"))

    def test_bad_commit_in_an_update_of_an_existing_branch_is_blocked(self):
        self.commit({"public/fonts/fa-solid-900.woff2": FAKE_FONT}, "payload")
        self.commit({"public/fonts/fa-solid-900.woff2": "gone\n"}, "cleanup")
        r = self.git(self.work, "push", "origin", "main")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PUSH BLOCKED", r.stderr)

    def test_first_push_of_a_new_branch_scans_only_its_new_commits(self):
        self.git(self.work, "checkout", "-qb", "feature")
        self.commit({"a.txt": "1\n"}, "one")
        self.commit({"b.txt": "2\n"}, "two")
        r = self.git(self.work, "push", "origin", "feature")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.remote_has("feature"))

    def test_first_push_of_a_new_branch_with_a_bad_first_commit_is_blocked(self):
        self.git(self.work, "checkout", "-qb", "feature")
        self.commit({"public/fonts/fa-solid-900.woff2": FAKE_FONT}, "payload")
        self.commit({"public/fonts/fa-solid-900.woff2": "gone\n"}, "cleanup")
        self.assertNotEqual(self.git(self.work, "push", "origin", "feature").returncode, 0)

    def test_many_commits_are_capped_with_a_notice(self):
        self.git(self.work, "checkout", "-qb", "feature")
        for i in range(6):
            self.commit({"f%d.txt" % i: "x\n"}, "c%d" % i)
        hooks = os.path.join(self.tmp, "hooks", "dispatch")
        with open(hooks) as f:
            text = f.read()
        with open(hooks, "w") as f:
            f.write(text.replace("MAX_COMMITS=200", "MAX_COMMITS=3"))
        r = self.git(self.work, "push", "origin", "feature")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("scanned the newest 3 commits", r.stderr)

    def broken_scanner(self, body):
        path = os.path.join(self.tmp, "broken.py")
        with open(path, "w") as f:
            f.write(body)
        self.env["CHECKREPO"] = path

    def test_a_scan_that_cannot_finish_blocks_the_push_and_says_how_to_continue(self):
        self.broken_scanner("import sys\nsys.exit(4)\n")
        self.commit({"README.md": "more\n"}, "more")
        r = self.git(self.work, "push", "origin", "main")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not finish", r.stderr)
        self.assertIn("ARDVANE_HOOK_FAILOPEN=1", r.stderr)
        self.assertIn("--no-verify", r.stderr)

    def test_explicit_override_lets_it_through_and_says_nothing_was_scanned(self):
        self.broken_scanner("import sys\nsys.exit(4)\n")
        self.env["ARDVANE_HOOK_FAILOPEN"] = "1"
        self.commit({"README.md": "more\n"}, "more")
        r = self.git(self.work, "push", "origin", "main")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("NOT scanned", r.stderr)

    def test_a_missing_scanner_blocks_even_when_the_variable_points_nowhere(self):
        self.env["CHECKREPO"] = os.path.join(self.tmp, "nope", "checkrepo.py")
        self.commit({"README.md": "more\n"}, "more")
        r = self.git(self.work, "push", "origin", "main")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("scanner is missing", r.stderr)
        self.env["ARDVANE_HOOK_FAILOPEN"] = "1"
        self.assertEqual(self.git(self.work, "push", "origin", "main").returncode, 0)

    def test_missing_python_blocks_the_push(self):
        fake = os.path.join(self.tmp, "fakebin")
        os.makedirs(fake)
        for exe in ("python3", "python", "py"):
            with open(os.path.join(fake, exe), "w") as f:
                f.write("#!/bin/sh\nexit 1\n")               # "Python" that is too old / a store stub
            os.chmod(os.path.join(fake, exe), 0o755)
        self.env["PATH"] = fake + os.pathsep + os.environ["PATH"]
        self.commit({"README.md": "more\n"}, "more")
        r = self.git(self.work, "push", "origin", "main")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Python 3.8", r.stderr)

    def test_a_scan_that_takes_too_long_is_stopped_and_blocks(self):
        with open(os.path.join(KIT_SCANNER, "checkrepo.py"), encoding="utf-8") as f:
            text = f.read()
        slow = os.path.join(self.tmp, "slow_checkrepo.py")
        with open(slow, "w", encoding="utf-8") as f:                         # a scanner stuck inside a file
            f.write(text.replace("    def walk(self):\n", "    def walk(self):\n        import time\n        time.sleep(60)\n", 1))
        self.env["CHECKREPO"] = slow
        self.env["ARDVANE_SCAN_SECONDS"] = "2"
        self.commit({"README.md": "more\n"}, "more")
        r = self.git(self.work, "push", "origin", "main")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not finish", r.stderr)

    def test_deleting_a_branch_needs_no_scanner(self):
        self.git(self.work, "push", "-q", "origin", "main:tmp")
        self.env["CHECKREPO"] = os.path.join(self.tmp, "nope.py")
        self.assertEqual(self.git(self.work, "push", "origin", ":tmp").returncode, 0)

    def test_working_tree_and_index_are_untouched(self):
        with open(os.path.join(self.work, "notes.txt"), "w") as f:
            f.write("x\n")
        self.commit({"README.md": "more\n"}, "more")
        with open(os.path.join(self.work, "README.md"), "a") as f:
            f.write("uncommitted\n")
        self.git(self.work, "push", "-q", "origin", "main")
        self.assertEqual(sorted(self.git(self.work, "status", "--porcelain").stdout.split("\n")[:-1]),
                         [" M README.md"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
