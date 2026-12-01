"""Safe clone (scanner/safeclone/git-safeclone, windows/safeclone.ps1): files are written only after a scan that finished and
found no malware. A scan that cannot finish (exit 4) fails closed: nothing is unpacked and the download is moved aside.
Run: python3 scanner/tests/test_safeclone.py

The scanner is replaced by a stub that exits with a chosen code, and git runs without any configuration, in a throw-away HOME:
nothing on this computer is touched and there is no network. The shell script is executed on macOS and Linux; the PowerShell
twin is read as text everywhere (it cannot run here).
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(KIT, "scanner", "safeclone", "git-safeclone")
POWERSHELL = os.path.join(KIT, "windows", "safeclone.ps1")
STUB = "import os, sys\nsys.exit(int(os.environ['STUB_EXIT']))\n"
GIT = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]


@unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("git"), "the shell script runs on macOS and Linux")
class Clone(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="ardvane-safeclone-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.work = os.path.join(self.home, "work")
        self.source = os.path.join(self.home, "source")
        os.makedirs(self.work)
        os.makedirs(self.source)
        self.stub = os.path.join(self.home, "stub.py")
        with open(self.stub, "w") as f:
            f.write(STUB)
        with open(os.path.join(self.source, "README.md"), "w") as f:
            f.write("hello\n")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "ARDVANE_", "CHECKREPO"))}
        self.env.update(HOME=self.home, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", TMPDIR=self.home, CHECKREPO=self.stub)
        for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"]):
            subprocess.run(GIT + args, cwd=self.source, env=self.env, check=True, capture_output=True)

    def clone(self, scan_exit, **extra):
        env = dict(self.env, STUB_EXIT=str(scan_exit), **extra)
        r = subprocess.run(["bash", SCRIPT, self.source, "dest"], cwd=self.work, env=env, capture_output=True, text=True, timeout=120)
        return r, os.path.join(self.work, "dest")

    def quarantined(self):
        folder = os.path.join(self.home, ".checkrepo", "quarantine")
        return os.listdir(folder) if os.path.isdir(folder) else []

    def test_a_clean_scan_writes_the_files(self):
        r, dest = self.clone(0)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "README.md")))

    def test_warnings_still_clone(self):
        r, dest = self.clone(2)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "README.md")))
        self.assertIn("see the warnings above", r.stderr)

    def test_malware_blocks_and_moves_the_download_aside(self):
        r, dest = self.clone(1)
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(dest))
        self.assertIn("CLONE BLOCKED", r.stderr)
        self.assertEqual(len(self.quarantined()), 1)

    def test_a_scan_that_cannot_finish_fails_closed(self):
        r, dest = self.clone(4)
        self.assertEqual(r.returncode, 4, r.stderr)
        self.assertFalse(os.path.exists(dest), "nothing is left where the project was meant to be")
        moved = self.quarantined()
        self.assertEqual(len(moved), 1)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".checkrepo", "quarantine", moved[0], "README.md")), "no project file was ever written")
        self.assertIn("CLONE NOT COMPLETED", r.stderr)
        self.assertIn("NOT checked", r.stderr)
        self.assertIn("ARDVANE_SCAN_SECONDS=", r.stderr)
        self.assertIn("command git clone", r.stderr)


class Windows(unittest.TestCase):
    def test_the_powershell_twin_fails_closed_too(self):
        with open(POWERSHELL, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("function Stop-Unchecked", text)
        self.assertEqual(text.count("Stop-Unchecked '"), 2, "scan and submodule scan")
        self.assertIn("exit 4", text)
        self.assertNotIn("so this clone was NOT checked", text, "the old fall-through message is gone")

    def test_the_shell_script_has_no_fall_through_on_exit_4(self):
        with open(SCRIPT, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count('unscanned "'), 2)
        self.assertIn("exit 4", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
