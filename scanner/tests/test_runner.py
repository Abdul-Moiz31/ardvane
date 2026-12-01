"""Tests for the combined test runner (run_all.py): finding suites, hermetic environment, failures never hidden.
Run: python3 scanner/tests/test_runner.py   (hermetic: suites here are tiny scripts, nothing real is run)"""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
import run_all  # noqa: E402


def script(code):
    return run_all.Suite("fake/" + code[:8], [sys.executable, "-c", code])


class Discovery(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="ardvane-runner-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def touch(self, *parts):
        path = os.path.join(self.root, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()

    def test_new_test_files_are_found_without_editing_the_runner(self):
        for rel in ("scanner/tests/run_tests.py", "scanner/tests/test_new_thing.py", "app/tests/test_other.py",
                    "scanner/tests/helper.py", ".github/scripts/release.py", "scanner/a.py"):
            self.touch(*rel.split("/"))
        names = [s.name for s in run_all.discover(self.root)]
        self.assertEqual(names, ["scanner/detections", "scanner/new_thing", "app/other", "repo/changelog", "repo/python38-syntax"])

    def test_the_real_repository_has_every_kind_of_suite(self):
        names = {s.name for s in run_all.discover()}
        for expected in ("scanner/detections", "scanner/corpus", "scanner/runner", "app/backend", "app/docs_claims",
                         "repo/feed-source", "repo/changelog", "repo/python38-syntax"):
            self.assertIn(expected, names)

    def test_every_test_file_in_the_repository_is_a_suite(self):
        on_disk = {f for d in ("scanner", "app") for f in os.listdir(os.path.join(ROOT, d, "tests")) if f.startswith("test_") and f.endswith(".py")}
        found = {os.path.basename(s.argv[1]) for s in run_all.discover() if s.name.split("/")[0] in ("scanner", "app") and s.argv[1].endswith(".py")}
        self.assertTrue(on_disk <= found, on_disk - found)

    def test_selection(self):
        suites = [run_all.Suite(n, []) for n in ("scanner/autofix", "scanner/autofix_safety", "app/backend")]
        self.assertEqual([s.name for s in run_all.select(suites, only=["scanner/autofix"])], ["scanner/autofix"])
        self.assertEqual([s.name for s in run_all.select(suites, words=["SAFETY", "app"])], ["scanner/autofix_safety", "app/backend"])
        self.assertEqual(len(run_all.select(suites)), 3)
        self.assertEqual(run_all.select(suites, only=["nope"]), [])


class Running(unittest.TestCase):
    def main(self, suites, *argv):
        out = io.StringIO()
        with mock.patch.object(run_all, "discover", return_value=suites), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return run_all.main(list(argv)), out.getvalue()

    def test_environment_is_hermetic(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        with mock.patch.dict(os.environ, {"GIT_DIR": "x", "ARDVANE_PORT": "1", "XDG_CONFIG_HOME": "/x"}):
            env = run_all.hermetic_env(home)
        self.assertEqual((env["HOME"], env["USERPROFILE"]), (home, home))
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual((env["GIT_CONFIG_NOSYSTEM"], env["ARDVANE_NO_FEED"]), ("1", "1"))
        self.assertFalse({"GIT_DIR", "ARDVANE_PORT", "XDG_CONFIG_HOME"} & set(env))

    def test_a_suite_runs_in_its_own_throw_away_home_that_is_removed(self):
        res = run_all.run_suite(script("import os; print(os.environ['HOME']); assert os.environ['GIT_CONFIG_GLOBAL'] == os.devnull"))
        self.assertTrue(res.ok, res.output)
        home = res.output.strip()
        self.assertNotEqual(home, os.path.expanduser("~"))
        self.assertFalse(os.path.exists(home))

    def test_all_failures_are_reported_in_one_run_and_the_exit_code_is_1(self):
        suites = [script("import sys; print('boom-one'); sys.exit(1)"), script("print('fine')"), script("raise SystemExit('boom-two')")]
        code, out = self.main(suites)
        self.assertEqual(code, 1)
        self.assertIn("boom-one", out)
        self.assertIn("boom-two", out)
        self.assertIn("3 suites", out)
        self.assertIn("2 failed", out)

    def test_all_passing_is_exit_0(self):
        code, out = self.main([script("print('a')"), script("print('b')")])
        self.assertEqual(code, 0, out)
        self.assertIn("0 failed", out)

    def test_a_hanging_suite_is_a_failure(self):
        res = run_all.run_suite(script("import time; time.sleep(60)"), timeout=1)
        self.assertFalse(res.ok)
        self.assertIn("stopped after", res.output)

    def test_a_suite_that_cannot_start_is_a_failure(self):
        res = run_all.run_suite(run_all.Suite("x", [os.path.join(ROOT, "no-such-python")]))
        self.assertFalse(res.ok)

    def test_a_filter_that_matches_nothing_never_looks_like_a_pass(self):
        code, _ = self.main([script("print('a')")], "-k", "nothing-like-this")
        self.assertEqual(code, 2)

    def test_list_runs_nothing(self):
        code, out = self.main([script("raise SystemExit(9)")], "--list")
        self.assertEqual(code, 0)
        self.assertIn("fake/", out)


class Counting(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(run_all.count_tests("..\nRan 12 tests in 0.5s\n\nOK (skipped=3)\n"), (12, 3))
        self.assertEqual(run_all.count_tests("Ran 1 test in 0.1s\n\nFAILED (failures=1)\n"), (1, 0))
        self.assertEqual(run_all.count_tests("checkrepo self-test: 300/310 passed"), (310, 0))
        self.assertIsNone(run_all.count_tests("nothing"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
