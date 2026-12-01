"""Docs-as-code checks: the README and docs must not repeat claims we know are false, and the numbers they quote
(list sizes, test counts) must match the code.  Run:  python3 app/tests/test_docs_claims.py

Standard library only; nothing on this computer is touched (the scanner self-test runs in a throw-away home folder).
"""
import glob
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def slurp(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def doc_files():
    """Every page a reader sees: README, contributor pages, docs/ (guides, not the research dossiers), the feed page."""
    files = [os.path.join(ROOT, n) for n in ("README.md", "CONTRIBUTING.md", "SECURITY.md")]
    files += [os.path.join(ROOT, "feed", "README.md")]
    files += glob.glob(os.path.join(ROOT, "docs", "*.md"))
    files += glob.glob(os.path.join(ROOT, "docs", "after-a-scan", "*.md"))
    return [f for f in files if os.path.isfile(f)]


def ui_files():
    files = [os.path.join(ROOT, "app", "ui", "index.html")]
    files += glob.glob(os.path.join(ROOT, "app", "ui", "js", "**", "*.js"), recursive=True)
    return [f for f in files if os.path.isfile(f)]


# Statements that were checked against the code and found false. Each is (regex, why it is wrong).
BANNED = [
    (r"nothing leaves this computer", "the dashboard and scanner do make some requests (GitHub, OSV.dev, npm, PyPI)"),
    (r"talks to nothing else", "see above"),
    (r"scanned fully", "a folder with a .git and a .gitignore is not scanned fully"),
    (r"pass their tests on windows in ci", "CI parses the scripts, dry-runs the installer and runs the quick scan"),
    (r"closes itself about 20 minutes after you stop using it", "an open tab keeps it alive; it closes after the page is closed"),
    (r"@v0\.3\.0", "a stale tag in the Action examples"),
    (r"19 of 24", "an unsourced statistic"),
    (r"scans the commits being pushed", "write what the hook really scans (every commit in the pushed range) in other words"),
    (r"releases are signed", "what is attested is the source archive"),
    (r"nothing is deleted, everything", "process stops are final and an undo can remove a settings file"),
]


class BannedPhrases(unittest.TestCase):
    def test_docs_do_not_repeat_known_false_claims(self):
        problems = []
        for path in doc_files() + ui_files():
            text = slurp(path)
            for pattern, why in BANNED:
                for m in re.finditer(pattern, text, re.I):
                    line = text.count("\n", 0, m.start()) + 1
                    problems.append("%s:%d: %r (%s)" % (os.path.relpath(path, ROOT), line, m.group(0), why))
        self.assertEqual(problems, [])

    def test_linux_is_never_listed_with_the_daily_check(self):
        """Linux has no scheduled daily check, so 'macOS and Linux' must never sit next to it."""
        problems = []
        for path in doc_files():
            for n, line in enumerate(slurp(path).splitlines(), 1):
                low = line.lower()
                if re.search(r"macos (and|/|or) linux", low) and "daily" in low and "no daily" not in low and "has no" not in low:
                    problems.append("%s:%d: %s" % (os.path.relpath(path, ROOT), n, line.strip()[:120]))
        self.assertEqual(problems, [])

    def test_command_line_strings_do_not_say_the_dashboard_closes_after_you_stop_using_it(self):
        """cli.py prints this to the terminal and in --help; it must say what the code does (closes after the page is closed)."""
        text = read("app", "backend", "cli.py")
        self.assertFalse("after you stop using it" in text, "app/backend/cli.py still says the dashboard closes 'after you stop using it'")

    def test_action_examples_name_a_commit_not_only_a_tag(self):
        text = read("docs", "github-action.md")
        self.assertIn("full commit hash", text)
        self.assertNotRegex(text, r"uses:\s*actions/checkout@v\d")
        self.assertNotRegex(text, r"uses:\s*Abdul-Moiz31/ardvane@v\d")

    def test_platform_table_is_linked_and_says_linux_has_no_daily_check(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "docs", "platforms.md")))
        self.assertIn("platforms.md", read("README.md"))
        self.assertIn("platforms.md", read("docs", "daily-routine.md"))
        text = read("docs", "platforms.md")
        daily = [l for l in text.splitlines() if l.startswith("| **Daily check (a scheduled job)")]
        self.assertEqual(len(daily), 1)
        self.assertRegex(daily[0].lower(), r"\*\*no\*\*")


class ZeroFifteen(unittest.TestCase):
    """0.15: what the baseline and the auto-run report say about themselves must be what the code does."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "scanner"))
        os.environ.setdefault("ARDVANE_NO_FEED", "1")
        import baseline
        cls.baseline = baseline
        cls.docs = read("docs", "baseline.md")

    def test_the_baseline_docs_say_what_a_baseline_is_not(self):
        text = " ".join(self.docs.split())
        for phrase in ("not proven clean", "A list of changes, never a verdict", "never overwritten", "Same-user malware can rewrite"):
            self.assertIn(phrase, text)
        for phrase in ("not proven clean", "never says the computer is safe"):      # and the program says the same itself
            self.assertIn(phrase, self.baseline.HONEST)
        self.assertEqual(self.baseline.OLD_AFTER_DAYS, 30)
        self.assertIn("After 30 days", self.docs)

    def test_every_shell_file_the_baseline_reads_is_in_the_docs(self):
        for name in self.baseline.SHELL_NAMES:
            self.assertIn("`%s`" % name, self.docs, name)

    def test_every_git_setting_family_the_baseline_reads_is_in_the_docs(self):
        for word in ("core.hooksPath", "core.fsmonitor", "core.sshCommand", "core.askPass", "init.templateDir", "credential helpers",
                     "gpg.program", "insteadOf", "aliases that start with `!`"):
            self.assertIn(word, self.docs, word)

    def test_the_cli_and_the_readme_list_the_new_commands(self):
        cli = read("app", "backend", "cli.py")
        for command in ("surface", "baseline"):
            self.assertIn('"%s":' % command, cli)
            self.assertIn("{PROG} %s" % command, cli)
            self.assertIn("`ardvane %s" % command, read("README.md"))

    def test_the_dashboard_has_both_pages_and_the_docs_name_them(self):
        index, dashboard = read("app", "ui", "index.html"), read("docs", "dashboard.md")
        for page, title in (("changes", "What changed"), ("autorun", "Auto-run")):
            self.assertIn('data-page="%s"' % page, index)
            self.assertIn('id="page-%s"' % page, index)
            self.assertIn("| **%s** |" % title, dashboard)
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "app", "ui", "js", "pages", page + ".js")))

    def test_the_surface_report_always_says_what_it_does_not_cover(self):
        text = read("docs", "auto-run.md")
        self.assertIn("does **not** mean the", text)
        self.assertIn("## What it does not list", text)
        import surface
        for note in surface.NOT_COVERED:
            self.assertTrue(note)
        for needle in ("node_modules", "workflows", "Makefile"):
            self.assertIn(needle, text)

    def test_the_platform_table_lists_the_baseline_and_the_report(self):
        text = read("docs", "platforms.md")
        self.assertRegex(text, r"\| \*\*What changed\*\*[^\n]*baseline\.md")
        self.assertRegex(text, r"\| \*\*Auto-run report\*\*[^\n]*auto-run\.md")
        daily = [l for l in text.splitlines() if l.startswith("| **Daily check: changes since your baseline")]
        self.assertEqual(len(daily), 1)
        self.assertRegex(daily[0], r"\| no daily check")          # Linux has no daily check, so it cannot compare daily


# ------------------------------------------------------------------------------------------------ numbers
def scanner_lists():
    """(npm names, PyPI names) the scanner really knows (built-in lists only, no detection feed)."""
    code = ("import os, sys; os.environ['ARDVANE_NO_FEED'] = '1'; sys.path.insert(0, %r); import checkrepo as c; "
            "print(len(c.MALICIOUS_NPM), len(c.MALICIOUS_PYPI))" % os.path.join(ROOT, "scanner"))
    home = tempfile.mkdtemp(prefix="docs-claims-")
    env = dict(os.environ, HOME=home, USERPROFILE=home, ARDVANE_NO_FEED="1")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120, check=True).stdout
    npm, pypi = out.split()
    return int(npm), int(pypi)


def unit_test_count():
    total = 0
    for path in glob.glob(os.path.join(ROOT, "scanner", "tests", "test_*.py")) + glob.glob(os.path.join(ROOT, "app", "tests", "test_*.py")):
        total += len(re.findall(r"^\s+def test_", slurp(path), re.M))
    return total


def detection_check_count():
    """The number the scanner's own self-test prints: 'checkrepo self-test: N/N passed'."""
    home = tempfile.mkdtemp(prefix="docs-claims-")
    env = dict(os.environ, HOME=home, USERPROFILE=home, ARDVANE_NO_FEED="1")
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scanner", "tests", "run_tests.py")], capture_output=True, text=True,
                         env=env, timeout=600).stdout
    m = re.search(r"self-test: (\d+)/(\d+) passed", out)
    assert m, out[-300:]
    return int(m.group(2))


class QuotedNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.npm, cls.pypi = scanner_lists()
        cls.units = unit_test_count()
        cls.checks = detection_check_count()
        cls.docs = {os.path.relpath(p, ROOT): slurp(p) for p in doc_files()}

    def quoted(self, pattern):
        """(file, 'over' or '', number) for every place the docs quote a number in front of `pattern`."""
        found = []
        for name, text in self.docs.items():
            for m in re.finditer(r"(\bover\s+)?(\d+)\s+(?:" + pattern + r")", text, re.I):
                found.append((name, (m.group(1) or "").strip().lower(), int(m.group(2))))
        return found

    def check_counts(self, pattern, real, label):
        found = self.quoted(pattern)
        self.assertTrue(found, "no docs quote the number of %s any more: remove this check or restore the quote" % label)
        for name, over, n in found:
            if over:
                self.assertGreater(real, n, "%s says over %d %s but there are only %d" % (name, n, label, real))
                self.assertLess(n, real, name)
                self.assertGreaterEqual(n, real * 0.6, "%s says over %d %s; the real number is %d: raise it" % (name, n, label, real))
            else:
                self.assertEqual(n, real, "%s says %d %s; the code has %d" % (name, n, label, real))

    def test_unit_test_count(self):
        self.check_counts(r"unit tests", self.units, "unit tests")

    def test_detection_check_count(self):
        self.check_counts(r"detection checks", self.checks, "detection checks")

    def test_npm_name_count(self):
        self.check_counts(r"known-bad npm names|npm names", self.npm, "npm names")

    def test_infected_packages_table_matches_the_code(self):
        text = self.docs[os.path.join("docs", "infected-packages.md")]
        rows = dict(re.findall(r"\[`(npm|pypi)\.txt`\][^\n]*\|\s*(\d+)\s*\|", text))
        self.assertEqual(int(rows["npm"]), self.npm)
        self.assertEqual(int(rows["pypi"]), self.pypi)


if __name__ == "__main__":
    unittest.main(verbosity=2)
