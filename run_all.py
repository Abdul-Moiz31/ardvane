#!/usr/bin/env python3
"""Run every test suite of the project in one go. Python 3.8+, standard library only; works on macOS, Linux and Windows.

    python run_all.py                  run everything, list every failure at the end, exit 1 if anything failed
    python run_all.py --list           show the suites and stop
    python run_all.py --only NAME ...  run just these suites (exact names, as `--list` prints them)
    python run_all.py -k WORDS         run the suites whose name contains WORDS (case-insensitive; repeat for more)

Suites are found by looking for files, so a new `scanner/tests/test_*.py` or `app/tests/test_*.py` is picked up without
editing anything here. Each suite runs in its own process, in a throw-away home folder with no git settings and no network
(the real ~/.checkrepo, git configuration and signing keys are never touched). One suite failing never stops the others.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
TAIL_LINES = 60                    # lines of a failed suite's output shown at the end
SUITE_TIMEOUT = 20 * 60            # seconds; a suite that hangs is a failure, not a stuck CI job

# Python 3.8 is the oldest version the project supports: parse the shipped code at that language level
SYNTAX_CODE = ("import ast, sys\n"
               "for path in sys.argv[1:]:\n"
               "    with open(path, encoding='utf-8') as f:\n"
               "        ast.parse(f.read(), path, feature_version=(3, 8))\n")


class Suite:
    def __init__(self, name, argv):
        self.name, self.argv = name, argv


def discover(root=ROOT, python=sys.executable):
    """Every suite under `root`: the unit-test files, the scanner's own self-test and the repository checks."""
    suites = []
    scanner_tests = os.path.join(root, "scanner", "tests")
    if os.path.isfile(os.path.join(scanner_tests, "run_tests.py")):
        suites.append(Suite("scanner/detections", [python, os.path.join(scanner_tests, "run_tests.py")]))
    for area, folder in (("scanner", scanner_tests), ("app", os.path.join(root, "app", "tests"))):
        for path in sorted(glob.glob(os.path.join(folder, "test_*.py"))):
            suites.append(Suite(f"{area}/{os.path.basename(path)[5:-3]}", [python, path]))
    scripts = os.path.join(root, ".github", "scripts")
    for name, script, args in (("repo/feed-source", "build_feed.py", ["--check"]), ("repo/changelog", "release.py", ["--check"])):
        if os.path.isfile(os.path.join(scripts, script)):
            suites.append(Suite(name, [python, os.path.join(scripts, script), *args]))
    shipped = sorted(glob.glob(os.path.join(root, "scanner", "*.py")) + glob.glob(os.path.join(root, "app", "*.py"))
                     + glob.glob(os.path.join(root, "app", "backend", "*.py")))
    if shipped:
        suites.append(Suite("repo/python38-syntax", [python, "-c", SYNTAX_CODE, *shipped]))
    return suites


def select(suites, only=(), words=()):
    """The suites named in `only` (exact) or containing any of `words`; all of them when neither is given."""
    if not only and not words:
        return suites
    return [s for s in suites if s.name in only or any(w.lower() in s.name.lower() for w in words)]


def hermetic_env(home):
    """The environment a suite runs in: its own home, no git configuration, no detection-list download, no notifications."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "XDG_", "ARDVANE_", "CHECKREPO_"))}
    env.update(HOME=home, USERPROFILE=home, APPDATA=os.path.join(home, "AppData", "Roaming"),
               LOCALAPPDATA=os.path.join(home, "AppData", "Local"), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               ARDVANE_NO_FEED="1", CHECKREPO_NO_NOTIFY="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    return env


def count_tests(output):
    """(tests run, tests skipped) from unittest's summary or the scanner self-test's line; None when neither is there."""
    m = re.search(r"checkrepo self-test: \d+/(\d+) passed", output)
    if m:
        return int(m.group(1)), 0
    m = re.search(r"^Ran (\d+) tests? in", output, re.M)
    if not m:
        return None
    skipped = re.search(r"^(?:OK|FAILED) \(.*?skipped=(\d+)", output, re.M)
    return int(m.group(1)), int(skipped.group(1)) if skipped else 0


class Result:
    def __init__(self, suite, ok, seconds, output):
        self.suite, self.ok, self.seconds, self.output = suite, ok, seconds, output
        self.tests = count_tests(output)

    def label(self):
        if self.tests is None:
            return ""
        run, skipped = self.tests
        return f"{run} tests" + (f", {skipped} skipped" if skipped else "")


TEMP_PREFIXES = ("/tmp", "/var/tmp", "/private/tmp", "/dev/shm")


def throwaway_home():
    """A new empty home folder. Never inside a system temporary folder on Linux: Ardvane treats a program run from one as
    suspicious, so tests that run a program from their home folder would see one."""
    base = os.path.realpath(tempfile.gettempdir())
    if os.name == "posix" and base.startswith(TEMP_PREFIXES):
        base = os.path.expanduser("~")
    return os.path.realpath(tempfile.mkdtemp(prefix="ardvane-suite-", dir=base))


def run_suite(suite, timeout=SUITE_TIMEOUT):
    home = throwaway_home()
    started = time.time()
    try:
        r = subprocess.run(suite.argv, cwd=ROOT, env=hermetic_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout)
        ok, output = r.returncode == 0, r.stdout.decode("utf-8", "replace")
        if not ok:
            output += f"\n(exit code {r.returncode})"
    except subprocess.TimeoutExpired as e:
        ok, output = False, (e.stdout or b"").decode("utf-8", "replace") + f"\n(stopped after {timeout} seconds)"
    except OSError as e:
        ok, output = False, f"could not start: {e}"
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return Result(suite, ok, time.time() - started, output)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(description="Run every test suite of the project.")
    p.add_argument("--list", action="store_true", help="show the suites and stop")
    p.add_argument("--only", nargs="+", default=[], metavar="NAME", help="run just these suites (exact names)")
    p.add_argument("-k", action="append", default=[], metavar="WORDS", help="run suites whose name contains WORDS")
    args = p.parse_args(argv)
    everything = discover()
    chosen = select(everything, args.only, args.k)
    if args.list:
        print("\n".join(s.name for s in everything))
        return 0
    if not chosen:      # a typo must never look like a pass
        print("run_all: no suite matches; `python run_all.py --list` shows them", file=sys.stderr)
        return 2
    width = max(len(s.name) for s in chosen)
    results = []
    for suite in chosen:
        res = run_suite(suite)
        results.append(res)
        print(f"{'ok  ' if res.ok else 'FAIL'}  {suite.name.ljust(width)}  {res.seconds:6.1f}s  {res.label()}", flush=True)
    failed = [r for r in results if not r.ok]
    for r in failed:
        print(f"\n===== {r.suite.name}: last {TAIL_LINES} lines of output =====")
        print("\n".join(r.output.splitlines()[-TAIL_LINES:]))
    total = sum(r.tests[0] for r in results if r.tests)
    print(f"\n{len(results)} suites, {total} tests, {len(failed)} failed" + (": " + ", ".join(r.suite.name for r in failed) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
