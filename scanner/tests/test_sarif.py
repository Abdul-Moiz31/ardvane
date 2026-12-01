"""Tests for SARIF output (scanner/sarif.py, `checkrepo --format sarif`, the Action's `sarif` input).
Offline, in a throw-away folder. Run:  python3 scanner/tests/test_sarif.py"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "..")
sys.path.insert(0, SCANNER)
os.environ["ARDVANE_NO_FEED"] = "1"
import ci      # noqa: E402
import sarif   # noqa: E402

FAKE_FONT = "function _0x" + "3327(a){while(!![]){}}\n"      # JavaScript disguised as a font (assembled at runtime)
LEVELS = {"none", "note", "warning", "error"}


def problems(log):
    """Structural checks from the SARIF 2.1.0 schema for what Ardvane writes (the schema itself is not fetched)."""
    bad = []
    if log.get("version") != "2.1.0" or "$schema" not in log:
        bad.append("version/$schema")
    runs = log.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        return bad + ["runs"]
    run = runs[0]
    driver = run.get("tool", {}).get("driver", {})
    if not driver.get("name"):
        bad.append("driver.name")
    rules = driver.get("rules", [])
    ids = [r.get("id") for r in rules]
    if len(set(ids)) != len(ids):
        bad.append("duplicate rule ids")
    for r in rules:
        if not r.get("shortDescription", {}).get("text") or not r.get("help", {}).get("text"):
            bad.append("rule text " + str(r.get("id")))
        if r.get("defaultConfiguration", {}).get("level") not in LEVELS:
            bad.append("rule level " + str(r.get("id")))
        if not 0 <= float(r["properties"]["security-severity"]) <= 10:
            bad.append("security-severity")
    for res in run.get("results", []):
        i = res.get("ruleIndex")
        if not isinstance(i, int) or not 0 <= i < len(rules) or rules[i]["id"] != res.get("ruleId"):
            bad.append("ruleIndex " + str(res.get("ruleId")))
        if res.get("level") not in LEVELS or not res.get("message", {}).get("text"):
            bad.append("level/message")
        if not res.get("partialFingerprints"):
            bad.append("fingerprints")
        for loc in res.get("locations", []):
            u = loc["physicalLocation"]["artifactLocation"]["uri"]
            if u.startswith(("/", "file:")) or ".." in u.split("/") or ":" in u[:3] or "\\" in u:
                bad.append("uri " + u)
            if "region" in loc["physicalLocation"]:
                bad.append("a line was invented")
    for inv in run.get("invocations", []):
        if not isinstance(inv.get("executionSuccessful"), bool):
            bad.append("executionSuccessful")
        for n in inv.get("toolExecutionNotifications", []):
            if n.get("level") not in LEVELS or not n.get("message", {}).get("text"):
                bad.append("notification")
    return bad


FINDINGS = [("WARNING", "workflow", ".github/workflows/ci.yml", "puts text anyone can write into a shell command"),
            ("DANGER", "fake-font", "public/fonts/a b#c.woff2", "font file is actually JavaScript"),
            ("DANGER", "workflow", ".github/workflows/x.yml", "dumps every CI secret")]


class Build(unittest.TestCase):
    def test_structure_and_severity(self):
        log = sarif.build(FINDINGS, "1.0.0")
        self.assertEqual(problems(log), [])
        run = log["runs"][0]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["ardvane/fake-font", "ardvane/workflow"])
        levels = sorted((r["ruleId"], r["level"]) for r in run["results"])
        self.assertEqual(levels, [("ardvane/fake-font", "error"), ("ardvane/workflow", "error"), ("ardvane/workflow", "warning")])
        workflow = run["tool"]["driver"]["rules"][1]
        self.assertEqual(workflow["properties"]["security-severity"], "9.0")      # fired as DANGER too: the higher one
        self.assertEqual(run["invocations"][0]["executionSuccessful"], True)
        self.assertNotIn("toolExecutionNotifications", run["invocations"][0])

    def test_deterministic_and_input_order_does_not_matter(self):
        self.assertEqual(sarif.dumps(sarif.build(FINDINGS, "1")), sarif.dumps(sarif.build(FINDINGS[::-1], "1")))

    def test_fingerprint_is_stable_and_distinguishes_findings(self):
        a = sarif.fingerprint("r", "a/b", "x  y")
        self.assertEqual(a, sarif.fingerprint("r", "a/b", "x y"))
        self.assertNotEqual(a, sarif.fingerprint("r", "a/c", "x y"))
        self.assertNotEqual(a, sarif.fingerprint("s", "a/b", "x y"))

    def test_unfinished_scan_is_never_a_clean_result(self):
        log = sarif.build([], "1", 4, "it took too long")
        inv = log["runs"][0]["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        self.assertEqual(inv["toolExecutionNotifications"][0]["level"], "error")
        self.assertIn("not a clean result", inv["toolExecutionNotifications"][0]["message"]["text"])
        self.assertEqual(problems(log), [])

    def test_files_that_could_not_be_read_are_notices(self):
        log = sarif.build([], "1", 0, "", {"files": 2, "reasons": {"unreadable": 2}})
        inv = log["runs"][0]["invocations"][0]
        self.assertTrue(inv["executionSuccessful"])
        self.assertIn("unreadable", inv["toolExecutionNotifications"][0]["message"]["text"])

    def test_hostile_paths_cannot_escape_or_break_the_file(self):
        evil = [("DANGER", "fake-font", "../../etc/passwd", "x"), ("DANGER", "fake-font", "C:\\Windows\\x\n::error::y", "x"),
                ("DANGER", "fake-font", "/abs/path", "<script>\u202e\x00"), ("WARNING", "made-up-rule", "a%2e%2e/b", "d")]
        log = json.loads(sarif.dumps(sarif.build(evil, "1")))
        self.assertEqual(problems(log), [])
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in log["runs"][0]["results"]]
        self.assertIn("etc/passwd", uris)
        self.assertIn("abs/path", uris)
        self.assertTrue(all("\n" not in u and not u.startswith("/") for u in uris))


class Scanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ardvane-sarif-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "public", "fonts"))
        self.env = dict(os.environ, HOME=self.tmp, USERPROFILE=self.tmp, ARDVANE_NO_FEED="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CONFIG_NOSYSTEM="1")
        self.env.pop("ARDVANE_MAX_SECONDS", None)

    def infect(self):
        with open(os.path.join(self.repo, "public", "fonts", "fa-solid-900.woff2"), "w") as f:
            f.write(FAKE_FONT)

    def checkrepo(self, *args):
        return subprocess.run([sys.executable, os.path.join(SCANNER, "checkrepo.py"), *args, self.repo],
                              capture_output=True, text=True, env=self.env, timeout=300)

    def test_format_sarif_on_stdout(self):
        self.infect()
        r = self.checkrepo("--format", "sarif")
        self.assertEqual(r.returncode, 1, r.stderr)
        log = json.loads(r.stdout)
        self.assertEqual(problems(log), [])
        res = log["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "ardvane/fake-font")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "public/fonts/fa-solid-900.woff2")
        self.assertEqual(log["runs"][0]["tool"]["driver"]["semanticVersion"], "1.0.0")

    def test_clean_folder_is_an_empty_successful_run(self):
        r = self.checkrepo("--format=sarif")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = json.loads(r.stdout)
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertTrue(log["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_sarif_file_keeps_the_normal_output(self):
        self.infect()
        out = os.path.join(self.tmp, "out.sarif")
        r = self.checkrepo("--sarif", out)
        self.assertEqual(r.returncode, 1)
        self.assertIn("DANGER", r.stdout)
        with open(out, encoding="utf-8") as f:
            self.assertEqual(problems(json.load(f)), [])

    def test_a_scan_that_cannot_finish_is_exit_4_with_an_unsuccessful_run(self):
        self.env["ARDVANE_MAX_SECONDS"] = "0.000001"
        r = self.checkrepo("--format", "sarif")
        self.assertEqual(r.returncode, 4, r.stderr)
        log = json.loads(r.stdout)
        self.assertFalse(log["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_unknown_format_and_each_are_usage_errors(self):
        self.assertEqual(self.checkrepo("--format", "xml").returncode, 3)
        self.assertEqual(self.checkrepo("--each", "--format", "sarif").returncode, 3)


class Action(unittest.TestCase):
    """The path action.yml takes: scanner/ci.py with its environment variables."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ardvane-sarif-ci-")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "public", "fonts"))
        self.outputs = os.path.join(self.tmp, "outputs")
        self.saved = dict(os.environ)
        os.environ.update(GITHUB_WORKSPACE=self.repo, GITHUB_REPOSITORY="me/demo", GITHUB_OUTPUT=self.outputs,
                          GITHUB_STEP_SUMMARY=os.path.join(self.tmp, "summary.md"), ARDVANE_UPDATE="false",
                          RUNNER_TEMP=self.tmp, ARDVANE_SARIF="true")
        os.environ.pop("ARDVANE_SARIF_FILE", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_ci(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = ci.main()
        return code, out.getvalue()

    def outputs_dict(self):
        with open(self.outputs, encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in f.read().splitlines())

    def test_malware_writes_the_file_and_the_output(self):
        with open(os.path.join(self.repo, "public", "fonts", "fa-solid-900.woff2"), "w") as f:
            f.write(FAKE_FONT)
        code, _ = self.run_ci()
        self.assertEqual(code, 1)
        path = self.outputs_dict()["sarif-file"]
        self.assertEqual(path, os.path.join(self.tmp, "ardvane.sarif"))
        with open(path, encoding="utf-8") as f:
            log = json.load(f)
        self.assertEqual(problems(log), [])
        self.assertEqual(log["runs"][0]["results"][0]["ruleId"], "ardvane/fake-font")

    def test_clean_checkout(self):
        code, _ = self.run_ci()
        self.assertEqual(code, 0)
        with open(self.outputs_dict()["sarif-file"], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["runs"][0]["results"], [])

    def test_unfinished_scan_fails_the_job_and_the_file_says_so(self):
        os.environ["ARDVANE_MAX_SECONDS"] = "0.000001"
        code, out = self.run_ci()
        self.assertEqual(code, 4)
        self.assertIn("NOT a clean result", out)
        with open(self.outputs_dict()["sarif-file"], encoding="utf-8") as f:
            self.assertFalse(json.load(f)["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_scanner_that_cannot_start_still_leaves_an_unsuccessful_file(self):
        import subprocess
        real_run = subprocess.run
        subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("no"))
        try:
            code, _ = self.run_ci()
        finally:
            subprocess.run = real_run
        self.assertEqual(code, 4)
        with open(self.outputs_dict()["sarif-file"], encoding="utf-8") as f:
            self.assertFalse(json.load(f)["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_sarif_is_refused_in_all_branches_mode(self):
        os.environ["ARDVANE_MODE"] = "all-branches"
        code, out = self.run_ci()
        self.assertEqual(code, 2)
        self.assertIn("needs mode `checkout`", out)

    def test_off_by_default_adds_no_output(self):
        os.environ["ARDVANE_SARIF"] = "false"
        self.run_ci()
        self.assertNotIn("sarif-file", self.outputs_dict())


if __name__ == "__main__":
    unittest.main(verbosity=2)
