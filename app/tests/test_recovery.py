"""Tests for the recovery order in the to-do list (isolate first, then cut off access). Run: python3 app/tests/test_recovery.py

Throw-away home folder; nothing on this computer is touched. Standard library only.
"""
import os
import shutil
import sys
import tempfile
import unittest

SANDBOX = tempfile.mkdtemp(prefix="recovery-test-")
os.environ["HOME"] = os.environ["USERPROFILE"] = SANDBOX          # before the backend is imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import tasks, tasks_catalog as cat    # noqa: E402

OFF = {"installed": False, "hooks": False, "routine": {"on": False}}
NOW = 1_800_000_000
WATCHER = "possible token watcher: the login item ~/Library/LaunchAgents/x.plist matches 'gh-token-monitor' - do NOT revoke or rotate any token yet"
GIT_TEXT = "git setting core.fsmonitor it runs a program from the hidden folder ~/.x: it runs whenever git does - `git config --global --unset core.fsmonitor` removes it unless you set it"
OLD_IDS = ["incident-1-stop", "incident-2-cut-access", "incident-3-scope", "incident-4-warn", "incident-5-clean-machine",
           "incident-6-clean-repos", "incident-7-secrets"]


class Recovery(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(dir=SANDBOX), "tasks.json")
        self.old = tasks.TASKS
        tasks.TASKS = self.path
        self.addCleanup(setattr, tasks, "TASKS", self.old)

    def open_list(self, *found):
        return tasks.sync(list(found), OFF, set(), now=NOW)

    def views(self, data):
        return {t["id"]: t for t in tasks.overview(data, now=NOW)["tasks"]}

    def incident_ids(self, data):
        return [t["id"] for t in tasks.overview(data, now=NOW)["tasks"] if t["group"] == "incident"]

    def test_first_incident_task_is_isolate_first(self):
        data = self.open_list(tasks.finding("danger", "found: ~/.n2", seen=NOW))
        ids = self.incident_ids(data)
        self.assertEqual(ids[0], "incident-0-isolate")
        self.assertLess(ids.index("incident-0-isolate"), ids.index("incident-2-cut-access"))
        first = self.views(data)["incident-0-isolate"]
        text = " ".join(s["text"] for s in first["steps"]).lower()
        for needle in ("wi-fi off", "do not revoke", "quick scan", "token watcher"):
            self.assertIn(needle, text)

    def test_old_task_ids_are_unchanged(self):
        ids = [t["id"] for t in cat.INCIDENT]
        for old in OLD_IDS:
            self.assertIn(old, ids)
        self.assertEqual([i for i in ids if i in OLD_IDS], OLD_IDS, "the rest of the order is as before")

    def test_cut_access_has_oauth_authorization_and_verify_steps(self):
        steps = [s[0] for s in {t["id"]: t for t in cat.INCIDENT}["incident-2-cut-access"]["steps"]]
        blob = " ".join(steps)
        self.assertIn("whole authorization", blob)
        self.assertIn("GitHub CLI", blob)
        self.assertIn("private window", blob)
        self.assertIn("not logged in", blob)
        self.assertIn("security log", blob)
        self.assertTrue(steps[0].startswith("Sign out"), "existing step positions keep their saved progress")

    def test_cut_access_warns_and_is_blocked_while_a_watcher_finding_is_open(self):
        data = self.open_list(tasks.finding("danger", WATCHER, seen=NOW))
        v = self.views(data)["incident-2-cut-access"]
        self.assertTrue(v["detail"].startswith("WARNING"))
        self.assertTrue(v["blocked"])
        with self.assertRaises(tasks.Blocked):
            tasks.set_done("incident-2-cut-access", True)
        tasks.set_step("incident-2-cut-access", 0, True)          # ticking steps is allowed; finishing the task is not
        tasks.set_done("f-" + tasks.short_hash(WATCHER), True)    # the watcher is dealt with
        data = tasks.sync([], OFF, set(), now=NOW)
        v = self.views(data)["incident-2-cut-access"]
        self.assertFalse(v["detail"].startswith("WARNING"))
        self.assertEqual(v["blocked"], "")
        tasks.set_done("incident-2-cut-access", True)

    def test_the_named_wipers_also_block(self):
        data = self.open_list(tasks.finding("danger", "found: ~/.local/bin/gh-token-monitor.sh - a wiper that ERASES YOUR HOME FOLDER", seen=NOW))
        self.assertTrue(self.views(data)["incident-2-cut-access"]["blocked"])

    def test_no_watcher_means_no_warning_and_no_block(self):
        data = self.open_list(tasks.finding("danger", "found: ~/.n2", seen=NOW))
        v = self.views(data)["incident-2-cut-access"]
        self.assertFalse(v["detail"].startswith("WARNING"))
        self.assertEqual(v["blocked"], "")
        tasks.set_done("incident-2-cut-access", True)

    def test_a_list_opened_before_the_isolate_step_existed_keeps_its_progress(self):
        data = self.open_list(tasks.finding("danger", "found: ~/.n2", seen=NOW))
        del data["tasks"]["incident-0-isolate"]
        tasks.set_step("incident-1-stop", 0, True)
        import json
        with open(self.path) as f:
            saved = json.load(f)
        saved["tasks"].pop("incident-0-isolate", None)
        with open(self.path, "w") as f:
            json.dump(saved, f)
        data = self.open_list(tasks.finding("danger", "found: ~/.n2", seen=NOW))
        self.assertIn("incident-0-isolate", data["tasks"])
        self.assertEqual(data["tasks"]["incident-1-stop"]["steps_done"], [0])

    def test_watcher_finding_gets_an_isolate_first_to_do(self):
        for level in ("danger", "warn"):
            rule = cat.rule_for(level, WATCHER)
            self.assertIn("Isolate first", rule["title"])
            self.assertIn("revoke", rule["steps"][1][0])

    def test_git_config_findings_map_to_a_rule(self):
        for key in ("core.fsmonitor", "core.sshCommand", "core.askPass", "core.pager", "core.editor"):
            rule = cat.rule_for("warn", GIT_TEXT.replace("core.fsmonitor", key))
            self.assertEqual(rule["title"], "Check a git setting that runs a program", key)
            blob = " ".join(s[0] for s in rule["steps"])
            self.assertIn("--unset", blob)
            self.assertIn("infection", blob)
        self.assertNotEqual(cat.rule_for("warn", GIT_TEXT)["title"], cat.DEFAULT_RULES["warn"]["title"])
        self.assertLess(len(cat.rule_for("warn", GIT_TEXT)["title"]), 50)


if __name__ == "__main__":
    try:
        ok = unittest.main(exit=False).result.wasSuccessful()
    finally:
        shutil.rmtree(SANDBOX, True)
    sys.exit(0 if ok else 1)
