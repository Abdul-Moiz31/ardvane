"""Tests for the dashboard backend.  Run:  python3 app/tests/test_backend.py

Uses a throw-away home folder, so nothing on this computer is touched. Standard library only.
"""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

SANDBOX = tempfile.mkdtemp(prefix="dashboard-test-")
os.environ["HOME"] = os.environ["USERPROFILE"] = SANDBOX          # must be set before the backend is imported
os.environ["ARDVANE_NO_UPDATE_CHECK"] = "1"                        # no network from the tests
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config, docs, kit, reports, scanjob, settings, tasks, updates    # noqa: E402
from backend.server import App, Handler                            # noqa: E402
import http.server                                                 # noqa: E402


class GithubLive(unittest.TestCase):
    def test_progress_events_build_the_live_view(self):
        job = scanjob.ScanJob.__new__(scanjob.ScanJob)          # no scan started
        job.github_live = {"phase": "", "done": 0, "total": 0, "current": "", "items": []}
        for ev in [{"event": "phase", "text": "auditing 2 repositories", "total": 2},
                   {"event": "audited", "repo": "me/a", "done": 1, "total": 2, "outcome": "ok", "findings": []},
                   {"event": "audited", "repo": "me/b", "done": 2, "total": 2, "outcome": "danger",
                    "findings": ["runner x", "y", "z", "w"], "force_push": True},
                   {"event": "phase", "text": "scanning 1 recently pushed repository", "total": 1},
                   {"event": "branch", "repo": "me/a", "branch": "main"},
                   {"event": "download", "bytes": 5000000},
                   {"event": "scanned", "repo": "me/a", "outcome": "clean", "branches": 1, "shared": True}]:
            job._github_event(ev)
        live = job.github_live
        self.assertEqual((live["phase"], live["done"], live["total"]), ("scanning 1 recently pushed repository", 1, 1))
        self.assertEqual([i["repo"] for i in live["items"]], ["me/a", "me/b", "me/a"])
        self.assertEqual(live["items"][1]["findings"], ["runner x", "y", "z"])
        self.assertTrue(live["items"][1]["force_push"])
        self.assertEqual(live["items"][2]["branches"], 1)
        self.assertTrue(live["items"][2]["shared"])
        self.assertFalse(live["items"][0]["shared"])
        self.assertEqual(live["bytes"], 0)                       # reset once the repository is done
        job._github_event({"event": "download", "bytes": 7000000})
        self.assertEqual(live["bytes"], 7000000)


class ParseEvents(unittest.TestCase):
    def test_sections_findings_progress_and_result(self):
        lines = ["H\t1. Known malware locations\t", "D\tfound: ~/.n2\t/home/x/.n2", "H\t2. Running processes\t",
                 "O\tnothing suspicious\t", "W\tinline node process\t", "P\t3 ~/code/app\t", "R\t1\t/tmp/report.txt"]
        sections, progress, code, report = scanjob.parse_events(lines)
        self.assertEqual([s["title"] for s in sections], ["Known malware locations", "Running processes"])
        self.assertEqual(sections[0]["items"][0]["level"], "danger")
        self.assertEqual(sections[0]["items"][0]["path"], "/home/x/.n2")
        self.assertEqual((progress, code, report), ("3 ~/code/app", 1, "/tmp/report.txt"))

    def test_dismissed_applies_to_warnings_only(self):
        w = scanjob.item("warn", "x")
        d = scanjob.item("danger", "y")
        sections, *_ = scanjob.parse_events(["H\tS\t", "W\tx\t", "D\ty\t"], {w["key"], d["key"]})
        self.assertTrue(sections[0]["items"][0]["dismissed"])
        self.assertFalse(sections[0]["items"][1]["dismissed"], "a DANGER can never be hidden")

    def test_events_before_a_section_and_garbage_are_ignored(self):
        sections, progress, code, report = scanjob.parse_events(["D\torphan\t", "", "nonsense", "R\tx\t"])
        self.assertEqual((sections, code), ([], None))

    def test_github_section(self):
        sec = scanjob.github_section("me", {"user": "me", "repos": 3, "recent": [], "scanned": [], "findings": [["DANGER", "me/r", "bad"]], "notes": ["n"]})
        self.assertEqual([i["level"] for i in sec["items"]], ["danger", "info", "info"])
        self.assertEqual(scanjob.github_section("me", {"error": "offline"})["items"][0]["level"], "warn")

    def test_github_section_lists_chosen_repositories(self):
        listed = [{"repo": "o/a", "outcome": "clean", "branches": 3}, {"repo": "o/b", "outcome": "unchanged", "branches": 0},
                  {"repo": "o/c", "outcome": "error", "branches": 0}]
        sec = scanjob.github_section("", {"listed": listed, "scanned": ["o/a"], "findings": [], "notes": []}, repos=["o/a", "o/b", "o/c"])
        self.assertEqual([i["text"] for i in sec["items"]],
                         ["o/a: 3 branch(es) scanned", "o/b: unchanged since its last clean scan", "o/c: not scanned"])
        self.assertIn("o/a, o/b", scanjob.github_section("", {"error": "offline"}, repos=["o/a", "o/b"])["items"][0]["text"])


class ScanJobHooks(unittest.TestCase):
    def test_on_finish_runs_after_a_successful_scan(self):
        calls = []
        job = scanjob.ScanJob.__new__(scanjob.ScanJob)
        job.__init__("quick", [], "", on_finish=lambda j: calls.append(j) or [{"title": "x", "ok": True}])
        deadline = time.time() + 120
        while job.finished is None and time.time() < deadline:
            time.sleep(0.2)
        self.assertEqual(len(calls), 1, "the hook runs once, after the scan")
        self.assertEqual(job.state()["autofixed"], [{"title": "x", "ok": True}])


class Reports(unittest.TestCase):
    def setUp(self):
        os.makedirs(config.SCANS, exist_ok=True)
        with open(os.path.join(config.REPORTS, "2026-01-02.txt"), "w", encoding="utf-8") as f:
            f.write("VERDICT: Clean, 2 item(s) worth a look\n\n  ⚠️  a\n  ⚠️  b\n")
        with open(os.path.join(config.SCANS, "scan-report-2026-01-03-0900.txt"), "w", encoding="utf-8") as f:
            f.write("x\n  [DANGER] found: y\nRESULT: INFECTED - 1 serious finding(s).\n")

    def test_list_and_summaries(self):
        rows = {r["id"]: r for r in reports.list_all()}
        self.assertEqual((rows["daily:2026-01-02.txt"]["level"], rows["daily:2026-01-02.txt"]["warn"]), ("warn", 2))
        self.assertEqual((rows["scan:scan-report-2026-01-03-0900.txt"]["level"], rows["scan:scan-report-2026-01-03-0900.txt"]["danger"]), ("danger", 1))

    def test_only_known_report_names_can_be_read(self):
        self.assertIsNotNone(reports.read("daily:2026-01-02.txt"))
        for bad in ("daily:../settings.json", "scan:../../.ssh/id_rsa", "other:2026-01-02.txt", "daily:2026-01-02.txt/../x", ""):
            self.assertIsNone(reports.read(bad), bad)


class BlockedFolders(unittest.TestCase):
    """Folders the daily check couldn't open are offered for a scan from the dashboard, until a newer scan covers them."""

    def setUp(self):
        shutil.rmtree(config.REPORTS, ignore_errors=True)
        os.makedirs(config.SCANS, exist_ok=True)
        os.makedirs(os.path.join(SANDBOX, "Documents"), exist_ok=True)

    def daily(self, text, when):
        p = os.path.join(config.REPORTS, "2026-02-01.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("VERDICT: Clean, 2 item(s) worth a look\n\n" + text)
        os.utime(p, (when, when))

    def test_folders_named_in_the_newest_daily_check(self):
        self.daily("  ⚠️  can't read ~/Documents — macOS keeps background checks out\n"
                   "  ⚠️  can't read ~/Gone — macOS keeps background checks out\n", 2_000_000_000)
        self.assertEqual(reports.blocked_folders(), ["~/Documents"])           # a folder that no longer exists is left out

    def test_a_newer_scan_covers_them(self):
        self.daily("  ⚠️  can't read ~/Documents — x\n", 2_000_000_000)
        p = os.path.join(config.SCANS, "scan-report-2026-02-02-0900.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("RESULT: CLEAN\n")
        os.utime(p, (2_000_000_100, 2_000_000_100))
        self.assertEqual(reports.blocked_folders(), [])

    def test_older_wording_is_understood_too(self):
        self.daily("  ⚠️  can't read ~/Documents — give /bin/bash Full Disk Access\n", 2_000_000_000)
        self.assertEqual(reports.blocked_folders(), ["~/Documents"])


class Updates(unittest.TestCase):
    """A newer version is offered for the way Ardvane was installed, and installed with fixed commands only."""

    def setUp(self):
        for f in (updates.STATE, config.SETTINGS):
            if os.path.exists(f):
                os.remove(f)
        self.saved = (updates.KIT, updates.INSTALLED, updates.latest_for, updates.notes_between, updates.can_update,
                      updates.upgrade_commands, updates.status.protection)

    def tearDown(self):
        (updates.KIT, updates.INSTALLED, updates.latest_for, updates.notes_between, updates.can_update,
         updates.upgrade_commands, updates.status.protection) = self.saved

    def test_install_method(self):
        updates.INSTALLED, updates.KIT = True, "/opt/homebrew/opt/ardvane/libexec"
        self.assertEqual(updates.method(), "brew")
        updates.KIT = "/home/linuxbrew/.linuxbrew/Cellar/ardvane/0.8.0/libexec"
        self.assertEqual(updates.method(), "brew")
        updates.INSTALLED, updates.KIT = False, SANDBOX
        self.assertEqual(updates.method(), "unknown")
        os.makedirs(os.path.join(SANDBOX, ".git"), exist_ok=True)
        self.assertEqual(updates.method(), "git")
        shutil.rmtree(os.path.join(SANDBOX, ".git"))

    def test_a_newer_version_is_offered_with_its_notes_only(self):
        updates.latest_for = lambda how: "99.0.0"
        updates.notes_between = lambda cur, new: [{"version": "99.0.0", "notes": "- **Big** thing"}, {"version": "0.0.1", "notes": "old"}]
        updates.check()
        st = updates.status_now()
        self.assertTrue(st["available"])
        self.assertEqual(st["latest"], "99.0.0")
        self.assertEqual([n["version"] for n in st["notes"]], ["99.0.0"], "notes of versions you already have are left out")

    def test_nothing_is_offered_when_up_to_date_or_turned_off(self):
        updates.latest_for = lambda how: config.VERSION
        updates.check()
        self.assertFalse(updates.status_now()["available"])
        updates.latest_for = lambda how: "99.0.0"
        updates.notes_between = lambda cur, new: []
        updates.check()
        with settings.editing() as st:
            st["update_checks"] = False
        self.assertFalse(updates.status_now()["available"])

    def test_a_failed_check_is_reported_not_raised(self):
        def boom(how):
            raise OSError("offline")
        updates.latest_for = boom
        state = updates.check()
        self.assertIn("couldn't check", state["error"])
        self.assertFalse(updates.status_now()["available"])

    def test_apply_runs_the_fixed_commands_and_stops_at_the_first_failure(self):
        updates.can_update = lambda how: (True, "test")
        updates.status.protection = lambda: {"installed": False}
        updates.upgrade_commands = lambda how: [[sys.executable, "-c", "print('upgraded')"]]
        code, log = updates.apply()
        self.assertEqual(code, 0, log)
        self.assertIn("upgraded", log)
        updates.upgrade_commands = lambda how: [[sys.executable, "-c", "import sys; sys.exit(3)"], [sys.executable, "-c", "print('never')"]]
        code, log = updates.apply()
        self.assertEqual(code, 3)
        self.assertNotIn("never", log)

    def test_apply_refuses_when_this_install_cant_update_itself(self):
        updates.can_update = lambda how: (False, "run: brew upgrade ardvane")
        self.assertEqual(updates.apply(), (1, "run: brew upgrade ardvane"))

    def test_brew_upgrades_the_tap_formula(self):
        cmds = updates.upgrade_commands("brew")
        self.assertEqual(cmds[-1][1:], ["upgrade", "abdul-moiz31/ardvane/ardvane"])


class Settings(unittest.TestCase):
    def test_github_usernames(self):
        self.assertEqual(settings.clean_github_user(" @Abdul-Moiz31 "), "Abdul-Moiz31")
        for bad in ("a/b", "-x", "x-", "a b", "x" * 40, "../etc"):
            with self.assertRaises(ValueError, msg=bad):
                settings.clean_github_user(bad)

    def test_github_repositories(self):
        self.assertEqual(settings.clean_github_repos([" o/a ", "https://github.com/o/b/tree/main", "git@github.com:o/c.git", "O/A"]),
                         ["o/a", "o/b", "o/c"])                     # links and addresses become owner/name; duplicates go
        for bad in (["not a repo"], ["https://gitlab.com/o/a"], ["o/a;rm -rf ~"], "o/a", [f"o/r{i}" for i in range(101)]):
            with self.assertRaises(ValueError, msg=str(bad)[:40]):
                settings.clean_github_repos(bad)
        s = settings.load()
        s["github_repos"] = ["o/a", "evil/../x", 7]                 # a hand-edited file keeps only valid entries
        settings.save(s)
        self.assertEqual(settings.load()["github_repos"], ["o/a"])

    def test_one_click_github_setup(self):
        from backend import server
        real = server._gh_login
        try:
            server._gh_login = lambda: ""                                  # the GitHub CLI isn't signed in
            with self.assertRaises(server.ApiError):
                server.post_github_enable({})
            self.assertEqual(server.get_github_login({})["login"], "")
            server._gh_login = lambda: "mira-chen"
            self.assertEqual(server.get_github_login({})["login"], "mira-chen")
            self.assertEqual(server.post_github_enable({})["login"], "mira-chen")
            s = settings.load()
            self.assertEqual((s["github_enabled"], s["github_user"]), (True, "mira-chen"))
            self.assertTrue(server.get_github_login({})["enabled"])
        finally:
            server._gh_login = real
            with settings.editing() as s:
                s["github_enabled"], s["github_user"] = False, ""

    def test_github_scope(self):
        from backend import server
        self.assertEqual(settings.load()["github_scope"], "all")                  # every repository you can push to
        server.post_settings({"github_scope": "owned"})
        self.assertEqual(settings.load()["github_scope"], "owned")
        with self.assertRaises(server.ApiError):
            server.post_settings({"github_scope": "everything"})
        s = settings.load()
        s["github_scope"] = "nonsense"                                          # hand-edited: back to the default
        settings.save(s)
        self.assertEqual(settings.load()["github_scope"], "all")

    def test_list_changes_apply_to_the_saved_list(self):
        self.assertEqual(settings.change_list(["a/b"], {"add": "c/d"}, settings.clean_github_repos), ["a/b", "c/d"])
        self.assertEqual(settings.change_list(["a/b", "c/d"], {"remove": "a/b"}, settings.clean_github_repos), ["c/d"])
        self.assertEqual(settings.change_list(["a/b"], ["x/y"], settings.clean_github_repos), ["x/y"])
        for bad in ({"add": "x/y", "remove": "a/b"}, {"rename": "x"}, "a/b", None):
            with self.assertRaises(ValueError):
                settings.change_list(["a/b"], bad, settings.clean_github_repos)

    def test_simultaneous_changes_are_all_kept(self):
        # the audit's case: many clicks at once used to lose most of them (and some failed with a 500)
        import threading
        from backend import server
        with settings.editing() as s:
            s["github_repos"], s["dismissed"] = [], []
        errors = []

        def run(fn, *a):
            try:
                fn(*a)
            except Exception as e:                  # noqa: BLE001 - any failure fails the test below
                errors.append(e)
        threads = [threading.Thread(target=run, args=(server.post_settings, {"github_repos": {"add": f"o/r{i}"}})) for i in range(30)]
        threads += [threading.Thread(target=run, args=(server.post_dismiss, {"key": f"{i:016x}"})) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        s = settings.load()
        self.assertEqual(sorted(s["github_repos"]), sorted(f"o/r{i}" for i in range(30)))
        self.assertEqual(len(s["dismissed"]), 40)



def T(name):
    """A folder in the sandbox home as settings stores it: ~/name (~\\name on Windows)."""
    return os.path.join("~", name)


class Folders(unittest.TestCase):
    """Project folders: adding and removing always works, even when a listed folder is gone, and every spelling of
    a folder is the same entry. The default list contains folders this computer may not have (~/code, ~/projects)."""

    def setUp(self):
        for f in (config.PROJECTS,):
            if os.path.exists(f):
                os.remove(f)
        for d in ("Documents", "work", "other"):
            os.makedirs(os.path.join(SANDBOX, d), exist_ok=True)
        for d in ("code", "projects", "Desktop", "Downloads", "gone"):
            shutil.rmtree(os.path.join(SANDBOX, d), ignore_errors=True)

    def test_defaults_show_only_folders_that_exist(self):
        self.assertEqual(settings.load_folders(), ([T("Documents")], False))

    def test_add_works_when_defaults_include_missing_folders(self):
        self.assertEqual(settings.change_folders({"add": "~/work"}), [T("Documents"), T("work")])
        self.assertEqual(settings.load_folders(), ([T("Documents"), T("work")], True))

    def test_add_picker_path_and_other_spellings_are_one_entry(self):
        settings.change_folders({"add": os.path.join(SANDBOX, "work")})
        settings.change_folders({"add": "~/work/"})
        settings.change_folders({"add": "~/other/../work"})
        self.assertEqual(settings.load_folders()[0], [T("Documents"), T("work")])

    def test_adding_a_missing_or_invalid_folder_is_refused_and_changes_nothing(self):
        settings.change_folders({"add": "~/work"})
        for bad in ("~/nope", "work", "", "~/a\nb", "~/a#b", os.path.join(SANDBOX, "Documents", "file.txt")):
            with self.assertRaises(ValueError, msg=bad):
                settings.change_folders({"add": bad})
        self.assertEqual(settings.load_folders()[0], [T("Documents"), T("work")])

    def test_remove_works_even_when_a_listed_folder_is_gone(self):
        os.makedirs(os.path.join(SANDBOX, "gone"))
        settings.change_folders({"add": "~/gone"})
        shutil.rmtree(os.path.join(SANDBOX, "gone"))                 # e.g. an unplugged drive
        self.assertEqual(settings.change_folders({"remove": "~/Documents"}), [T("gone")])
        self.assertEqual(settings.folder_info([T("gone")]), [{"path": T("gone"), "exists": False}])
        self.assertEqual(settings.change_folders({"remove": os.path.join(SANDBOX, "gone")}), [])
        self.assertEqual(settings.load_folders(), ([], True))           # an empty list is a choice, kept as such

    def test_add_after_a_listed_folder_disappeared(self):
        os.makedirs(os.path.join(SANDBOX, "gone"))
        settings.change_folders({"add": "~/gone"})
        shutil.rmtree(os.path.join(SANDBOX, "gone"))
        self.assertEqual(settings.change_folders({"add": "~/work"}), [T("Documents"), T("gone"), T("work")])

    def test_reset_goes_back_to_the_defaults(self):
        settings.change_folders({"add": "~/work"})
        self.assertEqual(settings.change_folders({"reset": True}), [T("Documents")])
        self.assertFalse(os.path.exists(config.PROJECTS))
        self.assertEqual(settings.change_folders({"reset": True}), [T("Documents")])    # twice is fine

    def test_whole_list(self):
        self.assertEqual(settings.change_folders(["~/work", "~/other", "~/work/"]), [T("work"), T("other")])
        with self.assertRaises(ValueError):
            settings.change_folders([T("work"), T("nope")])

    def test_projects_file_is_what_the_daily_check_reads(self):
        settings.change_folders({"add": "~/work"})
        with open(config.PROJECTS, encoding="utf-8") as f:
            rows = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        self.assertEqual(rows, [T("Documents"), T("work")])


class Tasks(unittest.TestCase):
    """The to-do list: findings become steps, fixes are verified by later checks, habits come back."""

    PROTECTION_OFF = {"installed": False, "hooks": False, "routine": {"on": False}}
    PROTECTION_ON = {"installed": True, "hooks": True, "routine": {"on": True}}

    def setUp(self):
        if os.path.exists(config.TASKS):
            os.remove(config.TASKS)

    def view(self, data, tid):
        return next(t for t in tasks.overview(data, now=self.now)["tasks"] if t["id"] == tid)

    now = 1_800_000_000

    def test_danger_creates_finding_task_and_recovery_checklist(self):
        f = tasks.finding("danger", "INFECTED: ~/code/x — .gitignore: hides the worm's push scripts", "/x", seen=self.now)
        data = tasks.sync([f], self.PROTECTION_OFF, set(), now=self.now)
        view = self.view(data, "f-" + f["key"])
        self.assertEqual((view["title"], view["level"], view["status"]), ("Remove the infected project", "danger", "open"))
        counts = tasks.overview(data, now=self.now)["counts"]
        self.assertEqual((counts["incident_total"], counts["incident_done"]), (len(tasks.INCIDENT), 0))

    def test_fixed_task_reopens_when_a_later_check_still_finds_it(self):
        f = tasks.finding("danger", "found: ~/.n2", seen=self.now)
        tid = "f-" + f["key"]
        tasks.sync([f], self.PROTECTION_OFF, set(), now=self.now)
        tasks.set_done(tid, True)
        data = tasks.sync([dict(f, seen=self.now - 10)], self.PROTECTION_OFF, set(), now=self.now)   # older report: no change
        self.assertEqual(self.view(data, tid)["status"], "done")
        data = tasks.sync([dict(f, seen=4_000_000_000)], self.PROTECTION_OFF, set(), now=self.now)  # newer check still finds it
        v = self.view(data, tid)
        self.assertEqual(v["status"], "open")
        self.assertIn("still found it", v["reopened"])

    def test_state_warning_closes_itself_when_a_newer_daily_check_no_longer_finds_it(self):
        w = tasks.finding("warn", "can't read ~/Documents — give it access", seen=self.now, source="daily")
        tid = "f-" + w["key"]
        tasks.sync([w], self.PROTECTION_OFF, set(), now=self.now, checked={"daily": self.now})
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now, checked={"daily": self.now})      # same report: stays
        self.assertIsNone(data["tasks"][tid]["done_at"])
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 10, checked={"daily": self.now + 5})
        self.assertEqual(data["tasks"][tid]["resolution"], "gone")
        data = tasks.sync([dict(w, seen=self.now + 20)], self.PROTECTION_OFF, set(), now=self.now + 20, checked={"daily": self.now + 20})
        self.assertIsNone(data["tasks"][tid]["done_at"])                                                       # it came back
        self.assertIn("found this again", data["tasks"][tid]["reopened"])

    def test_event_warnings_dangers_and_scan_findings_never_close_themselves(self):
        keep = [tasks.finding("warn", "new/changed startup item: /Library/LaunchAgents/x.plist", seen=self.now, source="daily"),
                tasks.finding("warn", "~/.zshrc changed — check it contains nothing you didn't add", seen=self.now, source="daily"),
                tasks.finding("danger", "found: ~/.n2", seen=self.now, source="daily"),
                tasks.finding("warn", "worth a look: ~/code/x", seen=self.now, source="scan", scope="projects")]       # a quick scan skips projects
        tasks.sync(keep, self.PROTECTION_OFF, set(), now=self.now, checked={"daily": self.now, "scan": self.now})
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 99, checked={"daily": self.now + 50, "scan": self.now + 50})
        self.assertTrue(all(not data["tasks"]["f-" + f["key"]]["done_at"] for f in keep))

    # ---- a re-scan closes what it no longer finds (the reported "to-dos stay after I fixed them")
    def scan_finding(self, text, path="", scope="machine", seen=None):
        return tasks.finding("warn", text, path, seen=seen or self.now, source="scan", scope=scope)

    def scan(self, offset, projects=True, folders=("/home/me",)):
        return {"time": self.now + offset, "projects": projects, "folders": list(folders) if folders is not None else None}

    def still_open(self, finding, scans, found=()):
        tasks.sync([finding], self.PROTECTION_OFF, set(), now=self.now)
        data = tasks.sync(list(found), self.PROTECTION_OFF, set(), now=self.now + 100, checked={"daily": 0, "scan": 0, "scans": scans})
        return not data["tasks"]["f-" + finding["key"]]["done_at"]

    def test_a_machine_warning_from_a_scan_closes_when_a_newer_scan_no_longer_reports_it(self):
        f = self.scan_finding("Gatekeeper is OFF")
        self.assertFalse(self.still_open(f, [self.scan(10, projects=False)]), "even a quick scan checks the computer")
        self.assertEqual(tasks._load()["tasks"]["f-" + f["key"]]["resolution"], "gone")

    def test_it_stays_open_while_no_newer_scan_exists_or_the_scan_still_reports_it(self):
        f = self.scan_finding("Gatekeeper is OFF")
        self.assertTrue(self.still_open(f, []))
        self.assertTrue(self.still_open(f, [self.scan(-5)]), "an older scan says nothing about now")
        self.assertTrue(self.still_open(f, [self.scan(10)], found=[dict(f, seen=self.now + 10)]), "still reported")

    def test_a_project_warning_needs_a_scan_that_looked_in_that_folder(self):
        f = self.scan_finding("worth a look: ~/code/app — x", "/home/me/code/app", "projects")
        self.assertTrue(self.still_open(f, [self.scan(10, projects=False)]), "a quick scan skips projects")
        self.assertTrue(self.still_open(f, [self.scan(10, folders=("/home/other",))]), "it scanned other folders")
        self.assertTrue(self.still_open(f, [self.scan(10, folders=None)]), "a report that does not say what it scanned covers nothing")
        self.assertFalse(self.still_open(f, [self.scan(10, folders=("/home/me/code",))]))

    def test_a_project_warning_reopens_when_a_later_scan_finds_it_again(self):
        f = self.scan_finding("worth a look: ~/code/app — x", "/home/me/code/app", "projects")
        tid = "f-" + f["key"]
        tasks.sync([f], self.PROTECTION_OFF, set(), now=self.now)
        tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 50, checked={"scans": [self.scan(10)]})
        self.assertEqual(tasks._load()["tasks"][tid]["resolution"], "gone")
        data = tasks.sync([dict(f, seen=self.now + 60)], self.PROTECTION_OFF, set(), now=self.now + 60, checked={"scans": [self.scan(10)]})
        self.assertIsNone(data["tasks"][tid]["done_at"])
        self.assertIn("found this again", data["tasks"][tid]["reopened"])

    def test_github_findings_and_event_warnings_and_dangers_are_never_closed_by_a_scan(self):
        keep = [self.scan_finding("me/repo: runner x", scope="github"), self.scan_finding("editor extension installed/updated in last 24h: a.b"),
                tasks.finding("danger", "found: ~/.n2", seen=self.now, source="scan", scope="machine")]
        older = tasks.finding("warn", "me/old: webhook y", seen=self.now, source="scan")          # an older task: no scope recorded
        data = tasks.sync(keep + [older], self.PROTECTION_OFF, set(), now=self.now)
        data["tasks"]["f-" + older["key"]].pop("scope")
        tasks._save(data)
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 99, checked={"scans": [self.scan(50)]})
        self.assertTrue(all(not data["tasks"]["f-" + f["key"]]["done_at"] for f in keep + [older]))

    def test_an_old_daily_report_cannot_keep_open_what_a_newer_scan_no_longer_finds(self):
        f = self.scan_finding("Gatekeeper is OFF")
        tid = "f-" + f["key"]
        tasks.sync([f, dict(f, source="daily", seen=self.now - 5)], self.PROTECTION_OFF, set(), now=self.now)
        daily_again = dict(f, source="daily", seen=self.now - 5)                  # yesterday's daily report still lists it
        data = tasks.sync([daily_again], self.PROTECTION_OFF, set(), now=self.now + 100, checked={"daily": self.now - 5, "scans": [self.scan(10, projects=False)]})
        self.assertEqual(data["tasks"][tid]["resolution"], "gone")

    def test_a_daily_only_finding_is_not_closed_by_a_scan_that_cannot_find_it(self):
        f = tasks.finding("warn", "git hooks are not enabled (you kept your own hooks folder)", seen=self.now, source="daily", scope="machine")
        tasks.sync([f], self.PROTECTION_OFF, set(), now=self.now)
        data = tasks.sync([f], self.PROTECTION_OFF, set(), now=self.now + 100, checked={"daily": self.now, "scans": [self.scan(10)]})
        self.assertIsNone(data["tasks"]["f-" + f["key"]]["done_at"])

    def test_scan_reports_say_what_they_covered_and_findings_know_their_section(self):
        full = ("\n7. Your projects (every git repository + loose downloads)\n  ⚠️  worth a look: ~/code/app — x\n"
                "\n9. Built-in protections\n  ⚠️  Firewall is off\nScanned folders: ~ | /data/work\nCoverage: not checked here: x. Detection list: age unknown.\n")
        self.assertEqual(reports.scoped_findings(full), [("warn", "worth a look: ~/code/app — x", "projects"), ("warn", "Firewall is off", "machine")])
        cov = reports.coverage(full)
        self.assertEqual((cov["projects"], cov["folders"]), (True, [os.path.expanduser("~"), "/data/work"]))
        quick = "\n7. Your projects\n  skipped\nCoverage: not checked here: your projects and installed packages (quick scan), x.\n"
        self.assertEqual(reports.coverage(quick), {"projects": False, "folders": None})
        self.assertEqual(reports.coverage("7. Your projects\n  skipped\n")["projects"], False)
        self.assertEqual(reports.scope_of("GitHub"), "github")

    def test_latest_checks_reads_what_the_newest_scans_covered(self):
        os.makedirs(config.SCANS, exist_ok=True)
        path = os.path.join(config.SCANS, "scan-report-2026-12-01-1000.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("RESULT: CLEAN\nScanned folders: ~/code\nCoverage: x.\n")
        self.addCleanup(os.remove, path)
        future = time.time() + 3600                      # the newest report, whatever other tests left in this folder
        os.utime(path, (future, future))
        newest = tasks.latest_checks()["scans"][0]
        self.assertEqual((newest["projects"], newest["folders"], newest["time"]), (True, [os.path.expanduser("~/code")], future))

    def test_older_tasks_without_a_source_need_both_report_kinds_to_be_newer(self):
        w = tasks.finding("warn", "scanned 0 repositories — nothing was checked", seen=self.now)
        w.pop("source")
        tid = "f-" + w["key"]
        tasks.sync([w], self.PROTECTION_OFF, set(), now=self.now)
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 9, checked={"daily": self.now + 5, "scan": self.now - 5})
        self.assertIsNone(data["tasks"][tid]["done_at"])
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now + 9, checked={"daily": self.now + 5, "scan": self.now + 5})
        self.assertEqual(data["tasks"][tid]["resolution"], "gone")

    def test_hidden_warning_closes_its_task_and_creates_none(self):
        w = tasks.finding("warn", "editor extension installed/updated in last 24h: x.y", seen=self.now)
        data = tasks.sync([w], self.PROTECTION_OFF, {w["key"]}, now=self.now)
        self.assertNotIn("f-" + w["key"], data["tasks"])
        tasks.sync([w], self.PROTECTION_OFF, set(), now=self.now)
        data = tasks.sync([w], self.PROTECTION_OFF, {w["key"]}, now=self.now)
        self.assertEqual(self.view(data, "f-" + w["key"])["resolution"], "mine")
        self.assertEqual(self.view(data, "f-" + w["key"])["title"], "Check a new editor extension")

    def test_setup_tasks_follow_protection_status(self):
        data = tasks.sync([], self.PROTECTION_ON, set(), now=self.now)
        self.assertEqual(self.view(data, "setup-protection")["resolution"], "auto")
        data = tasks.sync([], self.PROTECTION_OFF, set(), now=self.now)
        self.assertEqual(self.view(data, "setup-protection")["status"], "open", "switched off again: back on the list")

    def test_routine_checks_come_back(self):
        tasks.sync([], self.PROTECTION_OFF, set(), now=self.now)
        tasks.set_done("weekly-security-log", True)
        data = tasks._load()
        self.assertEqual(tasks._view("weekly-security-log", data["tasks"]["weekly-security-log"], time.time())["status"], "scheduled")
        self.assertEqual(tasks._view("weekly-security-log", data["tasks"]["weekly-security-log"], time.time() + 8 * 86400)["status"], "open")

    def test_removing_malware_opens_the_recovery_checklist_once(self):
        tasks.sync([], self.PROTECTION_OFF, set(), now=self.now)
        tasks.start_incident()
        tasks.start_incident()
        data = tasks._load()
        self.assertEqual(tasks.overview(data)["counts"]["incident_total"], len(tasks.INCIDENT))
        self.assertTrue(all(not data["tasks"][t["id"]]["done_at"] for t in tasks.INCIDENT))

    def test_steps_are_validated(self):
        tasks.sync([], self.PROTECTION_OFF, set(), now=self.now)
        tasks.set_step("weekly-access", 1, True)
        self.assertEqual(tasks._load()["tasks"]["weekly-access"]["steps_done"], [1])
        with self.assertRaises(KeyError):
            tasks.set_step("weekly-access", 99, True)
        with self.assertRaises(KeyError):
            tasks.set_step("no-such-task", 0, True)

    def test_report_lines_become_findings_with_the_same_key_as_scan_events(self):
        self.assertEqual(reports.findings("  🛑 found: ~/.n2\n  ⚠️  hosts file has custom entries\n  [CHECK]  x\n  ✅ none"),
                         [("danger", "found: ~/.n2"), ("warn", "hosts file has custom entries"), ("warn", "x")])
        self.assertEqual(tasks.finding("danger", "found: ~/.n2")["key"], scanjob.item("danger", "found: ~/.n2")["key"])


class Fixes(unittest.TestCase):
    def test_modes_match_the_fixer(self):
        from backend import fixes
        self.assertEqual(settings.AUTOFIX_MODES, fixes.autofix().MODES)
        self.assertEqual(settings.load()["autofix"], fixes.autofix().DEFAULT_MODE)

    def test_fix_api_refuses_unknown_ids_and_bad_modes(self):
        from backend import server
        with self.assertRaises(server.ApiError):
            server.post_fix({"id": "path:000000000000"})
        with self.assertRaises(server.ApiError):
            server.post_settings({"autofix": "everything"})
        with self.assertRaises(server.ApiError):
            server.post_unfix({"id": "nope"})


class FolderPicker(unittest.TestCase):
    """The native picker is replaced by a fake: tests must never open a dialog on the screen."""

    def pick(self, code, out):
        from backend import actions
        if actions._picker_command() is None:
            self.skipTest("no folder picker on this system")
        return actions.pick_folder(runner=lambda cmd, timeout: (code, out))

    def test_picked_folder_inside_home_is_shortened(self):
        os.makedirs(os.path.join(SANDBOX, "code"), exist_ok=True)
        self.assertEqual(self.pick(0, os.path.join(SANDBOX, "code") + os.sep + "\n"), {"path": os.path.join("~", "code")})

    def test_cancel_and_garbage_are_ignored(self):
        self.assertEqual(self.pick(1, "execution error: User canceled. (-128)"), {"cancelled": True})
        self.assertEqual(self.pick(0, "relative/path"), {"cancelled": True})
        self.assertEqual(self.pick(0, "/definitely/not/a/folder"), {"cancelled": True})


class Commands(unittest.TestCase):
    """The `ardvane` command line and the shared command builders."""

    def test_version_help_and_unknown(self):
        from backend import cli
        self.assertEqual(cli.main(["--version"]), 0)
        self.assertEqual(cli.main(["--help"]), 0)
        self.assertEqual(cli.main(["definitely-not-a-command"]), 3)
        self.assertTrue({"scan", "check", "protect", "unprotect", "fixes", "launcher"} <= set(cli.COMMANDS))

    def test_command_builders(self):
        from backend import actions
        self.assertIn("--quick" if os.name != "nt" else "-Quick", actions.scan_command(True, ["/x"]))
        self.assertEqual(actions.scan_command(False, ["/x"])[-1], "/x")
        self.assertIn("--dry-run" if os.name != "nt" else "-DryRun", actions.installer_command("install", True))
        self.assertNotIn("--dry-run", actions.installer_command("uninstall", True))
        with self.assertRaises(ValueError):
            actions.installer_command("format-disk")

    def test_check_command_runs_the_scanner(self):
        from backend import cli
        self.assertEqual(cli.main(["check", SANDBOX]), 0)


class Docs(unittest.TestCase):
    def test_only_listed_guides_can_be_read(self):
        listed = docs.list_all()
        self.assertTrue(any(d["path"] == "after-a-scan/if-danger-found.md" for d in listed))
        self.assertIsNotNone(docs.read("after-a-scan/if-danger-found.md"))
        for bad in ("../README.md", "../../app/backend/server.py", "/etc/hosts", "after-a-scan/../../LICENSE"):
            self.assertIsNone(docs.read(bad), bad)


class NewTools(unittest.TestCase):
    """0.12: block force pushes, tell the owner, open safely, secrets. The API only acts on what the app itself listed."""

    def setUp(self):
        from backend import server
        self.server = server
        self.gp = kit.module("github_protect")
        self.gc = self.gp.gc
        self.files = (self.gp.RULESETS_FILE, self.gc.AUDIT_FILE, server._gh_login)
        folder = tempfile.mkdtemp(dir=SANDBOX)
        self.gp.RULESETS_FILE, self.gc.AUDIT_FILE = os.path.join(folder, "rulesets.json"), os.path.join(folder, "audit.json")
        with open(self.gc.AUDIT_FILE, "w") as f:
            json.dump({"time": time.time(), "findings": [], "notes": [],
                       "exposed": [{"repo": "me/app", "branch": "main", "private": False}]}, f)

    def tearDown(self):
        self.gp.RULESETS_FILE, self.gc.AUDIT_FILE, self.server._gh_login = self.files

    def test_only_repositories_from_the_last_check_can_be_changed(self):
        s = self.server
        s._gh_login = lambda: "me"
        self.assertEqual([r["repo"] for r in s.get_github_branches({})["exposed"]], ["me/app"])
        with self.assertRaises(s.ApiError):                                    # not in the list: refused before gh is touched
            s.post_github_branches({"action": "protect", "repos": ["someone/else"]})
        with self.assertRaises(s.ApiError):
            s.post_github_branches({"action": "format", "repos": ["me/app"]})
        with self.assertRaises(s.ApiError):                                    # nothing of Ardvane's to undo
            s.post_github_branches({"action": "undo", "repos": ["me/app"]})

    def test_protect_and_undo_through_the_api(self):
        s, calls = self.server, []

        class Fake:
            gh = "gh"

            def get(self, path, limit=0):
                return {"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"}}.get(path, [])

            def send(self, method, path, body=None):
                calls.append((method, path))
                return {"id": 7} if method == "POST" else {}
        s._gh_login = lambda: "me"
        real = self.gp.client_for_changes
        self.gp.client_for_changes = lambda: Fake()
        try:
            out = s.post_github_branches({"action": "protect", "all": True})
            self.assertEqual(out["results"][0]["status"], "protected")
            self.assertEqual((out["exposed"], [r["repo"] for r in out["protected"]]), ([], ["me/app"]))
            out = s.post_github_branches({"action": "undo", "repos": ["ME/APP"]})
            self.assertEqual(out["results"][0]["status"], "removed")
        finally:
            self.gp.client_for_changes = real
        self.assertEqual(calls, [("POST", "/repos/me/app/rulesets"), ("DELETE", "/repos/me/app/rulesets/7")])

    def test_the_report_needs_a_valid_repository_and_an_issue_needs_the_name_typed(self):
        s = self.server
        with self.assertRaises(s.ApiError):
            s.post_github_report({"repo": "not a repo"})
        with self.assertRaises(s.ApiError):
            s.post_github_issue({"confirm": "me/app"})                          # no report prepared
        s.App.rjob = type("J", (), {"finished": 1, "result": {"clean": False, "repo": "me/app", "report": "x"}})()
        s._gh_login = lambda: "me"
        try:
            with self.assertRaises(s.ApiError):
                s.post_github_issue({"confirm": "me/other"})
        finally:
            s.App.rjob = None

    def test_the_sandbox_only_opens_a_real_repository_or_folder(self):
        s = self.server
        for bad in ("", "x; rm -rf ~", "--privileged", "/no/such/folder"):
            with self.assertRaises(s.ApiError, msg=bad):
                s.post_sandbox({"target": bad})
        from backend import tools
        kind, spec, argv = tools.sandbox_command("owner/name")
        self.assertEqual((kind, spec, argv[-2:]), ("github", "owner/name", ["sandbox", "owner/name"]))
        self.assertIn("ready", s.get_sandbox({}))
        real = tools.sandbox_runtime
        try:                                                                     # nothing installed: no terminal, links to install
            tools.sandbox_runtime = lambda fresh=False: (None, False, "needs Docker or Podman")
            out = s.post_sandbox({"target": "owner/name"})
            self.assertEqual((out["launched"], out["needs"]), (False, "install"))
            self.assertTrue(any("docker.com" in l[1] for l in out["links"]))
            opened = []
            real_open = tools.open_in_terminal
            tools.open_in_terminal = lambda argv: opened.append(argv) or True
            tools.sandbox_runtime = lambda fresh=False: ("docker", False, "not running")     # installed, stopped: the terminal starts it
            self.assertTrue(s.post_sandbox({"target": "owner/name"})["launched"])
            self.assertEqual(opened[0][-2:], ["sandbox", "owner/name"])
            tools.open_in_terminal = real_open
        finally:
            tools.sandbox_runtime = real

    def test_secrets_listing(self):
        res = self.server.get_secrets({})
        self.assertIn("items", res)
        self.assertEqual(res["checked"], len(kit.module("credaudit").CHECKS))


class Server(unittest.TestCase):
    """The HTTP layer: every security check from backend/server.py, exercised over a real socket."""

    @classmethod
    def setUpClass(cls):
        App.token = "test-key-" + "x" * 30
        App.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        App.port = App.httpd.server_address[1]
        threading.Thread(target=App.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        App.httpd.shutdown()

    def req(self, method, path, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", App.port, timeout=30)
        h = {"Host": f"127.0.0.1:{App.port}"}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data, r

    def key(self, extra=None):
        h = {"X-Guard-Key": App.token}
        h.update(extra or {})
        return h

    def test_static_files_and_headers(self):
        status, body, r = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<script type=\"module\"", body)
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(self.req("GET", "/js/main.js")[0], 200)
        # the bundled fonts load: served as font/woff2 and allowed by the policy (nothing comes from the internet)
        self.assertIn("font-src 'self'", r.getheader("Content-Security-Policy"))
        for font in ("geist", "geist-mono", "newsreader-italic"):
            status, body, fr = self.req("GET", f"/fonts/{font}.woff2")
            self.assertEqual((status, fr.getheader("Content-Type")), (200, "font/woff2"), font)
            self.assertEqual(body[:4], b"wOF2", font)
        self.assertEqual(self.req("GET", "/icon.svg")[0], 200)

    def test_static_traversal_and_hidden_files_refused(self):
        for p in ("/../backend/server.py", "/js/../../backend/server.py", "/js/%2e%2e/%2e%2e/backend/cli.py", "/.hidden.js", "/js/x.py"):
            self.assertEqual(self.req("GET", p)[0], 404, p)

    def test_api_requires_the_key(self):
        self.assertEqual(self.req("GET", "/api/ping")[0], 403)
        self.assertEqual(self.req("GET", "/api/ping", {"X-Guard-Key": "wrong"})[0], 403)
        self.assertEqual(self.req("GET", "/api/ping", self.key())[0], 200)

    def test_dns_rebinding_and_cross_site_requests_refused(self):
        self.assertEqual(self.req("GET", "/api/ping", self.key({"Host": "evil.example:80"}))[0], 421)
        self.assertEqual(self.req("GET", "/api/ping", self.key({"Origin": "https://evil.example"}))[0], 403)
        self.assertEqual(self.req("POST", "/api/ping", self.key({"Content-Type": "application/x-www-form-urlencoded"}), "a=b")[0], 415)
        self.assertEqual(self.req("POST", "/api/ping", self.key({"Content-Type": "text/plain"}), "{}")[0], 415)
        self.assertEqual(self.req("OPTIONS", "/api/scan")[0], 405)

    def test_input_validation(self):
        j = self.key({"Content-Type": "application/json"})
        self.assertEqual(self.req("POST", "/api/reveal", j, json.dumps({"path": "/etc/hosts"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/routine", j, json.dumps({"on": True, "time": "9:00; rm -rf ~"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/settings", j, json.dumps({"github_user": "a/b"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/settings", j, json.dumps({"github_repos": ["https://evil.example/a/b"]}))[0], 400)
        self.assertEqual(self.req("POST", "/api/settings", j, json.dumps({"github_repos": "o/a"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/protect", j, json.dumps({"action": "format-disk"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/dismiss", j, json.dumps({"key": "../../x"}))[0], 400)
        self.assertEqual(self.req("POST", "/api/scan", j, json.dumps({"folders": ["/not/a/folder"]}))[0], 400)
        self.assertEqual(self.req("POST", "/api/settings", j, json.dumps({"folders": {"add": "/not/a/folder"}}))[0], 400)
        self.assertEqual(self.req("POST", "/api/settings", j, json.dumps({"folders": {"rename": "x"}}))[0], 400)
        if os.path.exists(updates.STATE):
            os.remove(updates.STATE)
        self.assertEqual(self.req("POST", "/api/update/apply", j, "{}")[0], 409)       # nothing to update to
        self.assertEqual(self.req("POST", "/api/ping", j, "x" * 70000)[0], 413)
        self.assertEqual(self.req("POST", "/api/ping", j, "[1,2]")[0], 400)
        self.assertEqual(self.req("GET", "/api/doc?path=../README.md", self.key())[0], 404)

    def test_state(self):
        status, body, _ = self.req("GET", "/api/state", self.key())
        self.assertEqual(status, 200)
        d = json.loads(body)
        self.assertEqual(d["app"], config.APP_NAME)
        self.assertIn("routine", d["protection"])
        self.assertEqual(d["settings"]["default_folders"], config.DEFAULT_FOLDERS)

class ZeroThirteen(unittest.TestCase):
    """0.13: the recovery checklist can be opened by hand, `ardvane doctor`, and tags through the API."""

    def setUp(self):
        from backend import server
        self.server = server
        self.tasks = server.tasks
        self.real_tasks = self.tasks.TASKS
        self.tasks.TASKS = os.path.join(tempfile.mkdtemp(dir=SANDBOX), "tasks.json")
        self.addCleanup(setattr, self.tasks, "TASKS", self.real_tasks)

    def test_the_recovery_checklist_can_be_opened_without_a_scan_finding(self):
        before = [t for t in self.server.task_list()["tasks"] if t["group"] == "incident"]
        self.assertEqual(before, [], "nothing found: no checklist")
        after = [t for t in self.server.post_incident({})["tasks"] if t["group"] == "incident"]
        self.assertEqual(len(after), len(self.tasks.INCIDENT))
        self.assertTrue(after and all(t["status"] == "open" for t in after))
        self.assertEqual(after[0]["id"], "incident-0-isolate", "isolate first, then stop")
        self.assertEqual(after[1]["id"], "incident-1-stop")
        again = [t for t in self.server.post_incident({})["tasks"] if t["group"] == "incident"]
        self.assertEqual([t["id"] for t in again], [t["id"] for t in after], "pressing it twice doesn't duplicate or reset")

    def test_progress_on_an_open_checklist_survives_pressing_the_button_again(self):
        self.server.post_incident({})
        self.tasks.set_step("incident-1-stop", 0, True)
        view = next(t for t in self.server.post_incident({})["tasks"] if t["id"] == "incident-1-stop")
        self.assertTrue(view["steps"][0]["done"])

    def test_the_route_exists_and_needs_the_same_guards_as_every_other(self):
        self.assertIn("/api/incident", self.server.POST_ROUTES)

    def test_doctor_reports_without_names_or_secrets(self):
        import io, contextlib
        from backend import doctor
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(doctor.main([]), 0)
        text = out.getvalue()
        for section in ("Ardvane", "Protection", "Tools", "Sandbox"):
            self.assertIn(section, text)
        self.assertIn("safe to paste into a bug report", text)
        self.assertNotIn(os.path.expanduser("~"), text, "no home path, so no user name")
        rows = doctor.gather()
        self.assertTrue(all(len(r) == 4 and r[3] in ("ok", "warn", "info") for r in rows))

    def test_tags_are_passed_on_only_for_protect(self):
        s = self.server
        gp = kit.module("github_protect")
        seen = []
        real = (gp.run, s._gh_login, gp.exposed, gp.protected)
        gp.run = lambda action, repos, dry_run=False, tags=False: seen.append((action, tags)) or []
        s._gh_login = lambda: "me"
        gp.exposed = lambda: [{"repo": "me/app"}]
        gp.protected = lambda: {"me/app": {"id": 1}}
        try:
            s.post_github_branches({"action": "protect", "repos": ["me/app"], "tags": True})
            s.post_github_branches({"action": "protect", "repos": ["me/app"]})
            s.post_github_branches({"action": "undo", "repos": ["me/app"], "tags": True})
        finally:
            gp.run, s._gh_login, gp.exposed, gp.protected = real
        self.assertEqual(seen, [("protect", True), ("protect", False), ("undo", False)])


class Honesty(unittest.TestCase):
    """What Ardvane says about itself must match what it does: privacy, the change log, doctor, the git advice."""

    ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def read(self, *parts):
        with open(os.path.join(self.ROOT, *parts), encoding="utf-8") as f:
            return f.read()

    def test_the_old_absolute_privacy_claims_are_gone(self):
        for rel in (("app", "ui", "index.html"), ("app", "ui", "js", "pages", "overview.js"), ("docs", "dashboard.md"), ("README.md",)):
            text = self.read(*rel).lower()
            for phrase in ("nothing leaves this computer", "talks to nothing else"):
                self.assertNotIn(phrase, text, f"{rel[-1]} still says: {phrase}")

    def test_every_host_the_code_contacts_is_named_in_the_privacy_card(self):
        import re
        card = self.read("app", "ui", "js", "pages", "settings.js").lower()
        card = card[card.index("function privacy()"):card.index("function about()")]
        exempt = {"127.0.0.1", "localhost", "registry.yarnpkg.com"}        # ours, and a name only compared against (never contacted)
        seen = {}
        for folder in ("scanner", os.path.join("app", "backend")):
            for name in sorted(os.listdir(os.path.join(self.ROOT, folder))):
                if not name.endswith(".py"):
                    continue
                text = self.read(folder, name)
                if "urlopen" not in text and "urllib.request" not in text:
                    continue
                for host in re.findall(r"https?://([A-Za-z0-9.-]+)", text):
                    if "." in host and host.lower() not in exempt:
                        seen.setdefault(".".join(host.lower().split(".")[-2:]), name)
        self.assertTrue(seen, "found no hosts: the check itself is broken")
        for domain, where in seen.items():
            self.assertIn(domain, card, f"{where} contacts {domain}, but Settings > Privacy does not mention it")

    def test_doctor_shows_no_path_outside_the_home_folder(self):
        from backend import doctor
        home = os.path.expanduser("~")
        self.assertEqual(doctor.anonymous(os.path.join(home, ".config", "git", "hooks")), os.path.join("~", ".config", "git", "hooks"))
        self.assertEqual(doctor.anonymous(home), "~")
        for other in (os.path.join(os.sep, "Users", "somebody", "hooks"), os.path.join(os.path.dirname(home), "somebody-else", "hooks")):
            shown = doctor.anonymous(other)
            self.assertNotIn("somebody", shown)
            self.assertEqual(shown, "a folder outside your home folder")

    def test_an_old_git_gets_its_own_todo_task(self):
        from backend import tasks_catalog
        hc = kit.module("hostcheck")
        for vendor in (False, True):
            rule = tasks_catalog.rule_for("warn", hc.git_advice((2, 54, 0), vendor))
            self.assertEqual(rule["title"], "Update git")
            self.assertTrue(any("git-scm.com" in step[1] for step in rule["steps"]))

    def test_the_git_advice_does_not_call_dropping_submodules_a_fix(self):
        advice = kit.module("hostcheck").git_advice((2, 54, 0), False)
        self.assertIn("plain clone", advice)
        self.assertNotIn("don't clone with --recurse-submodules", advice)

    def test_dashboard_changes_are_in_the_change_log(self):
        from backend import server
        kitlib = kit.module("kitlib")
        if os.path.exists(kitlib.CHANGES):
            os.remove(kitlib.CHANGES)
        real = (server.actions.installer, server.actions.set_routine, server.launcher.install, server.launcher.remove)
        server.actions.installer = lambda action: (0, "")
        server.actions.set_routine = lambda on, at="09:00": (0, "")
        server.launcher.install = lambda: (0, "")
        server.launcher.remove = lambda: (0, "")
        self.addCleanup(lambda: (setattr(server.actions, "installer", real[0]), setattr(server.actions, "set_routine", real[1]),
                                 setattr(server.launcher, "install", real[2]), setattr(server.launcher, "remove", real[3])))
        server.post_protect({"action": "install"})
        server.post_protect({"action": "uninstall"})
        server.post_routine({"on": True, "time": "08:30"})
        server.post_launcher({"action": "install"})
        mode = next(m for m in settings.AUTOFIX_MODES if m != settings.load()["autofix"])
        server.post_settings({"autofix": mode})
        server.post_settings({"folders": {"add": SANDBOX}})                 # not one of the logged switches
        actions = [c["action"] for c in kitlib.read_changes()]
        for want in ("Protection: turned on", "Protection: turned off", "Daily check: turned on at 08:30", "App icon: added", "Settings changed"):
            self.assertIn(want, actions)
        self.assertEqual(actions.count("Settings changed"), 1, "only a real change to a logged switch is recorded")
        detail = next(c["detail"] for c in kitlib.read_changes() if c["action"] == "Settings changed")
        self.assertIn("autofix", detail)

    def test_a_failed_change_is_not_logged_as_done(self):
        from backend import server
        kitlib = kit.module("kitlib")
        if os.path.exists(kitlib.CHANGES):
            os.remove(kitlib.CHANGES)
        real = server.actions.installer
        server.actions.installer = lambda action: (1, "failed")
        self.addCleanup(setattr, server.actions, "installer", real)
        server.post_protect({"action": "install"})
        self.assertEqual(kitlib.read_changes(), [])


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(SANDBOX, ignore_errors=True)
