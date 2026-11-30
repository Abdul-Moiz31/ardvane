"""Offline tests: the GitHub audit never shows green for a check that did not run, and attacker-written text can't
reach the public issue.  Run:  python3 scanner/tests/test_github_honesty.py"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "..")
sys.path.insert(0, SCANNER)
os.environ["HOME"] = os.environ["USERPROFILE"] = tempfile.mkdtemp(prefix="honesty-home-")


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCANNER, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gp = load("github_protect")
gc = gp.gc
ro = load("report_owner")
import kitlib as kl  # noqa: E402

REPOS = [{"full_name": "me/app", "default_branch": "main", "permissions": {"admin": True}}]


class Fake:
    gh = "gh"
    truncated = []

    def __init__(self, answers=None, errors=None):
        self.answers, self.errors, self.sent, self.calls = answers or {}, errors or {}, [], []

    def get(self, path, limit=0):
        self.calls.append(path)
        if path in self.errors:
            err = self.errors[path]
            raise (err if isinstance(err, Exception) else RuntimeError(err))
        if path not in self.answers:
            raise RuntimeError("HTTP 404: Not Found")
        return self.answers[path]

    def send(self, method, path, body=None):
        self.sent.append((method, path, body))
        return {"id": 77, "html_url": "https://github.com/me/app/issues/1"} if method == "POST" else {}


def put(data):
    kl.write_json(gc.AUDIT_FILE, data)


def audit(client, login="me", repos=REPOS, force=False):
    result = {"findings": [], "notes": []}
    gc.audit_account(client, repos, result, force=force, login=login)
    return result


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        self.saved = (gc.AUDIT_FILE, gp.RULESETS_FILE, ro.ISSUES_FILE, kl.CHANGES)
        gc.AUDIT_FILE, gp.RULESETS_FILE = os.path.join(folder, "audit.json"), os.path.join(folder, "rulesets.json")
        ro.ISSUES_FILE, kl.CHANGES = os.path.join(folder, "issues.json"), os.path.join(folder, "changes.jsonl")
        self.addCleanup(lambda: setattr(gc, "AUDIT_FILE", self.saved[0]) or setattr(gp, "RULESETS_FILE", self.saved[1])
                        or setattr(ro, "ISSUES_FILE", self.saved[2]) or setattr(kl, "CHANGES", self.saved[3]))


class UnreadableIsNotProtected(Base):
    def test_unreadable_rules_are_not_checked_and_never_counted_as_protected(self):
        for why, err in (("refused", "HTTP 403: Resource not accessible"), ("network", "no connection to GitHub (timed out)"),
                         ("rate", gc.RateLimited("limit"))):
            os.path.exists(gc.AUDIT_FILE) and os.remove(gc.AUDIT_FILE)
            res = audit(Fake(errors={"/repos/me/app/rules/branches/main": err}))
            self.assertEqual([u["repo"] for u in res["unchecked"]], ["me/app"], why)
            self.assertEqual(res["exposed"], [], "unknown is not 'open' either")
            self.assertTrue(any("NOT checked" in n and "me/app" in n for n in res["notes"]), res["notes"])
            self.assertEqual(gp.audit_state("me")["state"], "partial", "never 'clean' when something was not read")

    def test_a_readable_unprotected_branch_is_open_and_a_readable_protected_one_is_clean(self):
        res = audit(Fake({"/repos/me/app/rules/branches/main": []}))     # protection endpoint: 404 = no classic protection
        self.assertEqual([e["repo"] for e in res["exposed"]], ["me/app"])
        self.assertEqual(res["unchecked"], [])
        os.remove(gc.AUDIT_FILE)
        res = audit(Fake({"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]}))
        self.assertEqual((res["exposed"], res["unchecked"]), ([], []))
        self.assertEqual(gp.audit_state("me")["state"], "clean")

    def test_unreadable_classic_protection_is_not_checked_not_open_and_not_protected(self):
        res = audit(Fake({"/repos/me/app/rules/branches/main": []},
                         {"/repos/me/app/branches/main/protection": "HTTP 403: Forbidden"}))
        self.assertEqual(res["exposed"], [])
        self.assertEqual(len(res["unchecked"]), 1)

    def test_a_missing_ssh_key_scope_is_a_visible_note(self):
        res = audit(Fake({"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]}))      # /user/keys: 404
        self.assertTrue(any("SSH keys on your account were not checked (needs the read:public_key permission" in n for n in res["notes"]), res["notes"])

    def test_ssh_keys_rate_limit_and_network_errors_are_notes_too(self):
        base = {"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]}
        res = audit(Fake(base, {"/user/keys": gc.RateLimited("limit")}))
        self.assertTrue(any("SSH keys on your account were not checked" in n and "limit" in n for n in res["notes"]), res["notes"])
        os.remove(gc.AUDIT_FILE)
        res = audit(Fake(base, {"/user/keys": "no connection to GitHub (x)"}))
        self.assertTrue(any("SSH keys on your account were not checked" in n and "no answer" in n for n in res["notes"]), res["notes"])

    def test_readable_keys_leave_no_note(self):
        res = audit(Fake({"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}], "/user/keys": []}))
        self.assertFalse(any("SSH keys" in n for n in res["notes"]))


class CacheIsPerAccount(Base):
    ANSWERS = {"/repos/me/app/rules/branches/main": []}

    def test_another_account_does_not_get_the_previous_ones_result(self):
        audit(Fake(self.ANSWERS), login="alice")
        other = Fake({"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]})
        res = audit(other, login="bob")
        self.assertTrue(other.calls, "bob is audited afresh")
        self.assertEqual(res["exposed"], [])
        self.assertEqual(gp.audit_state("alice")["state"], "none", "the file now holds bob's audit")
        self.assertTrue(gp.audit_state("alice")["other_account"])

    def test_the_same_account_reuses_the_result_and_says_how_old_it_is(self):
        audit(Fake(self.ANSWERS), login="Alice")
        again = Fake()
        res = audit(again, login="alice")
        self.assertEqual(again.calls, [])
        self.assertTrue(any("checked just now" in n for n in res["notes"]), res["notes"])
        data = kl.read_json(gc.AUDIT_FILE, {})
        data["time"] = time.time() - 5 * 3600
        put(data)
        self.assertTrue(any("checked 5 hours ago" in n for n in audit(Fake(), login="alice")["notes"]))


class ProtectList(Base):
    def run_list(self):
        out = io.StringIO()
        gc_login, gc.gh_login = gc.gh_login, lambda: None
        try:
            with contextlib.redirect_stdout(out):
                gp.main(["list"])
        finally:
            gc.gh_login = gc_login
        return out.getvalue()

    def write(self, **kw):
        put(dict({"time": time.time(), "login": "me", "findings": [], "notes": [], "exposed": [], "admin": 3}, **kw))

    def test_never_audited_says_so_instead_of_claiming_nothing_is_open(self):
        text = self.run_list()
        self.assertIn("No GitHub audit has run yet", text)
        self.assertNotIn("found no repository open", text)

    def test_an_audit_that_found_nothing_says_so(self):
        self.write()
        text = self.run_list()
        self.assertIn("found no repository open to force pushes", text)
        self.assertIn("checked just now", text)

    def test_an_audit_that_could_not_read_some_repositories_lists_them(self):
        self.write(unchecked=[{"repo": "me/x", "reason": "GitHub refused"}, {"repo": "me/y", "reason": "no answer from GitHub"}])
        text = self.run_list()
        self.assertIn("could NOT read the protection of 2 repositories", text)
        self.assertIn("me/x", text)
        self.assertNotIn("found no repository open", text)

    def test_open_repositories_are_listed(self):
        self.write(exposed=[{"repo": "me/app", "branch": "main", "private": False}])
        self.assertIn("open        me/app", self.run_list())


class LogWording(Base):
    def actions(self):
        return [r["action"] for r in kl.read_changes()]

    def test_tags_only_after_an_already_protected_branch_says_tag_ruleset_only(self):
        client = Fake({"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"},
                       "/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]})
        res = gp.protect_one(client, "me/app", tags=True)
        self.assertEqual(res["status"], "protected")
        self.assertEqual(self.actions(), ["GitHub: added tag ruleset"])

    def test_branch_only_and_both_are_worded_as_what_was_added(self):
        info = {"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"}, "/repos/me/app/rules/branches/main": []}
        gp.protect_one(Fake(info), "me/app")
        os.remove(gp.RULESETS_FILE)
        gp.protect_one(Fake(info), "me/app", tags=True)
        self.assertEqual(self.actions(), ["GitHub: added ruleset", "GitHub: added ruleset and tag ruleset"])

    def test_nothing_added_logs_nothing(self):
        client = Fake({"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"},
                       "/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]})
        self.assertEqual(gp.protect_one(client, "me/app")["status"], "already")
        self.assertEqual(self.actions(), [])


HOSTILE = ["x`](http://evil)`", "@someone", "<img src=x onerror=1>", "a``b`", "`", "``", "owner/repo#12", "[a](javascript:alert(1))",
           "evil‮gpj.exe", "zero​width", "line\nbreak\r\n| col | col |", "a" * 5000, "back\\slash\\|", "![x](http://e/i.png)"]


class HostileReport(Base):
    def test_every_hostile_string_ends_up_inside_one_code_span_on_one_line(self):
        import re
        for text in HOSTILE:
            c = ro.cell(text)
            self.assertNotIn("\n", c)
            self.assertLessEqual(len(c), ro.CELL_MAX + 12, text[:20])
            m = re.match(r"^(`+) ?(.*?) ?\1$", c)
            self.assertIsNotNone(m, c)
            fence = m.group(1)
            self.assertNotIn(fence, m.group(2), "no backtick run inside is as long as the fence")
            self.assertFalse(re.search(r"(?<!\\)\|", m.group(2)), "a pipe would end the table cell")
            self.assertFalse(any(ord(ch) < 32 or ch in "‮​" for ch in c))

    def test_the_whole_report_keeps_hostile_text_inside_code_spans(self):
        findings = [["DANGER", "a/b (%s)" % text[:40].replace("\n", " "), "%s - %s" % (text, text)] for text in HOSTILE]
        report = ro.build_report("a/b", findings)
        table = [l for l in report.splitlines() if l.startswith("| ") and "---" not in l][1:]
        self.assertEqual(len(table), len({(f[1], f[2]) for f in findings}) if len(table) < ro.MAX_ROWS else ro.MAX_ROWS)
        for line in table:
            self.assertEqual(len(line.replace("\\|", "").split(" | ")) , 3, "still three columns: " + line[:60])
            outside = __import__("re").sub(r"(`+).*?\1", "", line)       # whatever is not in a code span
            for bad in ("@", "#", "<", "](", "http"):
                self.assertNotIn(bad, outside, line[:80])
        self.assertLess(len(report), 60000)

    def test_a_long_name_is_cut(self):
        self.assertLessEqual(len(ro.cell("a" * 5000)), ro.CELL_MAX + 2)
        self.assertTrue(ro.cell("a" * 5000).rstrip("`").endswith("…"))

    def test_empty_becomes_a_dash(self):
        self.assertEqual(ro.cell("​"), "-")


class IssueOnce(Base):
    def test_a_second_issue_for_the_same_repository_is_refused_with_the_first_address(self):
        client = Fake()
        url = ro.open_issue("Me/App", "report", client=client)
        self.assertEqual(url, "https://github.com/me/app/issues/1")
        with self.assertRaises(ro.AlreadyOpened) as ctx:
            ro.open_issue("me/app", "report", client=client)
        self.assertEqual(ctx.exception.url, url)
        self.assertIn(url, str(ctx.exception))
        self.assertEqual(len(client.sent), 1, "nothing was sent the second time")
        self.assertEqual(ro.issue_opened("ME/app"), url)
        self.assertEqual(oct(os.stat(ro.ISSUES_FILE).st_mode & 0o777), oct(0o600) if os.name != "nt" else oct(os.stat(ro.ISSUES_FILE).st_mode & 0o777))

    def test_force_opens_another_and_other_repositories_are_unaffected(self):
        client = Fake()
        ro.open_issue("me/app", "r", client=client)
        ro.open_issue("me/app", "r", force=True, client=client)
        ro.open_issue("me/other", "r", client=client)
        self.assertEqual(len(client.sent), 3)

    def test_a_failed_send_is_not_remembered(self):
        class Broken(Fake):
            def send(self, *a, **k):
                raise RuntimeError("HTTP 410: Issues are disabled")
        with self.assertRaises(RuntimeError):
            ro.open_issue("me/app", "r", client=Broken())
        self.assertEqual(ro.issue_opened("me/app"), "")

    def test_the_cli_refuses_a_second_issue_unless_forced(self):
        ro.open_issue("me/app", "r", client=Fake())
        data = {"repo": "me/app", "public": True, "findings": [1], "clean": False, "branches": 1, "report": "r", "link": "", "can_issue": True}
        real_make, real_open = ro.make, ro.open_issue
        ro.make = lambda repo: data
        calls = []
        ro.open_issue = lambda repo, report, force=False: calls.append(force) or "https://github.com/me/app/issues/2"
        try:
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(ro.main(["me/app", "--issue"]), 3)
            self.assertIn("issues/1", err.getvalue())
            self.assertEqual(calls, [])
            real_input = __builtins__["input"] if isinstance(__builtins__, dict) else __builtins__.input
            import builtins
            builtins.input = lambda prompt="": "me/app"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(ro.main(["me/app", "--issue", "--force"]), 0)
            finally:
                builtins.input = real_input
            self.assertEqual(calls, [True])
        finally:
            ro.make, ro.open_issue = real_make, real_open


class DashboardRoutes(Base):
    """The dashboard routes (app/backend/server.py) against a fake GitHub client."""

    def setUp(self):
        super().setUp()
        sys.path.insert(0, os.path.join(HERE, "..", "..", "app"))
        sys.path.insert(0, os.path.join(HERE, "..", "..", "app", "backend"))
        try:
            from backend import server
        except ImportError:
            import server
        self.server = server
        self.kit = server.kit
        self.kit._modules.update({"report_owner": ro, "github_protect": gp, "github_check": gc})
        self.addCleanup(lambda: [self.kit._modules.pop(k, None) for k in ("report_owner", "github_protect", "github_check")])

    def test_the_second_issue_request_returns_the_first_url(self):
        S = self.server
        fake = Fake()
        real_login, real_client, real_gh = S._gh_login, gc.Client, gc.gh_login
        S._gh_login = lambda: "me"
        gc.Client = lambda use_gh=True: fake
        gc.gh_login = lambda: "me"
        S.App.rjob = type("J", (), {"result": {"repo": "me/app", "report": "r", "clean": False}})()
        try:
            first = S.post_github_issue({"confirm": "me/app"})
            second = S.post_github_issue({"confirm": "me/app"})
        finally:
            S._gh_login, gc.Client, gc.gh_login = real_login, real_client, real_gh
            S.App.rjob = None
        self.assertEqual(first["url"], second["url"])
        self.assertTrue(second["already"])
        self.assertNotIn("already", first)
        self.assertEqual(len(fake.sent), 1)

    def test_the_branches_route_reports_the_three_states(self):
        S = self.server
        real = S._gh_login
        S._gh_login = lambda: "me"
        try:
            self.assertEqual(S.get_github_branches({})["state"], "none")
            put({"time": time.time(), "login": "me", "exposed": [], "unchecked": [{"repo": "me/x", "reason": "refused"}]})
            out = S.get_github_branches({})
            self.assertEqual((out["state"], len(out["unchecked"])), ("partial", 1))
            put({"time": time.time(), "login": "me", "exposed": [], "unchecked": []})
            self.assertEqual(S.get_github_branches({})["state"], "clean")
        finally:
            S._gh_login = real


if __name__ == "__main__":
    unittest.main()
