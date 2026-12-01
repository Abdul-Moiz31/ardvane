"""Offline tests for the GitHub workflow audit (scanner/workflow_audit.py and its place in github_check.audit_account).
GitHub's answers are recorded below; nothing touches the network, the real home folder or git.
Run:  python3 scanner/tests/test_github_workflows.py"""
import base64
import importlib.util
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "..")
sys.path.insert(0, SCANNER)
os.environ["HOME"] = os.environ["USERPROFILE"] = tempfile.mkdtemp(prefix="workflows-home-")
os.environ["ARDVANE_NO_FEED"] = "1"


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCANNER, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gc = load("github_check")
wa = load("workflow_audit")
sha = "0123456789abcdef0123456789abcdef01234567"
PR_TARGET = "pull_request_" + "target"      # assembled so this file never holds a literal trigger line

SAFE = f"""name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/tool@{sha}   # v1.2.3
      - run: make test
"""
RISKY_PR = f"""name: pr
on:
  {PR_TARGET}:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: echo "${{{{ github.event.pull_request.title }}}}"
"""


def rules(findings):
    return sorted(f["rule"] for f in findings)


class Rules(unittest.TestCase):
    def audit(self, text, **kw):
        return wa.audit_text(text, ".github/workflows/x.yml", **kw)

    def test_a_careful_workflow_is_clean(self):
        self.assertEqual(self.audit(SAFE), [])

    def test_pull_request_target_that_runs_the_pull_request(self):
        found = self.audit(RISKY_PR)
        self.assertEqual(rules(found), ["workflow-pr-code-with-secrets", "workflow-pull-request-target", "workflow-script-injection"])
        injection = next(f for f in found if f["rule"] == "workflow-script-injection")
        self.assertIn("github.event.pull_request.title", injection["impact"])

    def test_the_december_change_only_concerns_public_repositories(self):
        text = SAFE.replace("[push, pull_request]", f"[{PR_TARGET}]")
        self.assertEqual(rules(self.audit(text, public=True)), ["workflow-pull-request-target"])
        self.assertEqual(self.audit(text, public=False), [])
        note = wa.RULES["workflow-pull-request-target"][1]
        self.assertIn("2 December 2026", note)
        self.assertIn("by default in public repositories", note)

    def test_third_party_actions_must_be_pinned_but_github_owned_and_local_ones_may_use_tags(self):
        text = SAFE + "      - uses: ./local\n      - uses: docker://alpine:3\n      - uses: actions/setup-node@v4\n"
        self.assertEqual(self.audit(text), [])
        found = self.audit(SAFE + "      - uses: foo/bar@v1\n      - uses: foo/baz/sub@main\n")
        self.assertEqual(rules(found), ["workflow-unpinned-action"])
        self.assertIn("foo/bar@v1", found[0]["impact"])
        self.assertIn("foo/baz/sub@main", found[0]["impact"])
        self.assertIn(sha, SAFE)            # the pinned one in SAFE is not named
        self.assertNotIn("someone/tool", found[0]["impact"])

    def test_a_reusable_workflow_by_tag_and_secrets_inherit(self):
        text = SAFE.replace("    steps:", "    uses: org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n    steps:")
        self.assertEqual(rules(self.audit(text)), ["workflow-secrets-inherit", "workflow-unpinned-action"])

    def test_permissions(self):
        bare = SAFE.replace("permissions:\n  contents: read\n", "")
        self.assertEqual(rules(self.audit(bare)), ["workflow-permissions-missing"])
        self.assertIn("could not be read", self.audit(bare)[0]["impact"])
        self.assertIn("default is write", self.audit(bare, default_write=True)[0]["impact"])
        self.assertEqual(self.audit(bare, default_write=False), [], "a read-only repository default makes a missing block harmless")
        self.assertEqual(rules(self.audit(SAFE.replace("permissions:\n  contents: read", "permissions: write-all"))), ["workflow-permissions-write-all"])
        job_level = bare.replace("    runs-on: ubuntu-latest", "    permissions:\n      contents: read\n    runs-on: ubuntu-latest")
        self.assertEqual(self.audit(job_level), [])

    def test_self_hosted_runners_only_matter_in_public_repositories(self):
        for runs_on in ("self-hosted", "[self-hosted, linux]", "\n      - self-hosted\n      - linux"):
            text = SAFE.replace("runs-on: ubuntu-latest", "runs-on: " + runs_on)
            self.assertEqual(rules(self.audit(text, public=True)), ["workflow-self-hosted-public"], runs_on)
            self.assertEqual(self.audit(text, public=False), [], runs_on)

    def test_id_token_write_only_matters_when_strangers_can_start_the_workflow(self):
        publish = SAFE.replace("contents: read", "contents: read\n  id-token: write")
        self.assertEqual(self.audit(publish), [])
        risky = publish.replace("[push, pull_request]", "[issue_comment]")
        self.assertEqual(rules(self.audit(risky)), ["workflow-id-token-untrusted"])

    def test_known_malware_is_danger_and_nothing_else_is_said(self):
        text = SAFE.replace("[push, pull_request]", "[discussion]").replace("ubuntu-latest", "self-hosted") \
            + "      - run: echo ${{ github.event.discussion.body }}\n"
        found = self.audit(text)
        self.assertEqual(rules(found), ["workflow-malware"])
        self.assertEqual(found[0]["severity"], "DANGER")

    def test_every_finding_has_an_id_an_impact_and_a_fix_to_copy(self):
        for rule, (severity, impact, fix) in wa.RULES.items():
            self.assertTrue(rule.startswith("workflow-") and severity in ("DANGER", "WARNING") and fix, rule)
            self.assertTrue(impact or rule == "workflow-malware", rule)
            self.assertNotIn("\n", fix, "a fix is one line, so it fits a list row and a copy button")


class Fake:
    """GitHub's answers for a few repositories: path -> answer; an Exception (or text) as the answer is an error."""
    gh = "gh"
    truncated = []

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def get(self, path, limit=0):
        self.calls.append(path)
        answer = self.answers.get(path, RuntimeError("HTTP 404: Not Found"))
        if isinstance(answer, Exception):
            raise answer
        return answer


def listing(*names):
    return [{"name": n, "type": "file", "path": f".github/workflows/{n}"} for n in names]


def file_of(text):
    return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode(), "size": len(text)}


def repo(name, private=False):
    return {"full_name": name, "default_branch": "main", "private": private, "permissions": {"admin": True}}


def workflows_path(name, workflow=None):
    return f"/repos/{name}/contents/.github/workflows" + (f"/{workflow}" if workflow else "")


class Audit(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        saved = gc.AUDIT_FILE
        gc.AUDIT_FILE = os.path.join(folder, "audit.json")
        self.addCleanup(setattr, gc, "AUDIT_FILE", saved)

    def run_audit(self, client, repos, login="me", force=True):
        result = {"findings": [], "notes": []}
        gc.audit_account(client, repos, result, force=force, login=login)
        return result

    def test_findings_reach_the_audit_result_with_repository_file_and_fix(self):
        client = Fake({workflows_path("me/app"): listing("pr.yml", "ci.yml"),
                       workflows_path("me/app", "pr.yml"): file_of(RISKY_PR),
                       workflows_path("me/app", "ci.yml"): file_of(SAFE),
                       "/repos/me/app/actions/permissions/workflow": {"default_workflow_permissions": "read"}})
        result = self.run_audit(client, [repo("me/app")])
        wf = result["workflows"]
        self.assertEqual((wf["repos"], wf["workflows"], wf["unchecked"]), (1, 2, []))
        self.assertEqual(rules(wf["findings"]), ["workflow-pr-code-with-secrets", "workflow-pull-request-target", "workflow-script-injection"])
        one = wf["findings"][0]
        self.assertEqual((one["repo"], one["path"]), ("me/app", ".github/workflows/pr.yml"))
        shown = [f for f in result["findings"] if f[1] == "me/app" and "pr.yml" in f[2]]
        self.assertEqual(len(shown), 3)
        self.assertTrue(all(f[2].count("Fix: ") == 1 for f in shown))

    def test_a_private_repository_has_no_december_finding(self):
        client = Fake({workflows_path("me/app"): listing("pr.yml"), workflows_path("me/app", "pr.yml"): file_of(RISKY_PR)})
        found = self.run_audit(client, [repo("me/app", private=True)])["workflows"]["findings"]
        self.assertNotIn("workflow-pull-request-target", rules(found))

    def test_no_workflows_folder_is_a_complete_answer(self):
        wf = self.run_audit(Fake({}), [repo("me/app")])["workflows"]
        self.assertEqual((wf["repos"], wf["workflows"], wf["findings"], wf["unchecked"]), (1, 0, [], []))
        self.assertEqual(gc.workflow_state("me")["state"], "clean")

    def test_a_refused_listing_is_not_checked_and_never_clean(self):
        client = Fake({workflows_path("me/app"): RuntimeError("HTTP 403: Forbidden")})
        result = self.run_audit(client, [repo("me/app")])
        wf = result["workflows"]
        self.assertEqual(wf["workflows"], 0)
        self.assertEqual([(u["repo"], u["path"]) for u in wf["unchecked"]], [("me/app", ".github/workflows")])
        self.assertIn("refused", wf["unchecked"][0]["reason"])
        self.assertTrue(any("NOT fully checked" in n for n in result["notes"]), result["notes"])
        self.assertEqual(gc.workflow_state("me")["state"], "partial")

    def test_rate_limit_and_network_errors_are_not_checked_too(self):
        for error, word in ((gc.RateLimited("limit"), "hourly limit"), (RuntimeError("no connection"), "no answer")):
            client = Fake({workflows_path("me/app"): error})
            wf = self.run_audit(client, [repo("me/app")])["workflows"]
            self.assertIn(word, wf["unchecked"][0]["reason"])

    def test_one_unreadable_file_is_listed_and_the_others_are_still_audited(self):
        client = Fake({workflows_path("me/app"): listing("a.yml", "b.yml", "c.yml"),
                       workflows_path("me/app", "a.yml"): RuntimeError("HTTP 403: Forbidden"),
                       workflows_path("me/app", "b.yml"): {"encoding": "none", "content": 5},
                       workflows_path("me/app", "c.yml"): file_of(RISKY_PR)})
        wf = self.run_audit(client, [repo("me/app")])["workflows"]
        self.assertEqual(wf["workflows"], 1)
        self.assertEqual(sorted(u["path"] for u in wf["unchecked"]), [".github/workflows/a.yml", ".github/workflows/b.yml"])
        self.assertEqual(gc.workflow_state("me")["state"], "findings")

    def test_a_huge_file_is_not_read_and_a_long_list_says_how_many_were_skipped(self):
        big = file_of("x")
        big["size"] = wa.MAX_BYTES + 1
        client = Fake({workflows_path("me/app"): listing("big.yml"), workflows_path("me/app", "big.yml"): big})
        self.assertIn("larger than", self.run_audit(client, [repo("me/app")])["workflows"]["unchecked"][0]["reason"])
        names = [f"w{i:03}.yml" for i in range(wa.MAX_WORKFLOWS + 3)]
        answers = {workflows_path("me/app"): listing(*names)}
        answers.update({workflows_path("me/app", n): file_of(SAFE) for n in names})
        wf = self.run_audit(Fake(answers), [repo("me/app")])["workflows"]
        self.assertEqual(wf["workflows"], wa.MAX_WORKFLOWS)
        self.assertIn(f"only the first {wa.MAX_WORKFLOWS} of {wa.MAX_WORKFLOWS + 3}", wf["unchecked"][0]["reason"])

    def test_the_result_is_remembered_per_account(self):
        client = Fake({workflows_path("me/app"): listing("pr.yml"), workflows_path("me/app", "pr.yml"): file_of(RISKY_PR)})
        self.run_audit(client, [repo("me/app")], login="me")
        self.assertEqual(gc.workflow_state("me")["state"], "findings")
        other = gc.workflow_state("someone-else")
        self.assertEqual((other["state"], other["findings"], other["other_account"]), ("none", [], True))
        again = self.run_audit(Fake({}), [repo("me/app")], login="me", force=False)       # a day's cache: no new calls
        self.assertEqual(len(again["workflows"]["findings"]), 3)

    def test_an_audit_from_before_workflows_existed_is_not_reported_as_clean(self):
        gc.write_json(gc.AUDIT_FILE, {"time": time.time(), "login": "me", "findings": [], "notes": []})
        self.assertEqual(gc.workflow_state("me")["state"], "none")


class Dashboard(unittest.TestCase):
    def test_the_route_serves_the_last_audit_and_says_none_before_one(self):
        sys.path.insert(0, os.path.join(HERE, "..", ".."))
        from app.backend import server
        folder = tempfile.mkdtemp()
        saved = (gc.AUDIT_FILE, server._gh_login, server.kit.module)
        gc.AUDIT_FILE = os.path.join(folder, "audit.json")
        server._gh_login, server.kit.module = (lambda: "me"), (lambda name: gc)
        try:
            self.assertEqual(server.get_github_workflows({})["state"], "none")
            gc.write_json(gc.AUDIT_FILE, {"time": time.time(), "login": "me", "workflows": {
                "repos": 1, "workflows": 1, "findings": [], "unchecked": [{"repo": "me/app", "path": "x.yml", "reason": "no answer from GitHub"}]}})
            got = server.get_github_workflows({})
            self.assertEqual((got["state"], got["gh"], got["unchecked"][0]["repo"]), ("partial", True, "me/app"))
        finally:
            gc.AUDIT_FILE, server._gh_login, server.kit.module = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)
