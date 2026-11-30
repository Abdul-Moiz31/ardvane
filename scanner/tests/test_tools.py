"""Offline tests for the four 0.12 tools: github_protect, report_owner, sandbox, credaudit.  Run:  python3 scanner/tests/test_tools.py"""
import importlib.util
import io
import json
import os
import contextlib
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "..")
sys.path.insert(0, SCANNER)
SANDBOX_HOME = tempfile.mkdtemp(prefix="tools-home-")
os.environ["HOME"] = os.environ["USERPROFILE"] = SANDBOX_HOME


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCANNER, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gp = load("github_protect")
gc = gp.gc                      # the very module github_protect uses, so patching its paths works
ro = load("report_owner")
sb = load("sandbox")
ca = load("credaudit")
import kitlib as kl             # the module the tools import: patching its paths works for all of them
act = load("activity")


class FakeClient:
    """Answers GET from a dict and records every change; a missing path is a 404."""
    gh = "gh"
    truncated = []

    def __init__(self, answers, fail_on=None):
        self.answers, self.sent, self.fail_on = answers, [], fail_on

    def get(self, path, limit=0):
        if path not in self.answers:
            raise RuntimeError("HTTP 404: Not Found")
        return self.answers[path]

    def send(self, method, path, body=None):
        self.sent.append((method, path, body))
        if self.fail_on and self.fail_on in path:
            raise RuntimeError("Upgrade to GitHub Pro or make this repository public to enable this feature.")
        return {"id": 4242} if method == "POST" else {}


class ProtectBranches(unittest.TestCase):
    def setUp(self):
        self.files = (gp.RULESETS_FILE, gc.AUDIT_FILE)
        folder = tempfile.mkdtemp()
        gp.RULESETS_FILE, gc.AUDIT_FILE = os.path.join(folder, "rulesets.json"), os.path.join(folder, "audit.json")
        with open(gc.AUDIT_FILE, "w") as f:
            json.dump({"time": time.time(), "findings": [], "admin": 2, "notes": ["2 of 2 repositories you administer let a stolen token force-push the default branch"],
                       "exposed": [{"repo": "me/app", "branch": "main", "private": False}, {"repo": "me/api", "branch": "main", "private": True}]}, f)

    def tearDown(self):
        gp.RULESETS_FILE, gc.AUDIT_FILE = self.files

    def answers(self, admin=True, rules=()):
        return {"/repos/me/app": {"permissions": {"admin": admin}, "default_branch": "main"},
                "/repos/me/app/rules/branches/main": list(rules)}

    def test_the_ruleset_blocks_force_pushes_and_deletion_for_everyone(self):
        body = gp.ruleset_body()
        self.assertEqual([r["type"] for r in body["rules"]], ["non_fast_forward", "deletion"])
        self.assertEqual(body["bypass_actors"], [])
        self.assertEqual(body["enforcement"], "active")
        self.assertEqual(body["conditions"]["ref_name"]["include"], ["~DEFAULT_BRANCH"])

    def test_protecting_adds_one_ruleset_remembers_it_and_updates_the_open_list(self):
        c = FakeClient(self.answers())
        r = gp.protect_one(c, "me/app")
        self.assertEqual(r["status"], "protected")
        self.assertEqual([(m, p) for m, p, _ in c.sent], [("POST", "/repos/me/app/rulesets")])
        self.assertEqual(gp.protected()["me/app"]["id"], 4242)
        self.assertEqual([x["repo"] for x in gp.exposed()], ["me/api"])
        notes = json.load(open(gc.AUDIT_FILE))["notes"]
        self.assertTrue(any("1 of 2" in n and "me/api" in n for n in notes), notes)

    def test_undo_deletes_exactly_the_ruleset_ardvane_added(self):
        gp.protect_one(FakeClient(self.answers()), "me/app")
        c = FakeClient({})
        self.assertEqual(gp.undo_one(c, "me/app")["status"], "removed")
        self.assertEqual(c.sent, [("DELETE", "/repos/me/app/rulesets/4242", None)])
        self.assertEqual(gp.protected(), {})
        self.assertEqual(gp.undo_one(c, "me/app")["status"], "failed", "nothing left to undo")

    def test_it_never_changes_a_repository_you_dont_administer_or_that_is_already_protected(self):
        c = FakeClient(self.answers(admin=False))
        self.assertEqual(gp.protect_one(c, "me/app")["status"], "failed")
        c = FakeClient(self.answers(rules=[{"type": "non_fast_forward"}]))
        self.assertEqual(gp.protect_one(c, "me/app")["status"], "already")
        self.assertEqual(c.sent, [])

    def test_a_dry_run_changes_nothing_and_a_refusal_from_github_is_explained(self):
        c = FakeClient(self.answers())
        self.assertEqual(gp.protect_one(c, "me/app", dry_run=True)["status"], "dry-run")
        self.assertEqual(c.sent, [])
        r = gp.protect_one(FakeClient(self.answers(), fail_on="rulesets"), "me/app")
        self.assertEqual(r["status"], "failed")
        self.assertIn("paid GitHub plan", r["message"])
        self.assertEqual(gp.protected(), {}, "a failed attempt is not remembered")

    def test_bad_names_are_refused(self):
        with self.assertRaises(ValueError):
            gp.protect_one(FakeClient({}), "not a repo")


class Report(unittest.TestCase):
    FINDINGS = [["DANGER", "talent/test (main, shared with you)", ".vscode/tasks.json - runs a command when the folder opens"],
                ["DANGER", "talent/test (dev, shared with you)", ".vscode/tasks.json - runs a command when the folder opens"],
                ["WARNING", "talent/test (main, shared with you)", "package.json - install script"],
                ["DANGER", "talent/test (main, shared with you)", ".vscode/tasks.json - runs a command when the folder opens"]]

    def test_findings_are_grouped_per_file_and_reason_with_the_worst_first(self):
        rows = ro.group(self.FINDINGS)
        self.assertEqual(len(rows), 3, "the repeated finding is listed once")
        self.assertEqual([r[1] for r in rows], ["DANGER", "DANGER", "WARNING"])

    def test_the_report_says_what_where_and_what_to_do_and_names_nothing_of_this_computer(self):
        text = ro.build_report("talent/test", self.FINDINGS, public=False)
        for needle in ("# Malware found in talent/test", ".vscode/tasks.json", "What to do, in this order", "Block force pushes", "rewritten"):
            self.assertIn(needle, text)
        self.assertNotIn(SANDBOX_HOME, text)
        self.assertNotIn("public, so anyone", text)
        self.assertIn("public, so anyone", ro.build_report("talent/test", self.FINDINGS, public=True))

    def test_table_cells_cannot_break_out_of_the_table(self):
        text = ro.build_report("a/b", [["DANGER", "a/b (main)", "x|y.js - bad | worse\nnext line"]])
        row = [l for l in text.splitlines() if "x\\|y.js" in l][0]
        self.assertEqual(row.count("|") - row.count("\\|"), 4)


class Sandbox(unittest.TestCase):
    def test_targets_are_a_github_repo_or_an_existing_folder_only(self):
        self.assertEqual(sb.parse_target("owner/name"), ("github", "owner/name"))
        self.assertEqual(sb.parse_target("https://github.com/owner/name/tree/main"), ("github", "owner/name"))
        self.assertEqual(sb.parse_target(SANDBOX_HOME)[0], "folder")
        for bad in ("", "x y", "owner/name; rm -rf /", "--privileged", "./does-not-exist", "$(whoami)/x"):
            with self.assertRaises(ValueError, msg=bad):
                sb.parse_target(bad)

    def flat(self, steps):
        return [" ".join(argv) for _, argv in steps]

    def test_the_container_gets_nothing_of_this_computer(self):
        steps = sb.commands("docker", "github", "owner/name", "ardvane-sandbox-t", network=True)
        run = steps[0][1]
        text = " ".join(run)
        for forbidden in ("-v ", "--volume", "--mount", "--privileged", "docker.sock", "--env", " -e ", "--env-file", "--network host", "--pid ", "--pid=", "--device"):
            self.assertNotIn(forbidden, text)
        for required in ("--cap-drop ALL", "no-new-privileges", "--memory", "--pids-limit", "--rm"):
            self.assertIn(required, text)

    def test_the_target_is_an_argument_never_part_of_a_shell_string(self):
        steps = sb.commands("docker", "github", "owner/name", "n")
        clone = steps[1][1]
        self.assertEqual(clone[-1], "https://github.com/owner/name.git")
        self.assertNotIn("owner/name", clone[clone.index("-c") + 1], "the script only refers to $1")
        self.assertIn("core.hooksPath=/dev/null", clone[clone.index("-c") + 1])

    def test_a_folder_is_copied_in_and_no_network_is_possible_for_it(self):
        steps = sb.commands("podman", "folder", SANDBOX_HOME, "n", network=False)
        self.assertEqual(steps[0][1][steps[0][1].index("--network") + 1], "none")
        self.assertEqual(steps[1][1][:2], ["podman", "cp"])
        self.assertIn("chown", steps[2][1], "the copy is made writable for the container")
        self.assertEqual(steps[0][1].count("--cap-add"), 2, "only the two capabilities that let it own the copy")
        self.assertEqual(steps[-1][1][:3], ["podman", "rm", "-f"], "the container is always deleted last")

    def test_image_names_are_validated_and_dry_run_shows_everything(self):
        with self.assertRaises(ValueError):
            sb.commands("docker", "github", "a/b", "n", image="x --privileged")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(sb.open_sandbox("owner/name", dry_run=True), 0)
        self.assertIn("docker rm -f", out.getvalue())
        with self.assertRaises(ValueError):
            sb.open_sandbox("owner/name", network=False, dry_run=True)


class SandboxEngine(unittest.TestCase):
    """Docker installed but not running is started for you; nothing installed says where to get it."""

    def test_which_engine_command_is_used_on_each_system(self):
        mac = lambda p: p == "/Applications/OrbStack.app"
        self.assertEqual(sb.start_command("docker", "darwin", lambda p: p == "/Applications/Docker.app"), ["open", "-a", "Docker"])
        self.assertEqual(sb.start_command("docker", "darwin", mac), ["open", "-a", "OrbStack"])
        self.assertEqual(sb.start_command("podman", "darwin"), ["podman", "machine", "start"])
        self.assertIsNone(sb.start_command("docker", "linux"), "starting a service needs admin rights: not done for you")

    def test_a_stopped_engine_is_started_and_waited_for(self):
        real = (sb.runtime, sb.start_command, sb.subprocess.Popen, sb.time.sleep)
        started, answers, said = [], iter([("docker", False, "x"), ("docker", False, "x"), ("docker", True, "")]), []
        sb.start_command = lambda exe, *a, **k: ["open", "-a", "Docker"]
        sb.subprocess.Popen = lambda cmd, **k: started.append(cmd)
        sb.time.sleep = lambda s: None
        sb.runtime = lambda: next(answers)
        try:
            ready, why = sb.start_engine("docker", emit=said.append)
        finally:
            sb.runtime, sb.start_command, sb.subprocess.Popen, sb.time.sleep = real
        self.assertEqual((ready, why), (True, ""))
        self.assertEqual(started, [["open", "-a", "Docker"]])
        self.assertTrue(any("Starting" in m for m in said) and any("ready" in m for m in said))

    def test_an_engine_that_never_comes_up_is_reported_not_waited_for_forever(self):
        real = (sb.runtime, sb.start_command, sb.subprocess.Popen, sb.time.sleep)
        sb.start_command = lambda exe, *a, **k: ["open", "-a", "Docker"]
        sb.subprocess.Popen = lambda cmd, **k: None
        sb.time.sleep = lambda s: None
        sb.runtime = lambda: ("docker", False, "x")
        try:
            ready, why = sb.start_engine("docker", wait=0, emit=lambda m: None)
        finally:
            sb.runtime, sb.start_command, sb.subprocess.Popen, sb.time.sleep = real
        self.assertFalse(ready)
        self.assertIn("did not become ready", why)

    def test_nothing_installed_says_where_to_get_it_and_opens_nothing(self):
        real = sb.runtime
        sb.runtime = lambda: (None, False, sb.INSTALL_HELP)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                self.assertEqual(sb.open_sandbox("owner/name"), 3)
        finally:
            sb.runtime = real
        self.assertIn("docker.com", err.getvalue())
        self.assertIn("podman.io", err.getvalue())


class Credentials(unittest.TestCase):
    def home(self, files):
        home = tempfile.mkdtemp(prefix="creds-")
        for rel, text in files.items():
            path = os.path.join(home, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        return home

    def test_an_empty_home_has_nothing(self):
        self.assertEqual(ca.audit(self.home({}))["items"], [])

    def test_aws_keys_are_found_and_the_secret_is_never_in_the_result(self):
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        home = self.home({".aws/credentials": f"[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = {secret}\n"})
        res = ca.audit(home)
        self.assertEqual([i["id"] for i in res["items"]], ["aws"])
        blob = json.dumps(res)
        self.assertNotIn(secret, blob)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob, "only the last 4 characters of the key ID are shown")
        self.assertIn("ending MPLE", blob)
        self.assertIn("aws configure sso", blob)

    def test_aws_with_sso_set_up_tells_you_the_keys_can_go(self):
        home = self.home({".aws/credentials": "[old]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = x\n",
                          ".aws/config": "[sso-session s]\nsso_start_url = https://x.awsapps.com/start\n"})
        item = ca.audit(home)["items"][0]
        self.assertIn("SSO is already set up", item["summary"])
        self.assertFalse(any("configure sso" in s for s in item["steps"]))

    def test_each_kind_is_recognised_and_safe_setups_are_not(self):
        home = self.home({
            ".npmrc": "//registry.npmjs.org/:_authToken=npm_abcdef\n",
            ".docker/config.json": json.dumps({"auths": {"ghcr.io": {"auth": "dTpw"}}}),
            ".git-credentials": "https://user:tok@github.com\n",
            ".netrc": "machine example.com login a password b\n",
            ".pypirc": "[pypi]\nusername = __token__\npassword = pypi-AgEI\n",
        })
        self.assertEqual(sorted(i["id"] for i in ca.audit(home)["items"]), ["docker", "git-credentials", "netrc", "npm", "pypi"])
        safe = self.home({".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n# _authToken=old\n",
                          ".docker/config.json": json.dumps({"credsStore": "osxkeychain", "auths": {"ghcr.io": {}}}),
                          ".aws/credentials": "[default]\n; nothing\n"})
        self.assertEqual(ca.audit(safe)["items"], [])

    def test_old_files_are_marked_old(self):
        home = self.home({".npmrc": "//registry.npmjs.org/:_authToken=npm_abcdef\n"})
        path = os.path.join(home, ".npmrc")
        old = time.time() - 200 * 86400
        os.utime(path, (old, old))
        item = ca.audit(home)["items"][0]
        self.assertTrue(item["old"])
        self.assertGreaterEqual(item["age_days"], 199)

    def test_a_broken_file_does_not_hide_the_others(self):
        home = self.home({".docker/config.json": "{ not json", ".npmrc": "//r/:_authToken=abc123\n"})
        self.assertEqual([i["id"] for i in ca.audit(home)["items"]], ["npm"])


class TagsAndWatch(unittest.TestCase):
    """Tag protection, and the warning when a ruleset Ardvane added disappears."""

    def setUp(self):
        self.files = (gp.RULESETS_FILE, gc.AUDIT_FILE)
        folder = tempfile.mkdtemp()
        gp.RULESETS_FILE, gc.AUDIT_FILE = os.path.join(folder, "rulesets.json"), os.path.join(folder, "audit.json")
        with open(gc.AUDIT_FILE, "w") as f:
            json.dump({"time": time.time(), "findings": [], "admin": 1, "notes": [], "exposed": [{"repo": "me/app", "branch": "main", "private": False}]}, f)
        self.base = {"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"}, "/repos/me/app/rules/branches/main": []}

    def tearDown(self):
        gp.RULESETS_FILE, gc.AUDIT_FILE = self.files

    def test_the_tag_ruleset_blocks_rewriting_and_deleting_every_tag_for_everyone(self):
        body = gp.tag_ruleset_body()
        self.assertEqual(body["target"], "tag")
        self.assertEqual(body["conditions"]["ref_name"]["include"], ["~ALL"])
        self.assertEqual([r["type"] for r in body["rules"]], ["non_fast_forward", "deletion"])
        self.assertEqual(body["bypass_actors"], [])
        self.assertNotEqual(body["name"], gp.ruleset_body()["name"])

    def test_tags_are_only_protected_when_asked_for(self):
        c = FakeClient(self.base)
        gp.protect_one(c, "me/app")
        self.assertEqual(len(c.sent), 1, "branch ruleset only")
        self.assertNotIn("tags_id", gp.protected()["me/app"])

    def test_with_tags_two_rulesets_are_added_and_both_remembered_and_both_undone(self):
        c = FakeClient(self.base)
        r = gp.protect_one(c, "me/app", tags=True)
        self.assertEqual(r["status"], "protected")
        self.assertEqual([x[2]["target"] for x in c.sent], ["branch", "tag"])
        self.assertTrue(gp.protected()["me/app"]["tags_id"])
        c2 = FakeClient({})
        self.assertEqual(gp.undo_one(c2, "me/app")["status"], "removed")
        self.assertEqual([x[0] for x in c2.sent], ["DELETE", "DELETE"])

    def test_tags_can_be_added_to_a_repository_whose_branch_was_already_protected(self):
        c = FakeClient(dict(self.base, **{"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]}))
        r = gp.protect_one(c, "me/app", tags=True)
        self.assertEqual(r["status"], "protected")
        self.assertEqual([x[2]["target"] for x in c.sent], ["tag"], "the branch needed nothing; the tags did")
        self.assertIn("already blocked", r["message"])
        self.assertIn("tags can no longer be rewritten", r["message"])
        self.assertTrue(gp.protected()["me/app"].get("tags_id"))
        self.assertEqual([x["repo"] for x in gp.exposed()], ["me/app"], "a tags-only entry doesn't hide a repository whose branch is still open")

    def test_asking_twice_does_not_add_the_tag_ruleset_twice(self):
        gp.protect_one(FakeClient(self.base), "me/app", tags=True)
        c = FakeClient(dict(self.base, **{"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]}))
        r = gp.protect_one(c, "me/app", tags=True)
        self.assertEqual(c.sent, [])
        self.assertIn("already", r["message"])

    def test_dry_run_with_tags_sends_nothing(self):
        c = FakeClient(self.base)
        r = gp.protect_one(c, "me/app", dry_run=True, tags=True)
        self.assertEqual((r["status"], c.sent), ("dry-run", []))
        self.assertIn("tags", r["message"])

    def test_watch_notices_a_removed_or_switched_off_ruleset_and_ignores_what_it_cannot_see(self):
        gp.protect_one(FakeClient(self.base), "me/app", tags=True)
        ok = {"/repos/me/app/rulesets/4242": {"enforcement": "active"}}
        self.assertEqual(gp.watch(FakeClient(ok)), [], "both are active")
        gone = gp.watch(FakeClient({}))
        self.assertEqual(sorted(w["what"] for w in gone), ["force-push", "tag"])
        self.assertTrue(all(w["problem"] == "was removed" for w in gone))
        off = gp.watch(FakeClient({"/repos/me/app/rulesets/4242": {"enforcement": "disabled"}}))
        self.assertEqual(off[0]["problem"], "was switched off")

        class Broken(FakeClient):
            def get(self, path, limit=0):
                raise RuntimeError("GitHub did not answer within 3 minutes")
        self.assertEqual(gp.watch(Broken({})), [], "no answer is not bad news")

    def test_undo_says_only_what_was_actually_undone(self):
        gp.protect_one(FakeClient(dict(self.base, **{"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]})), "me/app", tags=True)
        msg = gp.undo_one(FakeClient({}), "me/app")["message"]
        self.assertIn("tags can be rewritten", msg)
        self.assertNotIn("force pushes", msg, "the branch was protected by someone else's rule, not Ardvane's")
        gp.protect_one(FakeClient(self.base), "me/app")
        self.assertIn("force pushes to the default branch", gp.undo_one(FakeClient({}), "me/app")["message"])

    def test_the_tag_warning_suggests_the_tag_command(self):
        gp.protect_one(FakeClient(dict(self.base, **{"/repos/me/app/rules/branches/main": [{"type": "non_fast_forward"}]})), "me/app", tags=True)
        self.assertIn("branches protect me/app --tags`", gp.watch_findings(FakeClient({}))[0][2])

    def test_watch_findings_say_what_to_do_and_come_up_in_the_audit(self):
        gp.protect_one(FakeClient(self.base), "me/app")
        findings = gp.watch_findings(FakeClient({}))
        self.assertEqual(findings[0][:2], ["WARNING", "me/app"])
        self.assertIn("treat your GitHub token as stolen", findings[0][2])
        self.assertIn("ardvane branches undo me/app", findings[0][2])
        self.assertEqual(gp.watch_findings(FakeClient({"/repos/me/app/rulesets/4242": {"enforcement": "active"}})), [])


class SandboxHardening(unittest.TestCase):
    def test_the_default_image_is_pinned_to_a_digest_and_accepted_by_the_name_check(self):
        self.assertRegex(sb.DEFAULT_IMAGE, r"^node:22-bookworm@sha256:[a-f0-9]{64}$")
        sb.commands("docker", "folder", SANDBOX_HOME, "n", image=sb.DEFAULT_IMAGE)
        for bad in ("node@sha256:abc", "node:22@sha256:" + "g" * 64, "node@sha256:" + "a" * 63, "x --privileged@sha256:" + "a" * 64):
            with self.assertRaises(ValueError, msg=bad):
                sb.commands("docker", "folder", SANDBOX_HOME, "n", image=bad)

    def test_a_pinned_image_is_found_when_only_its_tag_was_pulled_before(self):
        calls = []

        def runner(argv, **kw):
            calls.append(argv)

            class R:
                returncode, stdout = (0, '["node@sha256:' + "a" * 64 + '"]') if "--format" in argv else (1, "")
            return R()
        self.assertTrue(sb.image_present("docker", "node:22-bookworm@sha256:" + "a" * 64, runner))
        self.assertFalse(sb.image_present("docker", "node:22-bookworm@sha256:" + "b" * 64, runner), "a different digest is a different image")
        self.assertFalse(sb.image_present("docker", "node:22-bookworm", runner))

    def test_remote_engines_are_recognised(self):
        for local in ("", "unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine", "ssh://core@127.0.0.1:2222/run/user/501/podman.sock",
                      "tcp://localhost:2375", "tcp://[::1]:2375", "tcp://127.0.0.1:2375"):
            self.assertTrue(sb.endpoint_is_local(local), local)
        for remote in ("tcp://10.0.0.5:2375", "ssh://me@build.example.com", "tcp://docker.internal:2376", "ssh://root@127.0.0.1.evil.example"):
            self.assertFalse(sb.endpoint_is_local(remote), remote)

    def test_the_engine_address_comes_from_the_environment_first(self):
        self.assertEqual(sb.engine_endpoint("docker", {"DOCKER_HOST": "tcp://10.0.0.5:2375"}), "tcp://10.0.0.5:2375")
        self.assertEqual(sb.engine_endpoint("podman", {"CONTAINER_HOST": "ssh://x@h"}), "ssh://x@h")

        def runner(argv, **kw):
            class R:
                returncode, stdout = 0, "unix:///x.sock\n"
            return R()
        self.assertEqual(sb.engine_endpoint("docker", {}, runner), "unix:///x.sock")

    def test_not_enough_disk_stops_a_download_but_a_roomy_disk_does_not(self):
        usage = lambda gb: (lambda path: type("U", (), {"free": gb * 1e9})())
        self.assertIn("only 2.0 GB is free", sb.disk_problem("docker", True, usage(2), "darwin"))
        self.assertEqual(sb.disk_problem("docker", True, usage(20), "darwin"), "")
        self.assertEqual(sb.disk_problem("docker", False, usage(2), "darwin"), "", "no download: 1 GB is enough")
        self.assertIn("1 GB", sb.disk_problem("docker", False, usage(0.2), "darwin"))

    def test_a_folder_is_never_sent_to_another_computers_docker(self):
        real = (sb.runtime, sb.engine_endpoint)
        sb.runtime, sb.engine_endpoint = (lambda: ("docker", True, "")), (lambda exe, *a, **k: "tcp://10.0.0.5:2375")
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code = sb.open_sandbox(SANDBOX_HOME)
        finally:
            sb.runtime, sb.engine_endpoint = real
        self.assertEqual(code, 3)
        self.assertIn("another computer (10.0.0.5:2375)", err.getvalue())
        self.assertIn("would send it there", err.getvalue())


class ChangeLog(unittest.TestCase):
    def setUp(self):
        self.real = kl.CHANGES
        kl.CHANGES = os.path.join(tempfile.mkdtemp(), "changes.jsonl")
        self.addCleanup(setattr, kl, "CHANGES", self.real)

    def test_changes_are_appended_and_read_back_in_order(self):
        kl.log_change("GitHub: added ruleset", "me/app", "force pushes blocked")
        kl.log_change("Sandbox: opened", "me/other")
        rows = kl.read_changes()
        self.assertEqual([r["action"] for r in rows], ["GitHub: added ruleset", "Sandbox: opened"])
        self.assertEqual(kl.read_changes(1)[0]["target"], "me/other")

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_the_log_is_private_to_the_user(self):
        kl.log_change("x")
        self.assertEqual(os.stat(kl.CHANGES).st_mode & 0o077, 0)

    def test_credentials_never_reach_the_log(self):
        kl.log_change("GitHub: pushed", "https://user:hunter2secret@github.com/me/app.git", "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789 password=hunter2secret")
        text = open(kl.CHANGES).read()
        self.assertNotIn("hunter2secret", text)
        self.assertNotIn("ghp_abc", text)

    def test_a_damaged_line_is_skipped_and_an_unwritable_log_never_raises(self):
        with open(kl.CHANGES, "w") as f:
            f.write("not json\n{\"time\": 1, \"action\": \"ok\"}\n[1]\n")
        self.assertEqual([r["action"] for r in kl.read_changes()], ["ok"])
        kl.CHANGES = os.path.join(kl.CHANGES, "inside-a-file", "x.jsonl")     # a path that can't be created
        kl.log_change("never raises")

    def test_protecting_logs_the_change_and_activity_merges_it_with_the_fixes(self):
        files = (gp.RULESETS_FILE, gc.AUDIT_FILE)
        folder = tempfile.mkdtemp()
        gp.RULESETS_FILE, gc.AUDIT_FILE = os.path.join(folder, "r.json"), os.path.join(folder, "a.json")
        try:
            gp.protect_one(FakeClient({"/repos/me/app": {"permissions": {"admin": True}, "default_branch": "main"}, "/repos/me/app/rules/branches/main": []}), "me/app", tags=True)
            gp.undo_one(FakeClient({}), "me/app")
        finally:
            gp.RULESETS_FILE, gc.AUDIT_FILE = files
        fixes = os.path.join(folder, "fixes.json")
        with open(fixes, "w") as f:
            json.dump([{"time": time.time() - 100, "title": "Quarantine a file", "how": "auto", "ok": True, "target": "~/x"}], f)
        rows = act.entries(fixes_file=fixes)
        self.assertEqual([r["action"] for r in rows], ["Fix (auto): Quarantine a file", "GitHub: added ruleset and tag ruleset", "GitHub: removed ruleset"])
        self.assertEqual(act.entries(1, fixes_file=fixes)[0]["action"], "GitHub: removed ruleset")

    def test_opening_a_sandbox_is_logged(self):
        real = (sb.runtime, sb.engine_endpoint, sb.image_present, sb.precheck, sb.subprocess.call)
        sb.runtime, sb.engine_endpoint, sb.image_present = (lambda: ("docker", True, "")), (lambda *a, **k: ""), (lambda *a, **k: True)
        sb.precheck, sb.subprocess.call = (lambda *a: (True, "")), (lambda *a, **k: 0)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                sb.open_sandbox(SANDBOX_HOME)
        finally:
            sb.runtime, sb.engine_endpoint, sb.image_present, sb.precheck, sb.subprocess.call = real
        row = kl.read_changes()[-1]
        self.assertEqual(row["action"], "Sandbox: opened")
        self.assertNotIn("sha256", row["detail"], "the digest is noise in the log")


if __name__ == "__main__":
    unittest.main(verbosity=1)
