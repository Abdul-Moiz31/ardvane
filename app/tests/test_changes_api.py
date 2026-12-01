"""Tests for the dashboard's "What changed" and "Auto-run" endpoints, over a real socket. Run: python3 app/tests/test_changes_api.py

A throw-away home folder is set before the backend is imported, so the real ~/.checkrepo is never read or written.
"""
import http.client
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

SANDBOX = os.path.realpath(tempfile.mkdtemp(prefix="changes-api-test-"))
os.environ["HOME"] = os.environ["USERPROFILE"] = SANDBOX
os.environ["APPDATA"] = os.path.join(SANDBOX, "AppData", "Roaming")
os.environ["GIT_CONFIG_GLOBAL"] = os.path.join(SANDBOX, ".gitconfig")
os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
os.environ["ARDVANE_NO_UPDATE_CHECK"] = "1"
os.environ["ARDVANE_NO_FEED"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402
from backend.server import App, Handler  # noqa: E402


def put(rel, text):
    path = os.path.join(SANDBOX, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        App.token = "test-key-" + "x" * 30
        App.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        App.port = App.httpd.server_address[1]
        threading.Thread(target=App.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        App.httpd.shutdown()
        shutil.rmtree(SANDBOX, ignore_errors=True)

    def setUp(self):
        shutil.rmtree(os.path.join(config.DEST, "baseline"), ignore_errors=True)       # each test starts without a baseline

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", App.port, timeout=120)
        headers = {"Host": f"127.0.0.1:{App.port}", "X-Guard-Key": App.token}
        if body is not None:
            headers["Content-Type"] = "application/json"
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        c.close()
        return r.status, data

    def mine(self, data):
        return [c for c in data["changes"] if not c["path"].startswith("/")]      # the real system folders are not ours


class Baseline(Api):
    def test_the_whole_round_trip_save_see_changes_accept(self):
        put(".zshrc", "export A=1\n")
        status, data = self.call("GET", "/api/baseline")
        self.assertEqual((status, data["status"]["exists"], data["changes"]), (200, False, None))
        self.assertIn("not proven clean", data["status"]["statement"])
        status, data = self.call("POST", "/api/baseline", {"action": "update", "expect": 0})
        self.assertEqual(status, 409)                                  # nothing to update yet
        status, data = self.call("POST", "/api/baseline", {"action": "save"})
        self.assertEqual((status, data["status"]["exists"], self.mine(data)), (200, True, []))
        self.assertEqual(self.call("POST", "/api/baseline", {"action": "save"})[0], 409)   # never overwritten silently

        put(".zshrc", "export A=1\nexport B=2\n")
        status, data = self.call("GET", "/api/baseline")
        self.assertEqual([(c["change"], c["path"], c["severity"]) for c in self.mine(data)], [("changed", "~/.zshrc", "medium")])
        shown = len(data["changes"])

        for bad in (shown + 1, True, "1", None):
            self.assertEqual(self.call("POST", "/api/baseline", {"action": "update", "expect": bad})[0], 409, bad)
        self.assertEqual(self.call("GET", "/api/baseline")[1]["counts"]["medium"], data["counts"]["medium"])     # nothing was accepted
        status, data = self.call("POST", "/api/baseline", {"action": "update", "expect": shown})
        self.assertEqual((status, data["changes"]), (200, []))
        self.assertEqual(data["status"]["events"], 2)
        self.assertTrue(data["status"]["chain_ok"])

    def test_bad_actions_are_refused(self):
        self.assertEqual(self.call("POST", "/api/baseline", {"action": "delete"})[0], 400)
        self.assertEqual(self.call("POST", "/api/baseline", {})[0], 400)

    def test_the_store_lives_under_the_ardvane_folder_only(self):
        self.call("POST", "/api/baseline", {"action": "save"})
        self.assertTrue(os.path.isfile(os.path.join(config.DEST, "baseline", "baseline.json")))


class Surface(Api):
    def test_your_own_ai_tool_settings(self):
        put(".claude/settings.json", json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["-y", "server"]}}}))
        status, data = self.call("GET", "/api/surface")
        self.assertEqual(status, 200)
        self.assertEqual([(e["kind"], e["name"]) for e in data["entries"]], [("MCP server", "files")])
        self.assertTrue(data["not_covered"])

    def test_a_folder_must_be_inside_a_project_folder_from_settings(self):
        projects = os.path.join(SANDBOX, "code")
        put("code/app/package.json", json.dumps({"scripts": {"postinstall": "node setup.js"}}))
        os.makedirs(os.path.join(config.DEST), exist_ok=True)
        with open(config.PROJECTS, "w", encoding="utf-8") as f:
            f.write(projects + "\n")
        status, data = self.call("GET", "/api/surface?path=" + os.path.join(projects, "app"))
        self.assertEqual((status, [e["kind"] for e in data["entries"]]), (200, ["npm script"]))
        for outside in (SANDBOX, os.path.dirname(SANDBOX), "/", os.path.join(projects, "..", ".."), os.path.join(projects, "missing")):
            self.assertEqual(self.call("GET", "/api/surface?path=" + outside)[0], 400, outside)

    @unittest.skipUnless(os.name == "posix", "needs symlinks")
    def test_a_link_out_of_the_project_folders_is_refused(self):
        projects = os.path.join(SANDBOX, "code2")
        os.makedirs(projects)
        os.symlink(os.path.join(SANDBOX, ".claude"), os.path.join(projects, "link"))
        with open(config.PROJECTS, "w", encoding="utf-8") as f:
            f.write(projects + "\n")
        self.assertEqual(self.call("GET", "/api/surface?path=" + os.path.join(projects, "link"))[0], 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
