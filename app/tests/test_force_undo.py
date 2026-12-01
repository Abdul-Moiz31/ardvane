"""Forced undo from the dashboard: an undo that could overwrite a file is refused, and only an explicit, typed confirmation
(sent for a fix that was refused for exactly that reason) overwrites it.  Run:  python3 app/tests/test_force_undo.py

Uses a throw-away home folder and a real local server, so nothing on this computer is touched. Standard library only.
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

SANDBOX = os.path.realpath(tempfile.mkdtemp(prefix="force-undo-"))
for var, sub in (("HOME", ""), ("USERPROFILE", ""), ("APPDATA", "AppData/Roaming"), ("LOCALAPPDATA", "AppData/Local")):
    os.environ[var] = os.path.join(SANDBOX, sub) if sub else SANDBOX            # before the backend is imported
os.environ["ARDVANE_NO_UPDATE_CHECK"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import fixes, kit    # noqa: E402
from backend.server import App, Handler, FORCE_UNDO_WORD    # noqa: E402

ORIGINAL = {"editor.fontSize": 14, "task.allowAutomaticTasks": "on"}


def editor_settings_path():
    if sys.platform == "win32":
        base = os.path.join(SANDBOX, "AppData", "Roaming", "Code", "User")
    elif sys.platform == "darwin":
        base = os.path.join(SANDBOX, "Library", "Application Support", "Code", "User")
    else:
        base = os.path.join(SANDBOX, ".config", "Code", "User")
    return os.path.join(base, "settings.json")


class ForcedUndo(unittest.TestCase):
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
        for name in os.listdir(SANDBOX):
            path = os.path.join(SANDBOX, name)
            shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) else os.remove(path)
        self.path = editor_settings_path()
        os.makedirs(os.path.dirname(self.path))
        self.write(ORIGINAL)
        self.entry = fixes.apply("editor:Code")
        self.assertTrue(self.entry["ok"], self.entry)

    def write(self, value):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(value, f)

    def read(self):
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    def post(self, body):
        c = http.client.HTTPConnection("127.0.0.1", App.port, timeout=30)
        c.request("POST", "/api/fix/undo", body=json.dumps(body), headers={
            "Host": f"127.0.0.1:{App.port}", "X-Guard-Key": App.token, "Content-Type": "application/json"})
        r = c.getresponse()
        data = json.loads(r.read())
        c.close()
        return r.status, data

    def edit(self):
        edited = dict(self.read(), mine=True)
        self.write(edited)
        return edited

    def forget_hash(self):
        """Make the history entry look like one written by an older version: no record of what the file looked like."""
        af = kit.module("autofix")
        hist = af._history()
        for e in hist:
            e["undo"].pop("after_sha256", None)
        af.write_json(af.HISTORY, hist)

    def test_a_normal_undo_needs_no_force(self):
        status, data = self.post({"id": self.entry["id"]})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.read(), ORIGINAL)

    def test_an_edited_file_is_refused_with_a_flag_and_left_alone(self):
        edited = self.edit()
        status, data = self.post({"id": self.entry["id"]})
        self.assertEqual(status, 409)
        self.assertIs(data["needs_force"], True)
        self.assertIn("You changed this file", data["error"])
        self.assertEqual(self.read(), edited)

    def test_force_needs_the_typed_word_exactly(self):
        edited = self.edit()
        for body in ({"force": True}, {"force": True, "confirm": ""}, {"force": True, "confirm": "OVERWRITE"},
                     {"force": True, "confirm": "yes"}, {"force": "true", "confirm": FORCE_UNDO_WORD}, {"force": 1, "confirm": FORCE_UNDO_WORD}):
            status, data = self.post(dict(body, id=self.entry["id"]))
            self.assertIn(status, (400, 409), (body, data))
            self.assertEqual(self.read(), edited, body)

    def test_forced_undo_overwrites_an_edited_file_and_is_logged(self):
        self.edit()
        status, data = self.post({"id": self.entry["id"], "force": True, "confirm": FORCE_UNDO_WORD})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.read(), ORIGINAL)
        self.assertTrue(data["entry"]["undone_at"])
        self.assertIn("Fix undone, overwriting the file", [c["action"] for c in kit.module("kitlib").read_changes()])

    def test_an_older_entry_without_a_recorded_hash_can_be_forced(self):
        self.forget_hash()
        status, data = self.post({"id": self.entry["id"]})
        self.assertEqual(status, 409)
        self.assertIs(data["needs_force"], True)
        self.assertIn("older version", data["error"])
        status, data = self.post({"id": self.entry["id"], "force": True, "confirm": FORCE_UNDO_WORD})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.read(), ORIGINAL)

    def test_force_is_refused_when_nothing_needs_forcing(self):
        status, data = self.post({"id": self.entry["id"], "force": True, "confirm": FORCE_UNDO_WORD})
        self.assertEqual(status, 409)
        self.assertFalse(data.get("needs_force"))
        self.assertIn("nothing needs to be forced", data["error"])
        self.assertEqual(self.read()["task.allowAutomaticTasks"], "off", "the fix is still in place")

    def test_unknown_and_already_undone_entries_are_never_forced(self):
        for entry_id in ("nope", ""):
            status, data = self.post({"id": entry_id, "force": True, "confirm": FORCE_UNDO_WORD})
            self.assertEqual(status, 409, data)
            self.assertFalse(data.get("needs_force"))
        self.assertEqual(self.post({"id": self.entry["id"]})[0], 200)
        status, data = self.post({"id": self.entry["id"], "force": True, "confirm": FORCE_UNDO_WORD})
        self.assertEqual(status, 409)
        self.assertFalse(data.get("needs_force"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
