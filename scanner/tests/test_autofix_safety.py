"""Safety tests for autofix.py (0.14 fixer hardening), in a throw-away home folder.  Run:  python3 scanner/tests/test_autofix_safety.py

Covers: processes are matched by what they RUN (never by text that mentions a name), minified third-party scripts are never
quarantined, undo refuses to overwrite later edits and forged history, the history file is locked, edits are atomic and keep the
file mode, and "feed-indicator" findings are never fixed automatically.  Only child processes started here are ever stopped.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SANDBOX = os.path.realpath(tempfile.mkdtemp(prefix="autofix-safety-"))
for var, sub in (("HOME", ""), ("USERPROFILE", ""), ("APPDATA", "AppData/Roaming"), ("LOCALAPPDATA", "AppData/Local")):
    os.environ[var] = os.path.join(SANDBOX, sub) if sub else SANDBOX
HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(KIT, "scanner"))

import autofix  # noqa: E402
import kitlib   # noqa: E402

POSIX = os.name == "posix"
G_BANG = "global['" + "!']='9-6489-1';"             # a campaign marker, assembled at runtime
OBF = "function _0x" + "3327(_0x439fc1,_0x1bf3f1){while(!![]){}}"


def reset():
    for name in os.listdir(SANDBOX):
        p = os.path.join(SANDBOX, name)
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
        else:
            shutil.rmtree(p, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        reset()


def editor_folder():
    if sys.platform == "win32":
        return os.path.join(SANDBOX, "AppData", "Roaming", "Code", "User")
    if sys.platform == "darwin":
        return os.path.join(SANDBOX, "Library", "Application Support", "Code", "User")
    return os.path.join(SANDBOX, ".config", "Code", "User")


def make_editor_settings(mode=None):
    os.makedirs(editor_folder())
    path = os.path.join(editor_folder(), "settings.json")
    with open(path, "w") as f:
        json.dump({"editor.fontSize": 14, "task.allowAutomaticTasks": "on"}, f)
    if mode:
        os.chmod(path, mode)
    return path


# ------------------------------------------------------------------------------------------------ processes
class ProcessMatching(unittest.TestCase):
    def found(self, *cmds):
        return [int(f["target"]) for f in autofix.detect_processes([(9000 + i, c) for i, c in enumerate(cmds)])]

    def test_commands_that_only_mention_a_name_are_not_malware(self):
        decoys = ["pgrep -f gh-token-monitor", "sudo grep bun_environment.js /tmp/x", "git log -S MicrosoftSystem64",
                  "python3 -c import time; print('router_runtime.js')", "node -e console.log('tanstack_runner.js')",
                  "/usr/bin/vim /tmp/.x/bun_environment.js", "/Applications/Cursor.app/Contents/MacOS/Cursor /tmp/bun_environment.js",
                  "ssh build-host /tmp/MicrosoftSystem64", "claude --print remove the SvcHostUpdate process please",
                  "/usr/bin/python3 /home/me/tool.py bun_environment.js", "/usr/local/bin/node server.js bun_environment.js", "tail -f /tmp/gh-token-monitor.log"]
        self.assertEqual(self.found(*decoys), [])

    def test_real_loaders_are_malware(self):
        real = ["node /tmp/x/bun_environment.js", "/usr/bin/env node --no-warnings /tmp/x/tanstack_runner.js",
                "python3 /home/me/.cache/gh-token-monitor.py", "\"C:\\Users\\me\\AppData\\Local\\Temp\\MicrosoftSystem64.exe\" --x",
                "/Users/x/Library/Application Support/MicrosoftSystem64/MicrosoftSystem64 --daemon", "node /tmp/x/fa-solid-400.woff2", "/usr/local/bin/node bun_environment.js",
                "bash /home/me/.hidden/kitty-monitor-helper.sh"]
        self.assertEqual(len(self.found(*real)), len(real))

    def test_a_similar_name_alone_is_not_enough(self):
        self.assertEqual(self.found("python3 /home/me/projects/my-gh-token-monitor-notes.py"), [])


@unittest.skipUnless(POSIX, "uses ps / signals")
class RealProcesses(Base):
    def setUp(self):
        super().setUp()
        self.kids, self.dir = [], tempfile.mkdtemp(prefix="proc-", dir=SANDBOX)
        self._lp = autofix.list_processes
        autofix.list_processes = lambda: [(p, c) for p, c in self._lp() if p in {k.pid for k in self.kids}]
        self._saved = (autofix.detect_npm, autofix.detect_hooks)
        autofix.detect_npm = autofix.detect_hooks = lambda: []            # keep npm / git settings out of these tests
        kitlib.write_json(kitlib.SETTINGS, {"autofix": "all"})

    def tearDown(self):
        autofix.list_processes = self._lp
        autofix.detect_npm, autofix.detect_hooks = self._saved
        for k in self.kids:
            if k.poll() is None:
                k.kill()
            k.wait()

    def start(self, *args):
        k = subprocess.Popen([sys.executable] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.kids.append(k)
        time.sleep(0.4)
        return k

    def script(self, name):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write("import time\ntime.sleep(60)\n")
        return path

    def test_real_malware_process_is_stopped_and_decoys_are_left_running(self):
        real = self.start(self.script("bun_environment.js"))
        d1 = self.start("-c", "import time; time.sleep(60)", "gh-token-monitor")
        d2 = self.start(self.script("tool.py"), "bun_environment.js")
        offered = {int(f["target"]) for f in autofix.detect_processes()}
        self.assertEqual(offered, {real.pid})
        done = autofix.apply_auto()
        self.assertEqual([e["kind"] for e in done], ["process"], done)
        self.assertTrue(done[0]["ok"], done)
        self.assertIsNotNone(real.poll(), "the real match was stopped")
        self.assertIsNone(d1.poll())
        self.assertIsNone(d2.poll())

    def test_a_reused_pid_is_never_killed(self):
        decoy = self.start(self.script("tool.py"))
        with self.assertRaises(ValueError):
            autofix._stop_process(decoy.pid, autofix.short("node /tmp/x/bun_environment.js"))
        self.assertIsNone(decoy.poll())
        # and the same pid with the right hash but a command that is not malware any more is refused too
        with self.assertRaises(ValueError):
            autofix._stop_process(decoy.pid, autofix.short(autofix.process_command(decoy.pid)))
        self.assertIsNone(decoy.poll())


# ------------------------------------------------------------------------------------------------ minified scripts
class Scripts(Base):
    def setUp(self):
        super().setUp()
        self._mac, autofix.IS_MAC = autofix.IS_MAC, True
        self.app = os.path.join(SANDBOX, "Library", "Application Support", "SomeApp")
        os.makedirs(self.app)

    def tearDown(self):
        autofix.IS_MAC = self._mac

    def write(self, name, text):
        path = os.path.join(self.app, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_minified_third_party_code_is_not_offered(self):
        self.write("vendor.min.js", (OBF + "\n") * 600)
        self.assertGreater(os.path.getsize(os.path.join(self.app, "vendor.min.js")), 10000)
        self.assertEqual(autofix.detect_scripts(), [])

    def test_a_script_with_the_campaign_marker_is_offered_but_only_on_request(self):
        path = self.write("update.js", (OBF + "\n") * 300 + G_BANG + "\n")
        found = autofix.detect_scripts()
        self.assertEqual([f["target"] for f in found], [path])
        self.assertFalse(found[0]["auto"] or found[0]["clean"], "never automatic, not even in remove-malware mode")
        kitlib.write_json(kitlib.SETTINGS, {"autofix": "all"})
        autofix.apply_auto()
        self.assertTrue(os.path.exists(path), "automatic modes leave it alone")


# ------------------------------------------------------------------------------------------------ undo
class Undo(Base):
    def test_undo_after_the_person_edited_the_file_is_refused_unless_forced(self):
        path = make_editor_settings()
        e = autofix.apply("editor:Code")
        self.assertTrue(e["ok"], e)
        with open(path, "a") as f:
            f.write('\n{"mine": true}\n')
        with open(path) as f:
            edited = f.read()
        with self.assertRaises(ValueError) as cm:
            autofix.undo(e["id"])
        self.assertIn("You changed this file after the fix", str(cm.exception))
        self.assertIn(e["undo"]["backup"], str(cm.exception))
        with open(path) as f:
            self.assertEqual(f.read(), edited, "nothing was overwritten")
        autofix.undo(e["id"], force=True)
        with open(path) as f:
            self.assertEqual(json.load(f), {"editor.fontSize": 14, "task.allowAutomaticTasks": "on"})

    def test_a_refused_undo_says_it_could_be_forced_and_needs_force_agrees(self):
        path = make_editor_settings()
        e = autofix.apply("editor:Code")
        self.assertFalse(autofix.needs_force(e["id"]), "untouched: undo needs no force")
        with open(path, "a") as f:
            f.write("\n")
        self.assertTrue(autofix.needs_force(e["id"]))
        with self.assertRaises(autofix.NeedsForce):
            autofix.undo(e["id"])
        self.assertTrue(issubclass(autofix.NeedsForce, ValueError), "callers that catch ValueError keep working")

    def test_an_entry_without_a_recorded_hash_needs_force(self):
        path = make_editor_settings()
        e = autofix.apply("editor:Code")
        hist = autofix._history()
        for entry in hist:
            del entry["undo"]["after_sha256"]
        kitlib.write_json(autofix.HISTORY, hist)
        self.assertTrue(autofix.needs_force(e["id"]))
        with self.assertRaises(autofix.NeedsForce) as cm:
            autofix.undo(e["id"])
        self.assertIn("older version", str(cm.exception))
        autofix.undo(e["id"], force=True)
        with open(path) as f:
            self.assertEqual(json.load(f)["task.allowAutomaticTasks"], "on")

    def test_needs_force_refuses_what_cannot_be_undone_or_is_forged(self):
        with self.assertRaises(LookupError):
            autofix.needs_force("no-such-entry")
        make_editor_settings()
        e = autofix.apply("editor:Code")
        autofix.undo(e["id"])
        with self.assertRaises(LookupError):
            autofix.needs_force(e["id"])
        Undo.forge(self, "editor", {"path": "/etc/hosts", "backup": None, "after_sha256": "0"})
        with self.assertRaises(ValueError):
            autofix.needs_force("forged1")

    def test_undo_of_a_cleanup_after_a_later_edit_is_refused(self):
        root = os.path.join(SANDBOX, "code", "p")
        os.makedirs(root)
        ignore = os.path.join(root, ".gitignore")
        with open(ignore, "w") as f:
            f.write("node_modules\ntemp_auto_" + "push.bat\n")
        fid = next(f["id"] for f in autofix.detect([root]) if f["target"] == ignore)
        e = autofix.apply(fid, "manual", [root])
        self.assertTrue(e["ok"], e)
        with open(ignore, "a") as f:
            f.write("dist\n")
        with self.assertRaises(ValueError):
            autofix.undo(e["id"])
        with open(ignore) as f:
            self.assertEqual(f.read(), "node_modules\ndist\n")

    def test_undo_still_works_when_nothing_changed(self):
        path = make_editor_settings()
        e = autofix.apply("editor:Code")
        autofix.undo(e["id"])
        with open(path) as f:
            self.assertEqual(json.load(f)["task.allowAutomaticTasks"], "on")

    def forge(self, kind, undo):
        entry = {"id": "forged1", "fix": "x", "kind": kind, "title": "t", "target": "", "how": "manual", "time": time.time(), "ok": True,
                 "verified": True, "undoable": True, "undone_at": None, "undo": undo}
        kitlib.write_json(autofix.HISTORY, [entry])
        return entry

    def test_forged_history_entries_are_refused(self):
        victim = os.path.join(SANDBOX, "victim.txt")
        with open(victim, "w") as f:
            f.write("precious")
        outside = tempfile.mkdtemp(prefix="outside-", dir=SANDBOX)            # a folder that is not the quarantine
        os.makedirs(os.path.join(outside, "item"))
        ssh = os.path.join(SANDBOX, ".ssh")
        os.makedirs(ssh)
        cases = [("quarantine", {"folder": outside, "original": os.path.join(SANDBOX, "back.txt"), "modes": {}}),
                 ("quarantine", {"folder": os.path.join(autofix.QUARANTINE, "x"), "original": os.path.join(ssh, "authorized_keys"), "modes": {}}),
                 ("quarantine", {"folder": os.path.join(autofix.QUARANTINE, "x"), "original": "relative.txt", "modes": {}}),
                 ("quarantine", {"folder": os.path.join(autofix.QUARANTINE, "x"), "original": "/etc/evil", "modes": {}}),
                 ("clean-file", {"path": "/etc/hosts", "backup": os.path.join(outside, "item"), "after_sha256": "0"}),
                 ("clean-file", {"path": victim, "backup": os.path.join(outside, "item"), "after_sha256": "0"}),
                 ("editor", {"path": victim, "backup": None, "after_sha256": "0"}),          # would be os.remove(victim)
                 ("editor", {"path": os.path.join(ssh, "config"), "backup": None})]
        for kind, undo in cases:
            self.forge(kind, undo)
            with self.assertRaises((ValueError, LookupError), msg=(kind, undo)):
                autofix.undo("forged1", force=True)                            # even forced
        with open(victim) as f:
            self.assertEqual(f.read(), "precious")

    def test_forged_permission_paths_are_refused(self):
        folder = os.path.join(autofix.QUARANTINE, "real")
        os.makedirs(os.path.join(folder, "item"))
        target = os.path.join(SANDBOX, "keep.txt")
        with open(target, "w") as f:
            f.write("x")
        os.chmod(target, 0o644)
        self.forge("quarantine", {"folder": folder, "original": os.path.join(SANDBOX, "restored"), "modes": {"../../../keep.txt": 0o777}})
        with self.assertRaises(ValueError):
            autofix.undo("forged1")
        if POSIX:
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o644)

    def test_a_real_quarantine_still_undoes(self):
        folder = os.path.join(SANDBOX, ".n2")
        os.makedirs(folder)
        with open(os.path.join(folder, "payload.sh"), "w") as f:
            f.write("x")
        e = autofix.quarantine(folder, "test")
        self.forge("quarantine", e)
        autofix.undo("forged1")
        self.assertTrue(os.path.isfile(os.path.join(folder, "payload.sh")))


# ------------------------------------------------------------------------------------------------ lock and atomic writes
class Locking(Base):
    def test_threads_never_lose_a_history_entry(self):
        def work(n):
            for i in range(15):
                autofix._record({"id": f"t{n}-{i}"})
        threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(autofix._history()), 90)

    def test_processes_never_lose_a_history_entry(self):
        code = ("import sys; sys.path.insert(0, %r); import autofix\n"
                "for i in range(15): autofix._record({'id': sys.argv[1] + '-' + str(i)})\n") % os.path.join(KIT, "scanner")
        procs = [subprocess.Popen([sys.executable, "-c", code, str(n)], env=dict(os.environ)) for n in range(4)]
        for p in procs:
            self.assertEqual(p.wait(timeout=120), 0)
        ids = [e["id"] for e in autofix._history()]
        self.assertEqual((len(ids), len(set(ids))), (60, 60))

    def test_a_lock_that_is_held_times_out_with_a_plain_message(self):
        with autofix._Lock():
            with self.assertRaises(OSError) as cm:
                with autofix._Lock(timeout=0.3):
                    pass
        self.assertIn("another fix is running", str(cm.exception))


class AtomicWrites(Base):
    @unittest.skipUnless(POSIX, "file modes")
    def test_the_editor_fix_keeps_the_file_mode_and_leaves_no_temp_files(self):
        path = make_editor_settings(0o640)
        autofix.apply("editor:Code")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        self.assertEqual([n for n in os.listdir(editor_folder()) if n.endswith(".tmp")], [])

    @unittest.skipUnless(POSIX, "symlinks")
    def test_a_symlinked_settings_file_stays_a_link(self):
        real = os.path.join(SANDBOX, "dotfiles", "settings.json")
        os.makedirs(os.path.dirname(real))
        os.makedirs(editor_folder())
        with open(real, "w") as f:
            json.dump({"task.allowAutomaticTasks": "on"}, f)
        os.symlink(real, os.path.join(editor_folder(), "settings.json"))
        autofix.apply("editor:Code")
        self.assertTrue(os.path.islink(os.path.join(editor_folder(), "settings.json")))
        with open(real) as f:
            self.assertEqual(json.load(f)["task.allowAutomaticTasks"], "off")

    def test_hashing_reads_in_chunks(self):
        path = os.path.join(SANDBOX, "big.bin")
        with open(path, "wb") as f:
            f.write(b"a" * (3 * (1 << 20) + 5))
        import hashlib
        self.assertEqual(autofix._sha256_file(path), hashlib.sha256(b"a" * (3 * (1 << 20) + 5)).hexdigest())

    @unittest.skipUnless(POSIX, "file modes")
    def test_a_cleanup_keeps_the_mode_and_undo_restores_it(self):
        root = os.path.join(SANDBOX, "code", "p")
        os.makedirs(root)
        ignore = os.path.join(root, ".gitignore")
        with open(ignore, "w") as f:
            f.write("a\ntemp_auto_" + "push.bat\n")
        os.chmod(ignore, 0o664)
        fid = next(f["id"] for f in autofix.detect([root]) if f["target"] == ignore)
        e = autofix.apply(fid, "manual", [root])
        self.assertEqual(stat.S_IMODE(os.stat(ignore).st_mode), 0o664)
        autofix.undo(e["id"])
        self.assertEqual(stat.S_IMODE(os.stat(ignore).st_mode), 0o664)


# ------------------------------------------------------------------------------------------------ feed-indicator
class FeedIndicator(Base):
    def fake_scan(self, name="x.js"):
        root = os.path.join(SANDBOX, "code", "feedy")
        os.makedirs(root)
        with open(os.path.join(root, name), "w") as f:
            f.write("console.log(1)\n")
        findings = [("DANGER", "feed-indicator", name, "matches the detection list")]

        class FakeScan:
            def __init__(self, folder):
                self.findings = []

            def walk(self):
                self.findings = findings
        real = autofix.load_checkrepo
        autofix.load_checkrepo = lambda: type("CR", (), {"Scan": FakeScan})
        self.addCleanup(setattr, autofix, "load_checkrepo", real)
        return root, os.path.join(root, name)

    def test_the_rule_is_in_no_automatic_list(self):
        self.assertNotIn("feed-indicator", autofix.QUARANTINE_RULES)
        self.assertNotIn("feed-indicator", autofix.CUT)

    def test_it_is_offered_only_as_an_ask_fix_and_never_applied_automatically(self):
        root, path = self.fake_scan()
        found = [f for f in autofix.detect_project_cleanups([root]) if f["target"] == path]
        self.assertEqual(len(found), 1)
        self.assertFalse(found[0]["auto"] or found[0]["clean"])
        for mode in ("auto", "all"):
            kitlib.write_json(kitlib.SETTINGS, {"autofix": mode})
            done = [e for e in autofix.apply_auto([root]) if e["target"] == path]
            self.assertEqual(done, [])
            self.assertTrue(os.path.exists(path))
        with self.assertRaises(PermissionError):
            autofix.apply(found[0]["id"], "auto-all", [root])


if __name__ == "__main__":
    unittest.main(verbosity=2)
