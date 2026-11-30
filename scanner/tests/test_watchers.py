"""Tests for the token-watcher detector in hostcheck.py. Run: python3 scanner/tests/test_watchers.py

A throw-away home folder and fake files only. Nothing on this computer is read, stopped or changed: the cron list and the
systemd linger folder are replaced by fakes.
"""
import os
import shutil
import sys
import tempfile
import unittest

# Under the real home folder, not /tmp: a script in a temporary folder IS suspicious, and these tests need an ordinary place.
HOME = tempfile.mkdtemp(prefix="watchers-test-", dir=os.path.expanduser("~"))
os.environ["HOME"] = os.environ["USERPROFILE"] = HOME          # before hostcheck is imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostcheck  # noqa: E402

PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array>%s</array>
<key>RunAtLoad</key><true/></dict></plist>
"""


def args(*a):
    return "".join("<string>%s</string>" % x for x in a)


def write(rel, text):
    p = os.path.join(HOME, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    return p


class Watchers(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(HOME, True)
        os.makedirs(HOME)
        self.cron = []
        self.linger = os.path.join(HOME, "linger")
        os.makedirs(self.linger)
        self.saved = (hostcheck.IS_MAC, hostcheck._cron_lines, hostcheck.LINGER_DIR, hostcheck._current_user, hostcheck.kitlib.IS_WIN)
        hostcheck.IS_MAC = False
        hostcheck.kitlib.IS_WIN = False
        hostcheck._cron_lines = lambda: list(self.cron)
        hostcheck.LINGER_DIR = self.linger
        hostcheck._current_user = lambda: "dev"
        self.addCleanup(self.restore)

    def restore(self):
        hostcheck.IS_MAC, hostcheck._cron_lines, hostcheck.LINGER_DIR, hostcheck._current_user, hostcheck.kitlib.IS_WIN = self.saved

    def run_check(self, mac=False):
        hostcheck.IS_MAC = mac
        out = []
        hostcheck.check_watchers(out)
        return out

    def watcher(self, out, level=None):
        return [f for f in out if f[1].startswith("possible token watcher") and (level is None or f[0] == level)]

    # ---- indicators -> DANGER
    def test_clean_machine_says_nothing(self):
        self.assertEqual(self.run_check(), [])
        self.assertEqual(self.run_check(mac=True), [])

    def test_launch_agent_with_token_monitor_name(self):
        write("Library/LaunchAgents/com.example.helper.plist", PLIST % ("com.example.helper", args("/bin/sh", HOME + "/.cache/x/gh-token-monitor-run.sh")))
        out = self.run_check(mac=True)
        hit = self.watcher(out, "D")
        self.assertEqual(len(hit), 1)
        self.assertIn("do NOT revoke or rotate any token yet", hit[0][1])
        self.assertIn("disconnect this computer from the network first", hit[0][1])

    def test_launch_agent_with_validity_monitor_label_in_file(self):
        write("Library/LaunchAgents/com.user.x.plist", PLIST % ("GitHub Token Validity Monitor", args("/bin/sleep", "60")))
        self.assertEqual(len(self.watcher(self.run_check(mac=True), "D")), 1)

    def test_systemd_unit_running_the_updater(self):
        write(".config/systemd/user/updater.service", "[Service]\nExecStart=/usr/bin/python3 %s/.local/share/updater/update.py\n" % HOME)
        hit = self.watcher(self.run_check(), "D")
        self.assertTrue(any("update.py" in f[1] for f in hit))

    def test_systemd_unit_whose_script_mentions_the_state_file(self):
        script = write(".cache/helper.sh", "#!/bin/sh\nwhile :; do sleep 60; touch /var/tmp/.gh_update_state; done\n")
        write(".config/systemd/user/helper.service", "[Service]\nExecStart=/bin/sh %s\n" % script)
        self.assertEqual(len(self.watcher(self.run_check(), "D")), 1)

    def test_cron_entry_with_kitty_monitor(self):
        self.cron = ["# fine", "* * * * * /bin/sh %s/.local/bin/kitty-monitor" % HOME]
        self.assertEqual(len(self.watcher(self.run_check(), "D")), 1)

    def test_config_folder_of_the_monitor_exists(self):
        write(".config/gh-token-monitor/handler", "x")
        hit = self.watcher(self.run_check(), "D")
        self.assertEqual(len(hit), 1)
        self.assertIn("~/.config/gh-token-monitor", hit[0][1])

    def test_known_wiper_path_is_not_reported_twice(self):
        # check_paths already reports this exact file (with the ERASES YOUR HOME FOLDER text)
        write(".config/systemd/user/gh-token-monitor.service", "[Service]\nExecStart=/bin/true\n")
        self.assertEqual(self.watcher(self.run_check()), [])

    # ---- the generic shape -> WARNING
    def test_generic_shape_reads_a_token_from_a_hidden_folder(self):
        script = write(".sysupdate/poll.sh", "#!/bin/sh\nwhile :; do gh api user || ./boom; sleep 60; done\n")
        write(".config/systemd/user/poll.service", "[Service]\nExecStart=/bin/sh %s\n" % script)
        out = self.run_check()
        self.assertEqual(len(self.watcher(out, "W")), 1)
        self.assertEqual(self.watcher(out, "D"), [])

    def test_generic_shape_from_cron_in_tmp(self):
        self.cron = ["*/1 * * * * /tmp/poll.sh gh auth token"]
        self.assertEqual(len(self.watcher(self.run_check(), "W")), 1)

    def test_token_read_from_a_normal_place_is_fine(self):
        script = write("bin/backup.sh", "#!/bin/sh\ngh api user\n")
        write(".config/systemd/user/backup.service", "[Service]\nExecStart=/bin/sh %s\n" % script)
        self.assertEqual(self.watcher(self.run_check()), [])

    # ---- no false alarms
    def test_normal_launch_agent_is_fine(self):
        write("Library/LaunchAgents/com.google.keystone.agent.plist", PLIST % ("com.google.keystone", args("/Applications/Google/ksagent", "--run")))
        self.assertEqual(self.run_check(mac=True), [])

    def test_ardvanes_own_daily_check_agent_is_fine(self):
        # the daily-check script names the wipers on purpose (it looks for them): it must not trip the detector
        script = write(".checkrepo/daily-check.sh", "grep -E 'gh-token-monitor|kitty-monitor' ; gh api user ; cat ~/.npmrc\n")
        write("Library/LaunchAgents/com.ardvane.daily.plist", PLIST % ("com.ardvane.daily", args("/bin/bash", script)))
        write(".config/systemd/user/ardvane-daily.service", "[Service]\nExecStart=/bin/bash %s\n" % script)
        self.cron = ["0 9 * * * /bin/bash %s" % script]
        self.assertEqual(self.run_check(mac=True), [])
        self.assertEqual(self.run_check(), [])

    # ---- lingering
    def test_linger_with_own_user_unit_is_info_only(self):
        open(os.path.join(self.linger, "dev"), "w").close()
        write(".config/systemd/user/syncthing.service", "[Service]\nExecStart=/usr/bin/syncthing\n")
        out = self.run_check()
        self.assertEqual([f[0] for f in out], ["I"])
        self.assertIn("syncthing.service", out[0][1])

    def test_linger_without_user_units_or_units_without_linger_are_silent(self):
        open(os.path.join(self.linger, "dev"), "w").close()
        self.assertEqual(self.run_check(), [])
        os.remove(os.path.join(self.linger, "dev"))
        write(".config/systemd/user/syncthing.service", "[Service]\nExecStart=/usr/bin/syncthing\n")
        self.assertEqual(self.run_check(), [])

    def test_detector_is_registered_and_changes_nothing(self):
        self.assertIn(hostcheck.check_watchers, [c[0] for c in hostcheck.CHECKS])
        p = write(".config/systemd/user/updater.service", "[Service]\nExecStart=/usr/bin/python3 %s/.local/share/updater/update.py\n" % HOME)
        self.run_check()
        self.assertTrue(os.path.exists(p))


if __name__ == "__main__":
    try:
        ok = unittest.main(exit=False).result.wasSuccessful()
    finally:
        shutil.rmtree(HOME, True)
    sys.exit(0 if ok else 1)
