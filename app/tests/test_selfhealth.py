"""Tests for the dashboard's self-health block (is the daily check still running?).
Run:  python3 app/tests/test_selfhealth.py

Uses a throw-away home folder and a stand-in detection feed, so nothing on this computer is touched.
"""
import json
import os
import sys
import tempfile
import time
import types
import unittest

SANDBOX = tempfile.mkdtemp(prefix="selfhealth-test-")
os.environ["HOME"] = os.environ["USERPROFILE"] = SANDBOX          # must be set before the backend is imported
os.environ["ARDVANE_NO_UPDATE_CHECK"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import status                                         # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0                                              # a fixed "now", so no test depends on the clock
ON = {"available": True, "on": True, "time": "09:00"}
OFF = {"available": True, "on": False, "time": None}
NO_SCHEDULER = {"available": False, "on": False, "time": None}


def fake_feed(published=None, **extra):
    """A stand-in for scanner/feed.py: `published` is the date the cached list says, or None for no list."""
    mod = types.SimpleNamespace(cached=lambda: None if published is None else {"sequence": 5, "published": published})
    for name, fn in extra.items():
        setattr(mod, name, fn)
    return mod


class Health(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(SANDBOX, "daily-status.json")
        self.addCleanup(lambda: os.path.exists(self.path) and os.remove(self.path))
        status.DAILY_STATUS = self.path
        self.feed = fake_feed(time.strftime("%Y-%m-%d", time.gmtime(NOW - 3 * DAY)))
        self._module = status.kit.module
        status.kit.module = lambda name: self.feed
        self.addCleanup(setattr, status.kit, "module", self._module)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(text)

    def status_file(self, days_ago=0.0, **fields):
        data = {"time": NOW - days_ago * DAY, "verdict": "clean", "hostcheck_ok": True, "feed_ok": True}
        data.update(fields)
        self.write(json.dumps(data))

    def health(self, rt=ON):
        return status.health(now=NOW, rt=rt)

    def test_a_recent_good_run_has_no_problems(self):
        self.status_file(days_ago=0.2)
        h = self.health()
        self.assertEqual(h["problems"], [])
        self.assertEqual((h["days_since"], h["hostcheck_ok"], h["last_verdict"]), (0, True, "clean"))
        self.assertAlmostEqual(h["last_run"], NOW - 0.2 * DAY)
        self.assertTrue(h["routine_on"])

    def test_missing_file_is_not_an_alarm_and_says_nothing_is_known(self):
        h = self.health()
        self.assertIsNone(h["last_run"])
        self.assertIsNone(h["days_since"])
        self.assertIsNone(h["hostcheck_ok"])
        self.assertEqual(h["problems"], [])            # older installs never wrote the file: don't cry wolf

    def test_old_run_with_the_routine_on_is_a_problem(self):
        self.status_file(days_ago=5)
        h = self.health()
        self.assertEqual(h["days_since"], 5)
        self.assertEqual(h["problems"], ["daily_stale"])

    def test_two_days_is_still_fine_three_is_not(self):
        self.status_file(days_ago=2.5)
        self.assertEqual(self.health()["problems"], [])
        self.status_file(days_ago=3.1)
        self.assertEqual(self.health()["problems"], ["daily_stale"])

    def test_old_run_is_not_a_problem_when_the_daily_check_is_off_or_unavailable(self):
        self.status_file(days_ago=30)
        self.assertEqual(self.health(OFF)["problems"], [])
        h = self.health(NO_SCHEDULER)
        self.assertEqual(h["problems"], [])
        self.assertFalse(h["routine_available"])

    def test_corrupt_files_are_treated_as_missing(self):
        for text in ("", "{not json", "[]", "null", '{"time": "yesterday"}', '{"time": true}', '{"time": -5}', '{"verdict": "clean"}',
                     "\x00\x00\x00", '{"time": 1e999}'):
            self.write(text)
            h = self.health()
            self.assertIsNone(h["last_run"], text)
            self.assertEqual(h["problems"], [], text)

    def test_a_file_that_is_not_utf8_is_treated_as_missing(self):
        with open(self.path, "wb") as f:
            f.write(b"\xff\xfe\x00{")
        self.assertIsNone(self.health()["last_run"])

    def test_odd_field_values_are_ignored_not_trusted(self):
        self.status_file(hostcheck_ok="yes", feed_ok=1, verdict="x" * 500)
        h = self.health()
        self.assertIsNone(h["hostcheck_ok"])
        self.assertEqual(h["problems"], [])
        self.assertLessEqual(len(h["last_verdict"]), 20)

    def test_a_run_dated_in_the_future_counts_as_today(self):
        self.status_file(days_ago=-4)
        self.assertEqual(self.health()["days_since"], 0)

    def test_hostcheck_that_did_not_run_is_a_problem_even_for_a_fresh_run(self):
        self.status_file(days_ago=0.1, hostcheck_ok=False)
        h = self.health()
        self.assertEqual(h["problems"], ["hostcheck_failed"])
        self.assertFalse(h["hostcheck_ok"])

    def test_hostcheck_failure_is_reported_even_when_the_routine_is_off(self):
        self.status_file(days_ago=0.1, hostcheck_ok=False)
        self.assertEqual(self.health(NO_SCHEDULER)["problems"], ["hostcheck_failed"])

    def test_old_detection_list_is_a_problem(self):
        self.feed = fake_feed(time.strftime("%Y-%m-%d", time.gmtime(NOW - 20 * DAY)))
        self.status_file(days_ago=0.1)
        h = self.health()
        self.assertEqual(h["problems"], ["feed_old"])
        self.assertEqual(h["feed"]["age_days"], 20)
        self.assertTrue(h["feed"]["known"])

    def test_detection_list_just_inside_the_limit_is_fine(self):
        self.feed = fake_feed(time.strftime("%Y-%m-%d", time.gmtime(NOW - 14 * DAY)))
        self.assertEqual(self.health()["problems"], [])

    def test_no_detection_list_or_an_unreadable_date_is_not_called_old(self):
        self.feed = fake_feed(None)
        h = self.health()
        self.assertEqual((h["feed"]["known"], h["feed"]["age_days"], h["problems"]), (False, None, []))
        self.feed = fake_feed("sometime last spring")
        h = self.health()
        self.assertTrue(h["feed"]["known"])
        self.assertIsNone(h["feed"]["age_days"])
        self.assertEqual(h["problems"], [])

    def test_the_feed_helpers_are_used_when_they_exist(self):
        self.feed = fake_feed("2020-01-01", age_days=lambda: 3, status_line=lambda: "Detection list: 3 days old")
        h = self.health()
        self.assertEqual(h["feed"]["age_days"], 3)
        self.assertEqual(h["feed"]["line"], "Detection list: 3 days old")
        self.assertEqual(h["problems"], [])

    def test_a_feed_module_that_blows_up_never_breaks_the_health_block(self):
        def boom(name):
            raise RuntimeError("broken feed")
        status.kit.module = boom
        h = self.health()
        self.assertFalse(h["feed"]["known"])
        self.assertEqual(h["problems"], [])
        self.feed = fake_feed("2026-01-01", age_days=lambda: 1 / 0, status_line=lambda: 1 / 0)
        status.kit.module = lambda name: self.feed
        self.assertEqual(self.health()["feed"]["line"], "")

    def test_several_problems_are_all_listed(self):
        self.feed = fake_feed(time.strftime("%Y-%m-%d", time.gmtime(NOW - 40 * DAY)))
        self.status_file(days_ago=9, hostcheck_ok=False)
        self.assertEqual(self.health()["problems"], ["daily_stale", "hostcheck_failed", "feed_old"])

    def test_the_block_is_part_of_the_protection_status_the_dashboard_loads(self):
        status.invalidate()
        p = status.protection()
        self.assertIn("health", p)
        self.assertIn("problems", p["health"])
        self.assertEqual(p["health"]["routine_on"], p["routine"]["on"])
        json.dumps(p["health"])                        # the API sends it as JSON
        status.invalidate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
