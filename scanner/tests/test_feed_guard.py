"""Tests for feed freshness (expiry, the sequence high-water mark, the status line, clear update errors) and the
entry guardrails (short/common markers, public-suffix and shared-platform hosts). Offline, throw-away folders, a
generated test key - never the real signing key.  Run:  python3 scanner/tests/test_feed_guard.py"""
import contextlib
import http.client
import io
import json
import os
import shutil
import ssl
import stat
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", ".github", "scripts"))
import feed                                  # noqa: E402
from ed25519 import verify                   # noqa: E402
from test_feed import TEST_PUBLIC, signed, good   # noqa: E402
import build_feed                            # noqa: E402

DAY = 86400
NOW = 1_800_000_000          # a fixed "today" (2027-01-15)


def old_client_parse(blob, public):
    """A frozen copy of how clients before this change validated a list (unknown keys ignored, markers >= 8,
    hosts not in a small common list): a new-format file must still be accepted by it."""
    import ipaddress
    import re
    common = {"github.com", "githubusercontent.com", "raw.githubusercontent.com", "github.io", "npmjs.com",
              "npmjs.org", "registry.npmjs.org", "pypi.org", "pythonhosted.org", "google.com", "googleapis.com",
              "gstatic.com", "microsoft.com", "apple.com", "amazonaws.com", "cloudflare.com", "vercel.app",
              "vercel.com", "netlify.app", "onrender.com", "herokuapp.com", "jsdelivr.net", "unpkg.com",
              "cdnjs.cloudflare.com", "example.com", "localhost.localdomain"}
    host_re = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
    limits = {"hashes": 50000, "hosts": 20000, "ips": 20000, "markers": 100, "npm": 300000, "pypi": 100000}
    sig, body = blob[:64], blob[64:]
    if not verify(public, body, sig):
        raise ValueError("signature")
    data = json.loads(body)
    if data.get("schema") != 1 or not isinstance(data.get("sequence"), int) or data["sequence"] <= 0:
        raise ValueError("header")
    for key, limit in limits.items():
        values = data.get(key, [])
        assert isinstance(values, list) and len(values) <= limit
        for v in values:
            ok = {"hashes": lambda: re.fullmatch(r"[0-9a-f]{64}", v),
                  "hosts": lambda: host_re.fullmatch(v) and v not in common,
                  "ips": lambda: ipaddress.ip_address(v).is_global,
                  "markers": lambda: 8 <= len(v) <= 200 and v.isprintable(),
                  "npm": lambda: True, "pypi": lambda: True}[key]()
            if not ok:
                raise ValueError(f"{key} {v}")
    return data["sequence"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ardvane-feedguard-")
        self.saved = feed.PUBLIC_KEY, feed.CACHE
        feed.PUBLIC_KEY, feed.CACHE = TEST_PUBLIC, os.path.join(self.tmp, "home", ".checkrepo", "indicators.signed")

    def tearDown(self):
        feed.PUBLIC_KEY, feed.CACHE = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def serve(self, blob):
        path = os.path.join(self.tmp, "served.signed")
        with open(path, "wb") as f:
            f.write(blob)
        import pathlib
        return pathlib.Path(path).as_uri()          # file:///C:/... on Windows

    def feed_blob(self, sequence=5, valid_until="auto", published=None, **lists):
        data = good(sequence, **lists)
        if published is not None:
            data["published"] = published
        if valid_until == "auto":
            valid_until = int(time.time()) + 30 * DAY
        if valid_until is not None:
            data["valid_until"] = valid_until
        return signed(data)


class Expiry(Base):
    def test_expired_list_is_not_applied(self):
        past = self.feed_blob(valid_until=int(time.time()) - DAY, npm=["bad-pkg"])
        with self.assertRaises(feed.FeedExpired):
            feed.parse(past)
        with self.assertRaises(feed.FeedError) as cm:
            feed.update(self.serve(past))
        self.assertIn("expired", str(cm.exception))
        self.assertIsNone(feed.cached())

    def test_a_saved_list_that_later_expires_stops_being_used(self):
        feed.update(self.serve(self.feed_blob(npm=["bad-pkg"])))
        self.assertEqual(feed.indicators()["npm"], ["bad-pkg"])
        with mock.patch("time.time", return_value=time.time() + 40 * DAY):
            self.assertIsNone(feed.cached())
            self.assertEqual(feed.indicators()["npm"], [])

    def test_a_list_without_valid_until_still_applies(self):
        blob = self.feed_blob(valid_until=None, npm=["bad-pkg"])
        self.assertEqual(feed.update(self.serve(blob))[0], "updated")
        self.assertEqual(feed.cached()["npm"], ["bad-pkg"])

    def test_invalid_valid_until_is_rejected(self):
        for bad in ("tomorrow", True, -5, 0, 1.5):
            with self.assertRaises(feed.FeedError, msg=repr(bad)):
                feed.parse(self.feed_blob(valid_until=bad))

    def test_old_clients_still_accept_the_new_format(self):
        blob = self.feed_blob(valid_until=NOW + 60 * DAY, hosts=["abc123.vercel.app"], markers=["xor-key-1234"],
                              npm=["bad-pkg"])
        self.assertEqual(old_client_parse(blob, TEST_PUBLIC), 5)
        out = build_feed.build(now=NOW)           # and what the real builder emits has only keys old clients ignore
        body = json.loads(out)
        self.assertEqual(body["valid_until"], NOW + 60 * DAY)
        self.assertEqual(body["schema"], 1)


class Floor(Base):
    def test_rollback_after_cache_deletion_is_rejected(self):
        feed.update(self.serve(self.feed_blob(sequence=9, npm=["bad-pkg"])))
        os.remove(feed.CACHE)
        with self.assertRaises(feed.FeedError) as cm:
            feed.update(self.serve(self.feed_blob(sequence=8, npm=[])))
        self.assertIn("older than the list you already have", str(cm.exception))
        self.assertFalse(os.path.exists(feed.CACHE))
        self.assertEqual(feed.update(self.serve(self.feed_blob(sequence=9, npm=["bad-pkg"])))[0], "updated")

    def test_same_sequence_is_current_and_higher_updates(self):
        feed.update(self.serve(self.feed_blob(sequence=5)))
        self.assertEqual(feed.update(self.serve(self.feed_blob(sequence=5)))[0], "current")
        self.assertEqual(feed.update(self.serve(self.feed_blob(sequence=6)))[0], "updated")
        self.assertEqual(feed.floor(), 6)

    def test_floor_file_is_private_and_separate_from_the_cache(self):
        feed.update(self.serve(self.feed_blob(sequence=7)))
        path = feed.floor_path()
        self.assertNotEqual(path, feed.CACHE)
        self.assertEqual(os.path.basename(path), "feed-floor.json")
        if sys.platform != "win32":                  # Windows has no owner-only file mode bits to check
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as f:
            self.assertEqual(json.load(f), {"sequence": 7})

    def test_an_older_signed_file_swapped_into_the_cache_is_not_used(self):
        feed.update(self.serve(self.feed_blob(sequence=9, npm=["bad-pkg"])))
        with open(feed.CACHE, "wb") as f:
            f.write(self.feed_blob(sequence=3, npm=["old"]))
        self.assertIsNone(feed.cached())

    def test_a_damaged_floor_file_does_not_break_anything(self):
        feed.update(self.serve(self.feed_blob(sequence=4)))
        with open(feed.floor_path(), "w") as f:
            f.write("{not json")
        self.assertEqual(feed.floor(), 0)
        self.assertEqual(feed.cached()["sequence"], 4)


class StatusLine(Base):
    def save(self, blob):
        os.makedirs(os.path.dirname(feed.CACHE), exist_ok=True)
        with open(feed.CACHE, "wb") as f:
            f.write(blob)

    def day(self, epoch):
        return time.strftime("%Y-%m-%d", time.gmtime(epoch))

    def test_not_downloaded(self):
        self.assertEqual(feed.status_line(NOW), "Detection list: not downloaded yet")
        self.assertIsNone(feed.age_days(NOW))

    def test_fresh(self):
        self.save(self.feed_blob(published=self.day(NOW - 3 * DAY), valid_until=NOW + 30 * DAY))
        self.assertEqual(feed.status_line(NOW), f"Detection list: published {self.day(NOW - 3 * DAY)} (3 days old)")
        self.assertEqual(feed.age_days(NOW), 3)

    def test_old(self):
        self.save(self.feed_blob(published=self.day(NOW - 20 * DAY), valid_until=NOW + 30 * DAY))
        self.assertEqual(feed.status_line(NOW), "Detection list: 20 days old: update it")
        self.save(self.feed_blob(published=self.day(NOW - 14 * DAY), valid_until=NOW + 30 * DAY))
        self.assertIn("published", feed.status_line(NOW))            # exactly 14 days is still fine

    def test_expired(self):
        self.save(self.feed_blob(published=self.day(NOW - 70 * DAY), valid_until=NOW - 2 * DAY))
        self.assertEqual(feed.status_line(NOW), f"Detection list: expired on {self.day(NOW - 2 * DAY)}, not used")

    def test_missing_published_uses_the_file_time(self):
        data = good(5)
        del data["published"]
        self.save(signed(data))
        os.utime(feed.CACHE, (NOW - 4 * DAY, NOW - 4 * DAY))
        self.assertEqual(feed.age_days(NOW), 4)
        self.assertEqual(feed.status_line(NOW), f"Detection list: published {self.day(NOW - 4 * DAY)} (4 days old)")

    def test_a_broken_copy_is_said_plainly(self):
        self.save(b"x" * 100)
        self.assertIn("not valid", feed.status_line(NOW))

    def test_cli_prints_exactly_one_line_and_exits_0(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = feed.main(["status"])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "Detection list: not downloaded yet\n")


class UpdateErrors(Base):
    def cli(self, blob_or_exc):
        buf = io.StringIO()
        if isinstance(blob_or_exc, Exception):
            patch = mock.patch("urllib.request.urlopen", side_effect=blob_or_exc)
        else:
            patch = mock.patch.object(feed, "download", return_value=blob_or_exc)
        with patch, contextlib.redirect_stdout(buf):
            code = feed.main(["update"])
        return code, buf.getvalue()

    def test_no_connection(self):
        code, out = self.cli(urllib.error.URLError(OSError("Network is unreachable")))
        self.assertEqual(code, 1)
        self.assertIn("no connection", out)

    def test_certificate_problem_is_not_no_connection(self):
        err = urllib.error.URLError(ssl.SSLCertVerificationError("self-signed certificate in chain"))
        code, out = self.cli(err)
        self.assertEqual(code, 1)
        self.assertIn("could not make a secure connection (a company proxy can cause this)", out)
        self.assertNotIn("no connection", out)
        code, out = self.cli(ssl.SSLError("handshake failure"))
        self.assertIn("secure connection", out)

    def test_cut_off_connection(self):
        code, out = self.cli(http.client.IncompleteRead(b""))
        self.assertEqual(code, 1)
        self.assertIn("cut off", out)

    def test_bad_signature(self):
        code, out = self.cli(signed(good(5), secret=bytes.fromhex("22" * 32)))
        self.assertEqual(code, 1)
        self.assertIn("signature did not verify", out)

    def test_older_and_expired(self):
        feed.update(self.serve(self.feed_blob(sequence=9)))
        code, out = self.cli(self.feed_blob(sequence=2))
        self.assertEqual(code, 1)
        self.assertIn("older than the list you already have", out)
        self.assertIn("still using", out)
        code, out = self.cli(self.feed_blob(sequence=20, valid_until=int(time.time()) - DAY))
        self.assertEqual(code, 1)
        self.assertIn("expired", out)

    def test_nothing_saved_says_built_in_only(self):
        code, out = self.cli(urllib.error.URLError(OSError("down")))
        self.assertIn("built-in", out)

    def test_proxy_environment_is_left_to_urllib(self):
        import urllib.request
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:3128"}):
            opener = urllib.request.build_opener()
            self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers))
            self.assertIn("https", urllib.request.getproxies())


class MarkerGuard(unittest.TestCase):
    def test_good_markers(self):
        for m in ("xor-key-1234", "global['!']='1-2';", "_$_1e42_obf_payload", "a1b2c3d4e5f6g7h8"):
            self.assertIsNone(feed.entry_problem("markers", m), m)

    def test_bad_markers(self):
        for m in ("short", "function", "require(", "module.exports", "eval(", "http://", "https://", "x" * 20,
                  "abababababab", "child_process", "MODULE.EXPORTS", "module.export", " leading space ok?",
                  "tab\there-12345", 7, "\x00" * 15):
            self.assertIsNotNone(feed.entry_problem("markers", m), repr(m))
        self.assertIsNotNone(feed.entry_problem("markers", "a" * 201))
        self.assertIsNotNone(feed.entry_problem("markers", "abcdefghijk"))          # 11 characters: too short
        self.assertIsNone(feed.entry_problem("markers", "abcdefghijkl"))            # 12 characters, varied: allowed


class HostGuard(unittest.TestCase):
    def test_allowed(self):
        for h in ("evil-c2.example.net", "abc123.vercel.app", "x.pages.dev", "bucket.s3.amazonaws.com",
                  "evil.co.uk", "user.github.io", "a.trycloudflare.com", "attacker.com.au", "x.web.app"):
            self.assertIsNone(feed.entry_problem("hosts", h), h)

    def test_refused(self):
        for h in ("co.uk", "com.au", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "github.io",
                  "vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "s3.amazonaws.com", "amazonaws.com",
                  "s3.eu-west-1.amazonaws.com", "cloudfront.net", "azurewebsites.net", "trycloudflare.com",
                  "ngrok.io", "ngrok-free.app", "blogspot.com", "medium.com", "raw.githubusercontent.com",
                  "gist.github.com", "pastebin.com", "discord.com", "telegram.org", "api.telegram.org",
                  "github.com", "api.github.com", "EVIL.example.net", "evil_host.net", "localhost", "a" * 250 + ".com"):
            self.assertIsNotNone(feed.entry_problem("hosts", h), h)

    def test_ips(self):
        self.assertIsNone(feed.entry_problem("ips", "185.220.101.250"))
        for ip in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "::1", "2001:4860:4860::8888", "999.1.1.1", "x"):
            self.assertIsNotNone(feed.entry_problem("ips", ip), ip)


class WholeListAndBuilder(Base):
    def test_one_bad_entry_rejects_the_whole_list(self):
        with self.assertRaises(feed.FeedError):
            feed.parse(self.feed_blob(npm=["bad-pkg"], hosts=["abc.vercel.app", "co.uk"]))
        with self.assertRaises(feed.FeedError):
            feed.parse(self.feed_blob(markers=["xor-key-1234", "function"]))

    def test_count_cap_and_size(self):
        with mock.patch.dict(feed.LIMITS, {"markers": 2}):
            with self.assertRaises(feed.FeedError):
                feed.parse(self.feed_blob(markers=["xor-key-1234", "xor-key-1235", "xor-key-1236"]))
        with self.assertRaises(feed.FeedError):
            feed.parse(b"\0" * (feed.MAX_BYTES + 1))

    def with_source(self, src, **kw):
        path = os.path.join(self.tmp, "indicators.json")
        with open(path, "w") as f:
            json.dump(src, f)
        with mock.patch.object(build_feed, "SOURCE", path):
            return build_feed.build(**kw)

    def test_builder_applies_the_same_rules(self):
        out = json.loads(self.with_source({"hosts": ["abc.vercel.app"], "markers": ["xor-key-1234"]}, now=NOW))
        self.assertEqual((out["hosts"], out["valid_until"]), (["abc.vercel.app"], NOW + 60 * DAY))
        for src in ({"markers": ["function"]}, {"hosts": ["pages.dev"]}, {"hosts": ["ok.example.net", "co.uk"]}):
            with self.assertRaises(SystemExit, msg=str(src)):
                self.with_source(src, now=NOW)

    def test_builder_valid_days_override_and_bounds(self):
        out = json.loads(self.with_source({}, now=NOW, valid_days=7))
        self.assertEqual(out["valid_until"], NOW + 7 * DAY)
        for days in (0, 401):
            with self.assertRaises(SystemExit):
                self.with_source({}, now=NOW, valid_days=days)

    def test_built_list_parses_in_the_client(self):
        body = self.with_source({"hosts": ["abc.vercel.app"]}, now=int(time.time()))
        from test_feed import sign, TEST_SECRET
        parsed = feed.parse(sign(TEST_SECRET, body)[1] + body)
        self.assertEqual(parsed["hosts"], ["abc.vercel.app"])
        self.assertGreater(parsed["valid_until"], time.time() + 59 * DAY)

    def test_shipped_source_is_valid_and_empty(self):
        out = json.loads(build_feed.build(now=NOW))
        self.assertTrue(all(out[k] == [] for k in feed.LIMITS))


if __name__ == "__main__":
    unittest.main(verbosity=2)
