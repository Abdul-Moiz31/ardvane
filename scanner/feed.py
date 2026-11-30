#!/usr/bin/env python3
"""feed — Ardvane's detection feed: new malware fingerprints between releases, signed.

Part of Ardvane (MIT License). Python 3.8+, no dependencies.

  feed.py update [--quiet]   download the latest feed, if it is newer and correctly signed
  feed.py show               what the feed on this computer holds
  feed.py status             one line: how old the list is (or that it is missing or expired)

Attackers change their code to slip past detections, and many people update their tools rarely. The feed lets the
scanner learn new fingerprints (payload hashes, attacker hosts and IPs, code markers, malicious packages) every day,
without an upgrade.

Trust - the feed is a single file: a 64-byte Ed25519 signature followed by the JSON it signs. It is used only if:
  - the signature matches PUBLIC_KEY. The private half lives in a GitHub secret that only Ardvane's feed workflow,
    running on main, can use, so a stolen GitHub token can't publish a feed;
  - it has not expired (an optional signed `valid_until`; lists without one stay valid);
  - every entry passes strict checks (format, size, no short or common-code markers, no shared-platform or public-
    suffix hosts, no private IPs);
  - its sequence number is not lower than the highest ever accepted here (kept in feed-floor.json, outside the cache),
    so an old signed feed can't be replayed even after the cache is deleted.
The feed can only ADD indicators to those built into the scanner - it never removes one, and it never names files
for Ardvane to move or change. A failed download or a bad signature leaves the last good copy in place.

Privacy: updating downloads one file from GitHub. Nothing about this computer is sent.
Exit code: 0 updated or already current, 1 the update failed (the last good copy is still used), 3 usage error.
"""
import calendar
import http.client
import ipaddress
import json
import math
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ed25519 import verify                                    # noqa: E402
from kitlib import DEST, safe_output, write_atomic            # noqa: E402

FEED_URL = "https://github.com/Abdul-Moiz31/ardvane/releases/download/feed/indicators.signed"
PUBLIC_KEY = bytes.fromhex("36049bba64826ff63cb3f6940af7d2f7fd3e01388b95f1bb2d1c3d96e9e2afdc")
CACHE = os.path.join(DEST, "indicators.signed")
STALE_DAYS = 14                       # after this many days the list is called old ("update it")
SCHEMA = 1
MAX_BYTES = 8 * 1024 * 1024
TIMEOUT = 30

# Per-list limits, and what a valid entry looks like. Markers are matched as plain substrings in every file, so there
# are few of them; everything else is looked up in a set, so those lists can be large without slowing a scan.
LIMITS = {"hashes": 50000, "hosts": 20000, "ips": 20000, "markers": 100, "npm": 300000, "pypi": 100000}
HASH_RE = re.compile(r"[0-9a-f]{64}")
HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
NPM_RE = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*")
PYPI_RE = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?")
# --- Guardrails: an entry that matches normal files would make every scan cry wolf --------------------------------
# Markers are plain substrings looked for in every file, so they must be long and specific. Anything at or below the
# length limit, made of one repeated character, or a common piece of code, is refused.
MARKER_MIN, MARKER_MAX = 12, 200
COMMON_TOKENS = {"function", "function(", "async function", "require(", "require('", 'require("', "module.exports",
                 "exports.default", "eval(", "new function(", "settimeout(", "setinterval(", "http://", "https://",
                 "child_process", "process.env", "console.log(", "console.error(", "document.cookie", "document.write(",
                 "json.stringify(", "json.parse(", "object.keys(", "buffer.from(", "localstorage", "xmlhttprequest",
                 "addeventlistener", "use strict", "node_modules", "package.json", "__dirname", "__filename",
                 "#!/usr/bin/env", "#!/bin/bash", "import react", "window.location", "fs.readfilesync(",
                 "fs.writefilesync(", "base64", "atob(", "btoa(", "powershell", "curl -s", "wget -q"}


def _marker_problem(v):
    if not MARKER_MIN <= len(v) <= MARKER_MAX:
        return f"a marker must be {MARKER_MIN}-{MARKER_MAX} characters"
    if not v.isprintable() or v != v.strip():
        return "a marker must be printable text without spaces at the ends"
    low = v.lower()
    if any(low in token for token in COMMON_TOKENS):
        return "that is a common piece of code that normal files contain"
    counts = {c: v.count(c) for c in set(v)}
    entropy = -sum(n / len(v) * math.log2(n / len(v)) for n in counts.values())
    if len(counts) < 5 or entropy < 2.0:
        return "that is too repetitive to be a fingerprint"
    return None


# Hosts are matched with their subdomains, so an entry for a name everyone shares would flag everything.
#  - PUBLIC_SUFFIXES: a bare suffix (co.uk). A registered name under it (evil.co.uk) is fine.
#  - SHARED_PLATFORMS: sites where anyone gets a subdomain. The bare platform name is refused, but abc123.vercel.app is
#    allowed, because real campaigns are hosted on exactly these.
#  - SERVICE_DOMAINS: big services whose own subdomains are used by everybody. The name and everything under it is refused.
PUBLIC_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp",
                   "co.in", "co.nz", "co.za", "co.kr", "co.id", "com.br", "com.cn", "com.mx", "com.tr", "com.sg",
                   "com.hk", "com.tw", "com.ar", "com.ua", "com.pl", "com.vn", "com.pk", "com.ng", "com.eg"}
SHARED_PLATFORMS = {"pages.dev", "workers.dev", "web.app", "firebaseapp.com", "github.io", "gitlab.io", "vercel.app",
                    "netlify.app", "herokuapp.com", "onrender.com", "fly.dev", "glitch.me", "repl.co", "replit.app",
                    "s3.amazonaws.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net",
                    "appspot.com", "trycloudflare.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "loca.lt",
                    "blogspot.com", "wordpress.com", "medium.com", "weebly.com", "wixsite.com", "r2.dev"}
SERVICE_DOMAINS = {"github.com", "githubusercontent.com", "npmjs.com", "npmjs.org", "pypi.org", "pythonhosted.org",
                   "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "apple.com", "cloudflare.com",
                   "vercel.com", "jsdelivr.net", "unpkg.com", "example.com", "pastebin.com", "discord.com",
                   "discordapp.com", "telegram.org", "t.me", "localhost.localdomain"}
S3_REGION = re.compile(r"s3[.-][a-z0-9-]+(?:\.[a-z0-9-]+)?\.amazonaws\.com")     # s3.eu-west-1.amazonaws.com


def _host_problem(v):
    if len(v) > 253 or not HOST_RE.fullmatch(v):
        return "not a lower-case domain name"
    if v in PUBLIC_SUFFIXES:
        return "that is a public suffix: it would match every site under it"
    if v in SHARED_PLATFORMS or S3_REGION.fullmatch(v):
        return "that is a shared hosting platform: name a full subdomain instead"
    if any(v == d or v.endswith("." + d) for d in SERVICE_DOMAINS):
        return "that is a domain everyone uses"
    return None


def _ip_problem(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return "not an IP address"
    return None if ip.version == 4 and ip.is_global else "only public IPv4 addresses are allowed"


def entry_problem(key, v):
    """Why an entry is not allowed in the feed, or None when it is fine. Used by the client and by build_feed.py."""
    if not isinstance(v, str):
        return "not text"
    if key == "hashes":
        return None if HASH_RE.fullmatch(v) else "not a lower-case SHA-256"
    if key == "hosts":
        return _host_problem(v)
    if key == "ips":
        return _ip_problem(v)
    if key == "markers":
        return _marker_problem(v)
    if key == "npm":
        return None if len(v) <= 214 and NPM_RE.fullmatch(v) else "not a valid npm package name"
    return None if len(v) <= 100 and PYPI_RE.fullmatch(v) else "not a valid PyPI package name"   # pypi: lower-case


class FeedError(Exception):
    """The feed can't be used (bad signature, bad content, older than the copy here, or no connection)."""


class FeedExpired(FeedError):
    """The feed is correctly signed but its `valid_until` date has passed."""


def empty():
    return {key: [] for key in LIMITS}


def _check_entry(key, v):
    return entry_problem(key, v) is None


def parse(blob, now=None, expiry=True):
    """The verified, validated feed from a signed file's bytes, or raise FeedError (FeedExpired when only the date is
    wrong). Every entry is checked and ONE bad entry rejects the whole list: the file is signed as a unit, so a bad
    entry means the review or the build went wrong, and nothing else in that file should be trusted either."""
    if not isinstance(blob, bytes) or not 64 < len(blob) <= MAX_BYTES:
        raise FeedError("not a feed file")
    signature, body = blob[:64], blob[64:]
    if not verify(PUBLIC_KEY, body, signature):
        raise FeedError("signature did not verify")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise FeedError("the feed is not valid JSON")
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise FeedError("unsupported feed format (update Ardvane)")
    seq = data.get("sequence")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
        raise FeedError("the feed has no sequence number")
    feed = {"sequence": seq, "published": str(data.get("published", ""))[:40]}
    until = data.get("valid_until")
    if until is not None:                  # optional, so lists signed before it existed stay valid
        if not isinstance(until, int) or isinstance(until, bool) or until <= 0:
            raise FeedError("the feed has an invalid expiry date")
        feed["valid_until"] = until
        if expiry and until <= (time.time() if now is None else now):
            raise FeedExpired("expired on " + _date(until))
    for key, limit in LIMITS.items():
        values = data.get(key, [])
        if not isinstance(values, list) or len(values) > limit:
            raise FeedError(f"'{key}' must be a list of at most {limit} entries")
        for v in values:
            problem = entry_problem(key, v)
            if problem:
                raise FeedError(f"invalid '{key}' entry {str(v)[:60]!r}: {problem}")
        feed[key] = sorted(set(values))
    return feed


def _date(epoch):
    return time.strftime("%Y-%m-%d", time.gmtime(epoch))


# --- The high-water mark: the highest sequence ever accepted, kept next to (not in) the cache ----------------------
def floor_path():
    return os.path.join(os.path.dirname(CACHE), "feed-floor.json")


def floor():
    try:
        with open(floor_path(), encoding="utf-8") as f:
            n = json.load(f).get("sequence")
        return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0
    except (OSError, ValueError, AttributeError):
        return 0


def _raise_floor(sequence):
    if sequence > floor():
        write_atomic(floor_path(), json.dumps({"sequence": sequence}).encode("utf-8"))


def _read_cache(expiry=True):
    with open(CACHE, "rb") as f:
        return parse(f.read(MAX_BYTES + 1), expiry=expiry)


def cached():
    """The feed on this computer (checked again: the file could have been changed), or None. An expired list, or one
    older than the highest ever accepted, is not used: the scanner falls back to its built-in indicators."""
    try:
        feed = _read_cache()
    except (OSError, FeedError):
        return None
    return feed if feed["sequence"] >= floor() else None


def indicators():
    """The indicator lists the scanner adds to its built-in ones (all empty without a valid feed)."""
    return cached() or empty()


def _days_between(then, now):
    return max(0, int((now - then) // 86400))


def _published_epoch(feed):
    try:
        return calendar.timegm(time.strptime(feed["published"], "%Y-%m-%d"))
    except (ValueError, KeyError):
        try:
            return os.path.getmtime(CACHE)       # no usable date in the list: use when the file was saved
        except OSError:
            return None


def age_days(now=None):
    """How many days old the saved list is (by its published date), or None when there is no usable list."""
    try:
        feed = _read_cache(expiry=False)
    except (OSError, FeedError):
        return None
    then = _published_epoch(feed)
    return None if then is None else _days_between(then, time.time() if now is None else now)


def status_line(now=None):
    """One plain line about the saved list, for people and for other tools."""
    now = time.time() if now is None else now
    if not os.path.exists(CACHE):
        return "Detection list: not downloaded yet"
    try:
        feed = _read_cache(expiry=False)
    except (OSError, FeedError):
        return "Detection list: the saved copy is not valid, not used (run: feed.py update)"
    if feed.get("valid_until", now + 1) <= now:
        return f"Detection list: expired on {_date(feed['valid_until'])}, not used"
    days = _days_between(_published_epoch(feed), now)
    if days > STALE_DAYS:
        return f"Detection list: {days} days old: update it"
    return f"Detection list: published {_date(_published_epoch(feed))} ({days} days old)"


def download(url=FEED_URL, timeout=TIMEOUT):
    # urlopen honours HTTPS_PROXY / HTTP_PROXY / NO_PROXY like every urllib program; TLS is always verified.
    req = urllib.request.Request(url, headers={"User-Agent": "ardvane-feed"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise FeedError("no feed published yet" if e.code == 404 else f"GitHub returned HTTP {e.code}")
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, (ssl.SSLError, ssl.CertificateError)) or isinstance(e, ssl.SSLError):
            raise FeedError("could not make a secure connection (a company proxy can cause this)")
        if isinstance(e, http.client.HTTPException):
            raise FeedError("the connection was cut off")
        raise FeedError(f"no connection ({reason})")


def update(url=FEED_URL, timeout=TIMEOUT):
    """Download, verify and store a newer feed. Returns (status, feed): status is "updated" or "current".
    Raises FeedError when nothing could be updated; the last good copy stays in place either way."""
    blob = download(url, timeout)
    new = parse(blob)                     # signature, content and expiry (raises FeedExpired)
    try:
        old = _read_cache(expiry=False)
    except (OSError, FeedError):
        old = None
    highest = max(floor(), old["sequence"] if old else 0)
    if new["sequence"] < highest:
        raise FeedError("older than the list you already have")
    if old and new["sequence"] == old["sequence"] and cached():
        _raise_floor(old["sequence"])
        return "current", old
    write_atomic(CACHE, blob)
    _raise_floor(new["sequence"])
    return "updated", new


def summary(feed):
    count = sum(len(feed[k]) for k in LIMITS)
    return f"the list from {feed['published'] or 'an unknown date'} ({count} indicators)"


def main(argv):
    safe_output()
    cmd = argv[0] if argv else ""
    if cmd == "update":
        try:
            status, feed = update()
        except FeedError as e:
            old = cached()
            print(f"detection feed: could not update ({e})" + (f"; still using {summary(old)}" if old else
                                                                 "; using only the built-in detections"))
            return 1
        if "--quiet" not in argv or status == "updated":
            print(f"detection feed: {'updated to' if status == 'updated' else 'up to date,'} {summary(feed)}")
        return 0
    if cmd == "status":
        print(status_line())
        return 0
    if cmd == "show":
        feed = cached()
        print(f"detection feed: {summary(feed)}" if feed else "detection feed: none yet (run: feed.py update)")
        if feed and "--json" in argv:
            print(json.dumps(feed))
        return 0
    print(__doc__)
    return 0 if cmd in ("-h", "--help") else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
