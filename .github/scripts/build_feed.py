#!/usr/bin/env python3
"""Build Ardvane's detection feed from feed/indicators.json.

    python3 .github/scripts/build_feed.py --check         validate every entry (CI, every pull request)
    python3 .github/scripts/build_feed.py --out FILE      write the feed body the feed workflow signs
        --valid-days N                                    how long the signed list stays valid (default 60)

Entries are checked by scanner/feed.py itself - the same rules every installed Ardvane applies to the feed - so a
pull request can't merge an entry the app would refuse (too-short or common markers, public-suffix or shared-platform
hosts, ...). The sequence number is the build time, so each published feed is newer than the last, and `valid_until`
is the build time plus VALID_DAYS: the workflow also runs weekly, so a fresh signature always arrives long before the
old one expires, and a client that stops getting updates stops trusting an old list instead of using it forever.
"""
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scanner"))
import feed    # noqa: E402

SOURCE = os.path.join(ROOT, "feed", "indicators.json")
VALID_DAYS = 60


def build(now=None, valid_days=VALID_DAYS):
    with open(SOURCE, encoding="utf-8") as f:
        src = json.load(f)
    unknown = set(src) - set(feed.LIMITS) - {"_about"}
    if unknown:
        sys.exit(f"{SOURCE}: unknown lists {sorted(unknown)} (allowed: {sorted(feed.LIMITS)})")
    if not 1 <= valid_days <= 400:
        sys.exit("--valid-days must be between 1 and 400")
    now = int(now or time.time())
    body = {"schema": feed.SCHEMA, "sequence": now, "published": time.strftime("%Y-%m-%d", time.gmtime(now)),
            "valid_until": now + valid_days * 86400}
    for key, limit in feed.LIMITS.items():
        values = src.get(key, [])
        if not isinstance(values, list) or len(values) > limit:
            sys.exit(f"'{key}' must be a list of at most {limit} entries")
        # One bad entry fails the whole build (as it makes a client reject the whole list): fix or drop it.
        bad = [(v, feed.entry_problem(key, v)) for v in values if feed.entry_problem(key, v)]
        if bad:
            sys.exit(f"'{key}': {len(bad)} entr{'y is' if len(bad) == 1 else 'ies are'} not allowed: "
                     + "; ".join(f"{str(v)[:60]!r} ({why})" for v, why in bad[:5]))
        body[key] = sorted(set(values))
    blob = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(blob) + 64 > feed.MAX_BYTES:
        sys.exit(f"the feed would be {len(blob) // 1024} KB; the limit is {feed.MAX_BYTES // 1024} KB")
    return blob


def main(argv):
    days = VALID_DAYS
    if "--valid-days" in argv:
        try:
            days = int(argv[argv.index("--valid-days") + 1])
        except (IndexError, ValueError):
            sys.exit("--valid-days needs a number")
    body = build(valid_days=days)
    counts = {k: len(v) for k, v in json.loads(body).items() if isinstance(v, list)}
    if "--out" in argv:
        out = argv[argv.index("--out") + 1]
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "wb") as f:
            f.write(body)
    print(f"detection feed: {sum(counts.values())} indicators {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
