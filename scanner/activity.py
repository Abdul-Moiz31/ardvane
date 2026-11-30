#!/usr/bin/env python3
"""activity - everything Ardvane has changed, in one list. Read-only. Part of Ardvane (MIT License). Python 3.8+, no dependencies.

  python3 activity.py [N] [--json]      the last N changes (default 30), newest last

Two records feed it: ~/.checkrepo/fixes.json (fixes made on this computer: quarantined files, edited start-up files, each with
undo) and ~/.checkrepo/changes.jsonl (changes to GitHub, to your protection and daily-check settings, the switches that decide
what Ardvane does on its own or looks up online, updates to Ardvane, and sandboxes opened). Neither holds a secret: only names and
short descriptions.

Not listed: downloads of the detection list, Ardvane's own reports and caches, and the files `protect` and `unprotect` install
or remove (they report those themselves).
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kitlib  # noqa: E402


def entries(limit=0, fixes_file=None):
    """[{time, action, target, detail}] from both records, oldest first."""
    rows = [{"time": r["time"], "action": r["action"], "target": r.get("target", ""), "detail": r.get("detail", "")}
            for r in kitlib.read_changes()]
    for e in kitlib.read_json(fixes_file or os.path.join(kitlib.DEST, "fixes.json"), []):
        if not isinstance(e, dict) or not isinstance(e.get("time"), (int, float)):
            continue
        state = "undone" if e.get("undone_at") else "done" if e.get("ok") else "failed"
        rows.append({"time": e["time"], "action": f"Fix ({e.get('how', 'manual')}): {e.get('title', '?')}"[:120],
                     "target": str(e.get("target", ""))[:200], "detail": state + ("" if not e.get("error") else f": {str(e['error'])[:120]}")})
    rows.sort(key=lambda r: r["time"])
    return rows[-limit:] if limit else rows


def main(argv):
    kitlib.safe_output()
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    n = next((int(a) for a in argv if a.isdigit()), 30)
    rows = entries(n)
    if "--json" in argv:
        print(json.dumps(rows))
        return 0
    if not rows:
        print("Ardvane hasn't changed anything yet.")
        return 0
    for r in rows:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["time"]))
        tail = "  ".join(x for x in (r["target"].replace(kitlib.HOME, "~"), r["detail"]) if x)
        print(f"{when}  {r['action']}" + (f"  -  {tail}" if tail else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
