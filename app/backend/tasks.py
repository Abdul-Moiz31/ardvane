"""The to-do list: turns findings into concrete steps and keeps asking until they are done.

Rules
  * Every DANGER and every un-hidden WARNING becomes a task with steps (tasks_catalog.FINDING_RULES).
  * The first DANGER also opens the recovery checklist (tasks_catalog.INCIDENT), in the guide's order: isolate first, then
    cut off access. While a token-watcher finding is open, "cut off access" shows a warning and can't be marked done.
  * Marked a finding as fixed, but a later scan or daily check still finds it? The task reopens and says so.
  * A warning about a state (a folder it can't read, a setting) closes itself once a newer check that looks at the same
    thing no longer finds it: a newer daily check for what a daily check found, a newer scan for what a scan found (a quick
    scan only for what is on this computer, not in your projects). Warnings about an event ("changed in the last 24 hours") and every DANGER stay until you mark them done.
  * Setup tasks complete themselves when the protection they ask for is on, and reopen if it's switched off.
  * Routine checks come back every N days.

Only progress is stored (~/.checkrepo/tasks.json); titles and steps always come from the catalog.
"""
import json
import os
import re
import threading
import time

from . import reports
from .config import TASKS
from .system import read_json, short_hash, write_private
from .tasks_catalog import INCIDENT, RECURRING, SETUP, WATCHER_FINDING, WATCHER_WARNING, rule_for

CUT_ACCESS = "incident-2-cut-access"
_lock = threading.Lock()


class Blocked(ValueError):
    """A step that has to wait: finishing it now could set off a token watcher."""
DAY = 86400
CATALOG = {t["id"]: t for t in INCIDENT + SETUP + RECURRING}
POSITION = {tid: i for i, tid in enumerate(CATALOG)}          # keep the catalog's (= the guide's) order
GROUP_OF = dict([(t["id"], "incident") for t in INCIDENT] + [(t["id"], "setup") for t in SETUP] + [(t["id"], "routine") for t in RECURRING])


def _load():
    data = read_json(TASKS, {})
    return {"tasks": data.get("tasks") if isinstance(data.get("tasks"), dict) else {}}


def _save(data):
    write_private(TASKS, json.dumps(data, indent=1) + "\n")


def _when(ts):
    return time.strftime("%d %b %Y", time.localtime(ts))


# Warnings about something that happened in a time window: they vanish from the next report because time passed, not
# because anyone looked at them, so they never close themselves.
EVENT_RE = re.compile(r"in (?:the )?last 24 ?h|new/changed startup item|changed — check|new editor extension|"
                      r"installed/updated|pushed within one hour", re.I)


def finding(level, text, path="", seen=0.0, source="", scope=""):
    """A finding as the to-do list sees it. The key matches the scan's own key, so hiding a warning works everywhere.
    scope: "projects" for what was found in your projects, "machine" for what was found on this computer ("" = work it out)."""
    return {"key": short_hash(text), "level": level, "text": text, "path": path, "seen": seen, "source": source, "scope": scope}


RECENT_SCANS = 10          # how many of the newest scan reports are read to see what a later scan covered


def latest_checks():
    """{"daily": time, "scan": time, "scans": [...]}: the newest report of each kind (0 when there is none), and what each
    of the newest scans looked at: [{"time", "projects", "folders"}] (see reports.coverage)."""
    out = {"daily": 0.0, "scan": 0.0, "scans": []}
    for r in reports.list_all():
        out[r["kind"]] = max(out.get(r["kind"], 0.0), r["time"])
        if r["kind"] == "scan" and len(out["scans"]) < RECENT_SCANS:
            out["scans"].append(dict(reports.coverage(reports.read(r["id"]) or ""), time=r["time"]))
    return out


def findings_from_reports():
    """Findings in the newest daily check and the newest scan report (older reports are history, not to-dos)."""
    out = []
    for kind in ("daily", "scan"):
        latest = next((r for r in reports.list_all() if r["kind"] == kind), None)
        text = reports.read(latest["id"]) if latest else None
        for level, line, scope in reports.scoped_findings(text or ""):
            out.append(finding(level, line, seen=latest["time"], source=kind, scope=scope))
    return out


PROJECT_TEXT_RE = re.compile(r"^(?:INFECTED|DANGER in|worth a look|could not scan|malicious package)", re.I)
GITHUB_TEXT_RE = re.compile(r"^(?:[\w.-]+/[\w.-]+: |Couldn't check @)")


def _scope(t):
    """"projects", "github" or "machine". Tasks made before the scope was recorded are told apart by their wording."""
    if t.get("scope"):
        return t["scope"]
    text = t.get("text", "")
    return "github" if GITHUB_TEXT_RE.match(text) else "projects" if t.get("path") and PROJECT_TEXT_RE.match(text) else "machine"


def _covered_since(t, scans):
    """Did a scan finished after this task was last seen look at what it is about? A scan of the computer covers machine
    findings (a quick scan too); a scan of your projects covers a project finding only if it scanned that folder."""
    seen, path, scope = t.get("seen", 0), os.path.normpath(t["path"]) if t.get("path") else "", _scope(t)
    for s in scans:
        if s["time"] <= seen or scope == "github":          # a scan checks GitHub only when asked, and does not say so in its report
            continue
        if scope == "machine":
            return True
        if s["projects"] and s["folders"] and path and any(path == f or path.startswith(f + os.sep) for f in map(os.path.normpath, s["folders"])):
            return True
    return False


def _gone(t, checked):
    """A state warning that a newer check which looks at the same thing no longer reports.
    A daily check always covers the same things, so a newer daily check closes what a daily check found. A scan closes what a
    scan found, but only if it looked there: a quick scan skips your projects, and a scan of some folders skips the rest.
    Older tasks don't know their source: then the newest daily check and the newest scan must both be newer."""
    if t.get("level") != "warn" or EVENT_RE.search(t.get("text", "")):
        return False
    seen, source = t.get("seen", 0), t.get("source", "")
    if source == "":
        return checked.get("daily", 0) > seen and checked.get("scan", 0) > seen
    if source == "daily" and checked.get("daily", 0) > seen:
        return True
    return ("scan" in t.get("seen_by", ()) or source == "scan") and _covered_since(t, checked.get("scans", ()))


def _superseded(f, t, checked):
    """A finding from a daily report that a newer scan, which looked at it, no longer reports: the old daily report must not
    keep it open. Only for what a scan has itself reported before (so it is something a scan can find)."""
    return bool(t) and f.get("source") == "daily" and "scan" in t.get("seen_by", ()) and _covered_since(dict(t, seen=f["seen"]), checked.get("scans", ()))


def sync(found, protection, dismissed, now=None, checked=None):
    """Bring the list up to date with the latest findings and protection status. Safe to call often.
    checked: {"daily": time, "scan": time} of the newest reports, so warnings they no longer contain can close."""
    now = now or time.time()
    with _lock:
        data = _load()
        tasks = data["tasks"]
        changed = False

        found = [f for f in found if not (f["level"] == "warn" and _superseded(f, tasks.get("f-" + f["key"]), checked or {}))]
        for f in found:
            if f["level"] not in ("danger", "warn"):
                continue
            tid = "f-" + f["key"]
            t = tasks.get(tid)
            hidden = f["level"] == "warn" and f["key"] in dismissed
            if t is None:
                if hidden:
                    continue
                tasks[tid] = {"kind": "finding", "level": f["level"], "text": f["text"], "path": f["path"], "created": now,
                              "seen": f["seen"], "source": f.get("source", ""), "scope": f.get("scope", ""), "seen_by": [f.get("source", "")],
                              "steps_done": [], "done_at": None}
                changed = True
                continue
            if f.get("source") and f.get("source") != t.get("source") and not t.get("source"):
                t["source"] = f["source"]
                changed = True
            if f.get("source") and f["source"] not in t.get("seen_by", ()):
                t["seen_by"] = t.get("seen_by", []) + [f["source"]]
                changed = True
            if f.get("scope") and not t.get("scope"):
                t["scope"] = f["scope"]
                changed = True
            if f["seen"] > t.get("seen", 0):
                t["seen"] = f["seen"]
                changed = True
                if t.get("done_at") and t.get("resolution") == "gone":      # it came back
                    t.update(done_at=None, resolution=None, reopened=f"The check on {_when(f['seen'])} found this again.")
                if t.get("done_at") and t.get("resolution") == "fixed" and f["seen"] > t["done_at"]:
                    t.update(done_at=None, resolution=None, steps_done=[],
                             reopened=f"You marked this done on {_when(t['done_at'])}, but the check on {_when(f['seen'])} still found it.")
            if hidden and not t.get("done_at"):
                t.update(done_at=now, resolution="mine")
                changed = True

        current = {"f-" + f["key"] for f in found}
        for tid, t in tasks.items():
            if t.get("kind") == "finding" and not t.get("done_at") and tid not in current and _gone(t, checked or {}):
                t.update(done_at=now, resolution="gone", reopened="")
                changed = True

        dangers = [f["seen"] for f in found if f["level"] == "danger"]
        if dangers:
            changed = _open_incident(tasks, max(dangers), now) or changed

        for t in SETUP:
            st = tasks.setdefault(t["id"], {"kind": "setup", "created": now, "steps_done": [], "done_at": None})
            auto = t.get("auto")
            if auto:
                on = bool(protection.get("installed") and protection.get("hooks")) if auto == "protection" else bool(protection.get("routine", {}).get("on"))
                if on and not st.get("done_at"):
                    st.update(done_at=now, resolution="auto")
                    changed = True
                elif not on and st.get("resolution") == "auto":
                    st.update(done_at=None, resolution=None)
                    changed = True

        for t in RECURRING:
            if t["id"] not in tasks:
                tasks[t["id"]] = {"kind": "routine", "created": now, "steps_done": [], "done_at": None}
                changed = True

        if changed or not read_json(TASKS, {}):
            _save(data)
        return data


def _open_incident(tasks, evidence_time, now):
    """Open the recovery checklist for evidence seen at `evidence_time` — unless it's already open, or was finished
    after that evidence. Returns True when the list changed."""
    existing = [tasks.get(t["id"]) for t in INCIDENT]
    missing = [t["id"] for t, e in zip(INCIDENT, existing) if e is None]
    finished = not missing and all(e.get("done_at") for e in existing)
    last_done = max((e["done_at"] for e in existing if e and e.get("done_at")), default=0)
    if len(missing) == len(INCIDENT) or (finished and evidence_time > last_done):
        for t in INCIDENT:
            tasks[t["id"]] = {"kind": "incident", "created": now, "steps_done": [], "done_at": None}
        return True
    if missing:                       # a step added since this list was opened: keep the progress already made
        every_other_done = all(e.get("done_at") for e in existing if e)
        for tid in missing:
            tasks[tid] = {"kind": "incident", "created": now, "steps_done": [],
                          "done_at": now if every_other_done else None, "resolution": "fixed" if every_other_done else None}
        return True
    return False


def open_watchers(tasks):
    """Open to-do items that mean a token watcher may be present."""
    return [t for t in tasks.values() if t.get("kind") == "finding" and not t.get("done_at") and WATCHER_FINDING.search(t.get("text", ""))]


def start_incident():
    """Malware was removed from this computer: whatever it stole is still stolen, so recovery starts now."""
    with _lock:
        data = _load()
        now = time.time()
        if _open_incident(data["tasks"], now, now):
            _save(data)


def _view(tid, st, now):
    """Full task for the UI: catalog text + saved progress + computed status."""
    if st.get("kind") == "finding":
        rule = rule_for(st["level"], st["text"])
        level, title, detail, steps, link = st["level"], rule["title"], rule["detail"], rule["steps"], (rule.get("link") or "")
        group = "finding"
    else:
        c = CATALOG.get(tid)
        if c is None:
            return None
        group = GROUP_OF[tid]
        level = "danger" if group == "incident" else "info"
        title, detail, steps, link = c["title"], c["detail"], c["steps"], c.get("link", "")
    done = set(st.get("steps_done") or [])
    view = {"id": tid, "group": group, "level": level, "title": title, "detail": detail, "link": link,
            "steps": [{"text": s, "link": l, "done": i in done} for i, (s, l) in enumerate(steps)],
            "finding": st.get("text", ""), "path": st.get("path", ""), "created": st.get("created"),
            "done_at": st.get("done_at"), "resolution": st.get("resolution"), "reopened": st.get("reopened", ""),
            "status": "done" if st.get("done_at") else "open", "blocked": "", "due_at": None, "auto": bool(CATALOG.get(tid, {}).get("auto"))}
    if group == "routine":
        every = CATALOG[tid]["every_days"]
        last = st.get("done_at")
        view["every_days"] = every
        view["due_at"] = (last + every * DAY) if last else st.get("created")
        view["status"] = "open" if not last or now >= view["due_at"] else "scheduled"
    return view


def _guard_cut_access(views, tasks):
    """While a token watcher is open: warn at the top of the cut-access step and mark it blocked (set_done refuses it)."""
    if not open_watchers(tasks):
        return
    for v in views:
        if v["id"] == CUT_ACCESS and v["status"] == "open":
            v["detail"] = WATCHER_WARNING + v["detail"]
            v["blocked"] = "Deal with the possible token watcher in your to-do list first (isolate this computer, then quarantine it)."


ORDER = {"incident": 0, "finding": 1, "setup": 2, "routine": 3}
LEVEL_ORDER = {"danger": 0, "warn": 1, "info": 2}


def overview(data, now=None):
    now = now or time.time()
    views = [v for v in (_view(tid, st, now) for tid, st in data["tasks"].items()) if v]
    _guard_cut_access(views, data["tasks"])
    views.sort(key=lambda v: (ORDER[v["group"]], LEVEL_ORDER.get(v["level"], 3), POSITION.get(v["id"], -v["created"] or 0)))
    open_ = [v for v in views if v["status"] == "open"]
    incident = [v for v in views if v["group"] == "incident"]
    return {"tasks": views,
            "counts": {"open": len(open_), "danger": sum(1 for v in open_ if v["level"] == "danger"),
                       "warn": sum(1 for v in open_ if v["level"] == "warn"),
                       "incident_total": len(incident), "incident_done": sum(1 for v in incident if v["status"] == "done")}}


def _update(tid, fn):
    with _lock:
        data = _load()
        st = data["tasks"].get(tid)
        if st is None:
            raise KeyError(tid)
        fn(st)
        _save(data)


def set_step(tid, index, done):
    view = _view(tid, _load()["tasks"].get(tid) or {}, time.time())
    if view is None or not 0 <= index < len(view["steps"]):
        raise KeyError(tid)

    def apply(st):
        steps = set(st.get("steps_done") or [])
        steps.add(index) if done else steps.discard(index)
        st["steps_done"] = sorted(steps)
    _update(tid, apply)


def resolve_path(path):
    """A fix removed `path`: close the open to-do items about it. A later scan reopens them if it's still there."""
    with _lock:
        data = _load()
        for st in data["tasks"].values():
            if st.get("kind") == "finding" and st.get("path") == path and not st.get("done_at"):
                st.update(done_at=time.time(), resolution="fixed")
        _save(data)


def set_done(tid, done, resolution="fixed"):
    if done and tid == CUT_ACCESS and open_watchers(_load()["tasks"]):
        raise Blocked("A possible token watcher is still open: isolate this computer and quarantine it before cutting off access.")

    def apply(st):
        if done:
            st.update(done_at=time.time(), resolution=resolution, reopened="")
            if st.get("kind") == "routine":
                st["steps_done"] = []          # start fresh next time it's due
        else:
            st.update(done_at=None, resolution=None)
    _update(tid, apply)
