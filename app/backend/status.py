"""Read-only checks of which protections are switched on. Nothing here changes the system."""
import datetime
import json
import math
import os
import plistlib
import re
import shutil
import threading
import time

from . import kit, launcher
from .config import DEST, HOME, IS_MAC, IS_WIN, KIT, RC_MARKER, ROUTINE_LABEL, ROUTINE_TASK
from .system import run, same_path, sha256


def routine():
    """Daily check: {'available', 'on', 'time': 'HH:MM' | None}."""
    if IS_MAC:
        plist = os.path.join(HOME, "Library", "LaunchAgents", ROUTINE_LABEL + ".plist")
        try:
            with open(plist, "rb") as f:
                interval = plistlib.load(f).get("StartCalendarInterval") or {}
            return {"available": True, "on": True,
                    "time": "%02d:%02d" % (int(interval.get("Hour", 9)), int(interval.get("Minute", 0)))}
        except (OSError, ValueError, plistlib.InvalidFileException):
            return {"available": True, "on": False, "time": None}
    if IS_WIN:
        code, out = run(["schtasks", "/Query", "/TN", ROUTINE_TASK, "/XML"], timeout=20)
        if code != 0:
            return {"available": True, "on": False, "time": None}
        m = re.search(r"<StartBoundary>[^T<]*T(\d{2}):(\d{2})", out)
        return {"available": True, "on": True, "time": f"{m.group(1)}:{m.group(2)}" if m else None}
    return {"available": False, "on": False, "time": None}


def editors():
    """VS Code / Cursor / Windsurf user settings: automatic tasks off and Workspace Trust on?"""
    if IS_WIN:
        base = lambda e: os.path.join(os.environ.get("APPDATA", ""), e, "User")
        names = ("Code", "Cursor", "Windsurf")
    elif IS_MAC:
        base = lambda e: os.path.join(HOME, "Library", "Application Support", e, "User")
        names = ("Code", "Cursor", "Windsurf")
    else:
        base = lambda e: os.path.join(HOME, ".config", e, "User")
        names = ("Code", "Cursor")
    result = []
    for name in names:
        folder = base(name)
        if not os.path.isdir(folder):
            continue
        try:
            with open(os.path.join(folder, "settings.json"), encoding="utf-8") as f:
                text = f.read()
        except OSError:
            text = ""
        result.append({
            "editor": "VS Code" if name == "Code" else name,
            "auto_tasks_off": bool(re.search(r'"task\.allowAutomaticTasks"\s*:\s*"off"', text)),
            "trust_on": not re.search(r'"security\.workspace\.trust\.enabled"\s*:\s*false', text),
        })
    return result


def in_shell_profile(token):
    """Is `token` inside the installer's marked block in one of your shell profiles?"""
    profiles = [os.path.join(HOME, n) for n in (".zshrc", ".bashrc", ".bash_profile")]
    if IS_WIN:
        docs = os.path.join(HOME, "Documents")
        profiles += [os.path.join(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
                     os.path.join(docs, "PowerShell", "Microsoft.PowerShell_profile.ps1")]
    for p in profiles:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        if RC_MARKER in text and token in text:
            return True
    return False


def npm_scripts_blocked():
    """True / False, or None when npm isn't installed."""
    npm = shutil.which("npm")
    if not npm:
        return None
    code, out = run([npm, "config", "get", "ignore-scripts"], timeout=20)
    return code == 0 and out.strip().splitlines()[-1:] == ["true"]


_cache = {"at": 0.0, "value": None}
_cache_lock = threading.Lock()
CACHE_SECONDS = 10


def invalidate():
    """Forget the cached status (call after anything that changes protection)."""
    with _cache_lock:
        _cache["value"] = None


def protection():
    """Protection status, cached for a few seconds: it runs git and npm, and the UI asks often."""
    with _cache_lock:
        if _cache["value"] is not None and time.time() - _cache["at"] < CACHE_SECONDS:
            return _cache["value"]
    value = _protection()
    with _cache_lock:
        _cache.update(at=time.time(), value=value)
    return value


def _protection():
    installed = os.path.isfile(os.path.join(DEST, "checkrepo.py"))
    code, hooks_path = run(["git", "config", "--global", "--get", "core.hooksPath"], timeout=10)
    hooks_path = hooks_path.strip() if code == 0 else ""
    hooks = installed and same_path(hooks_path, os.path.join(DEST, "hooks"))
    rt = routine()
    return {
        "installed": installed,
        "up_to_date": installed and sha256(os.path.join(DEST, "checkrepo.py")) == sha256(os.path.join(KIT, "scanner", "checkrepo.py")),
        "hooks": hooks,
        "hooks_other": hooks_path if hooks_path and not hooks else "",
        "safeclone": in_shell_profile("safeclone"),
        "safeinstall": in_shell_profile("ArdvaneSafeInstall") or in_shell_profile("__ardvane_safe_install"),
        "npm": npm_scripts_blocked(),
        "editors": editors(),
        "routine": rt,
        "health": health(rt=rt),
        "launcher": launcher.installed(),
        "git": bool(shutil.which("git")),
    }


# ------------------------------------------------------------------------------------------------ is the checking itself working?
DAILY_STATUS = os.path.join(DEST, "daily-status.json")    # written by the daily check script after every run
STALE_DAYS = 2            # the daily check is "not running" after this many days without a run
FEED_OLD_DAYS = 14        # the detection list is "old" after this many days


def _daily_status():
    """The daily check's own note about its last run: {time, verdict, hostcheck_ok, feed_ok}, or None when missing, unreadable or odd."""
    try:
        with open(DAILY_STATUS, encoding="utf-8") as f:
            data = json.load(f)
        t = data["time"]
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or t <= 0:
            return None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    hc = data.get("hostcheck_ok")
    return {"time": float(t), "verdict": str(data.get("verdict", ""))[:20],
            "hostcheck_ok": hc if isinstance(hc, bool) else None,
            "feed_ok": data.get("feed_ok") if isinstance(data.get("feed_ok"), bool) else None}


def _feed_health(now):
    """{known, published, age_days, line}: how old the detection list on this computer is."""
    try:
        feed = kit.module("feed")
        cached = feed.cached()
    except Exception:                                     # a broken feed module must never break the dashboard
        return {"known": False, "published": "", "age_days": None, "line": ""}
    if not cached:
        return {"known": False, "published": "", "age_days": None, "line": ""}
    age = None
    fn = getattr(feed, "age_days", None)
    if callable(fn):
        try:
            age = fn()
        except Exception:
            age = None
    if age is None:
        try:
            day = datetime.datetime.strptime(str(cached.get("published", ""))[:10], "%Y-%m-%d")
            age = max(0, int((now - day.replace(tzinfo=datetime.timezone.utc).timestamp()) // 86400))
        except ValueError:
            age = None
    line = ""
    fn = getattr(feed, "status_line", None)
    if callable(fn):
        try:
            line = str(fn())
        except Exception:
            line = ""
    return {"known": True, "published": cached.get("published", ""), "age_days": age, "line": line}


def health(now=None, rt=None):
    """Is the checking itself working? Compares what should be happening (daily check on, a current detection list)
    with what the daily check last reported. `problems` is empty only when nothing looks wrong."""
    now = time.time() if now is None else now
    rt = routine() if rt is None else rt
    last = _daily_status()
    days = None if last is None else max(0, int((now - last["time"]) // 86400))
    feed = _feed_health(now)
    problems = []
    if rt["on"] and days is not None and days > STALE_DAYS:
        problems.append("daily_stale")
    if last is not None and last["hostcheck_ok"] is False:
        problems.append("hostcheck_failed")
    if feed["age_days"] is not None and feed["age_days"] > FEED_OLD_DAYS:
        problems.append("feed_old")
    return {"routine_on": rt["on"], "routine_available": rt["available"],
            "last_run": last["time"] if last else None, "days_since": days,
            "last_verdict": last["verdict"] if last else None,
            "hostcheck_ok": last["hostcheck_ok"] if last else None, "feed": feed, "problems": problems}
