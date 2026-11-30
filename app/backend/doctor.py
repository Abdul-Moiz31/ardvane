"""`ardvane doctor`: what is installed and switched on, in plain lines to paste into a bug report.

Read-only. It prints versions, which protections are on, and whether Docker and the GitHub CLI exist. It never prints a
user name, a repository name or a token. A path under your home folder is shown as ~/..., and a path anywhere else is
replaced by a description, so nothing that identifies you or your computer is left. It does not call GitHub (it only asks
whether `gh` is there, not who is signed in).
"""
import os
import json
import platform
import shutil
import sys
import time

from . import kit, status
from .config import HOME, INSTALLED, OS_NAME, VERSION


def anonymous(path):
    """A path that is safe to paste: ~/... under your home folder, a description for anything else (it may carry a user name)."""
    path = str(path)
    home = os.path.normpath(HOME)
    norm = os.path.normpath(path)
    if norm == home:
        return "~"
    if norm.startswith(home + os.sep):
        return "~" + os.sep + os.path.relpath(norm, home)
    return "a folder outside your home folder"


def _yes(v):
    return "on" if v else "off"


def gather():
    """[(section, label, value, level)] with level 'ok', 'warn' or 'info'."""
    hc = kit.module("hostcheck")
    sb = kit.module("sandbox")
    fd = kit.module("feed")
    rows = []
    add = lambda sec, label, value, level="info": rows.append((sec, label, str(value), level))
    add("Ardvane", "version", f"{VERSION} ({'installed command' if INSTALLED else 'run from a folder'})")
    add("Ardvane", "system", f"{OS_NAME} {platform.release()}, Python {platform.python_version()}")
    p = status.protection()
    add("Protection", "installed", _yes(p["installed"]), "ok" if p["installed"] else "warn")
    if p["installed"]:
        add("Protection", "up to date with this version", _yes(p["up_to_date"]), "ok" if p["up_to_date"] else "warn")
    add("Protection", "git hooks (scan on clone, checkout, commit)", _yes(p["hooks"]) + (f" (another hooks folder is set: {anonymous(p['hooks_other'])})" if p["hooks_other"] else ""),
        "ok" if p["hooks"] else "warn")
    add("Protection", "safe clone", _yes(p["safeclone"]), "ok" if p["safeclone"] else "warn")
    add("Protection", "safe install", _yes(p["safeinstall"]), "ok" if p["safeinstall"] else "warn")
    if p["npm"] is not None:
        add("Protection", "npm install scripts blocked", _yes(p["npm"]), "ok" if p["npm"] else "warn")
    r = p["routine"]
    if r["available"]:
        add("Protection", "daily check", f"on at {r['time']}" if r["on"] else "off", "ok" if r["on"] else "warn")
    for e in p["editors"]:
        ok = e["auto_tasks_off"] and e["trust_on"]
        add("Editors", e["editor"], f"automatic tasks {'off' if e['auto_tasks_off'] else 'not set to off'}, Workspace Trust {'on' if e['trust_on'] else 'off'}",
            "ok" if ok else "warn")
    v = hc.installed_git_version()
    if v is None:
        add("Tools", "git", "not found", "warn")
    else:
        state = hc.git_patch_state(v)
        add("Tools", "git", ".".join(map(str, v)) + ("" if state == "ok" else " (needs updating: see `ardvane scan`)"), "ok" if state == "ok" else "warn")
    feed = fd.cached()
    add("Tools", "detection list", f"from {feed['published'] or 'an unknown date'}" if feed else "not downloaded yet (`ardvane update-detections`)",
        "ok" if feed else "warn")
    add("Tools", "GitHub CLI (gh)", "found" if shutil.which("gh") else "not found (GitHub checks use the public API, with lower limits)")
    exe, ready, _ = sb.runtime()
    if exe:
        endpoint = sb.engine_endpoint(exe)
        local = sb.endpoint_is_local(endpoint)
        add("Sandbox", "container engine", f"{exe}, {'running' if ready else 'installed but not running'}" + ("" if local else ", pointing at another computer"),
            "ok" if ready and local else "warn")
        add("Sandbox", "image", sb.DEFAULT_IMAGE.split("@")[0] + (" (pinned)" if "@" in sb.DEFAULT_IMAGE else " (not pinned)"),
            "ok" if "@" in sb.DEFAULT_IMAGE else "warn")
    else:
        add("Sandbox", "container engine", "not installed (Docker Desktop or Podman)")
    changes = kit.module("kitlib").read_changes()
    add("Activity", "changes Ardvane has recorded", f"{len(changes)}" + (f", last {time.strftime('%Y-%m-%d', time.localtime(changes[-1]['time']))}" if changes else ""))
    return rows


def main(argv):
    rows = gather()
    if "--json" in argv:
        print(json.dumps([{"section": s, "label": l, "value": v, "level": lv} for s, l, v, lv in rows]))
        return 0
    section = None
    for sec, label, value, level in rows:
        if sec != section:
            print(("\n" if section else "") + sec)
            section = sec
        print(f"  {'✅' if level == 'ok' else '⚠️ ' if level == 'warn' else '·'}  {label}: {value}")
    warns = sum(1 for r in rows if r[3] == "warn")
    print(f"\n{warns} thing{'s' if warns != 1 else ''} to look at." if warns else "\nEverything checked looks right.")
    print("Nothing above contains a secret, a user name or a path outside your home folder: it is safe to paste into a bug report.")
    return 0
