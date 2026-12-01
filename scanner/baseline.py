#!/usr/bin/env python3
"""baseline - what changed on this computer since you last looked. Read-only apart from its own file in ~/.checkrepo/baseline.

Part of Ardvane (MIT License). Python 3.8+, no dependencies.

  baseline.py save [--update]     remember the places where code starts by itself, as they are now
  baseline.py diff [--json]       what was added, removed or changed since then, with a plain explanation of each
  baseline.py status [--json]     when the baseline was made, how, and whether its file was altered
  baseline.py check               the diff as lines for the daily check:  D|W|I <tab> message <tab> path <tab> baseline

What it watches (and nothing else): start-up items (macOS LaunchAgents and LaunchDaemons, Linux systemd user units, autostart
entries and cron, Windows Run keys, Startup folder and scheduled tasks), shell start-up files, the git settings that run a
program, and your AI-tool settings, hooks, MCP servers and prompt/script folders. It stores a fingerprint, the size, the
permissions and a one-line description of each item - never a file's contents, never a key or a password.

A baseline is "trusted as of now", not "proven clean": malware that was already here when you saved it is in the baseline.
A diff only says what changed; it never says the computer is safe. Run `ardvane scan` first, save when you trust the result.

Exit code (diff): 0 nothing changed, 1 a change that needs a look now, 2 changes to review, 3 no baseline or bad usage, 4 could not finish.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostcheck  # noqa: E402
import kitlib     # noqa: E402

HOME, IS_WIN, IS_MAC = kitlib.HOME, kitlib.IS_WIN, kitlib.IS_MAC
FOLDER = os.path.join(kitlib.DEST, "baseline")
STORE = os.path.join(FOLDER, "baseline.json")
PREVIOUS = os.path.join(FOLDER, "previous.json")        # the baseline before the last update: one step back
NOTICED = os.path.join(FOLDER, "noticed.json")          # when each change was first seen, until it is accepted
FORMAT = 1
OLD_AFTER_DAYS = 30
MAX_HASH = 16 * 1024 * 1024
MAX_TOOL_FILES = 1500                                   # files under the AI tools' folders (skills can be many)
OWN_ROUTINE = ("com.polinrider-survival-kit.daily-check", "polinrider-survival-kit daily check")
RC_BLOCK = re.compile(r"# >>> polinrider-survival-kit >>>.*?# <<< polinrider-survival-kit <<<\n?", re.S)
SHELL_NAMES = hostcheck.SHELL_FILES + (".bash_login", ".bash_logout", ".zlogin")
SOURCE_RE = re.compile(r"^\s*(?:source|\.)\s+[\"']?([^\s\"';&|]+)", re.M)

HONEST = ("A baseline is trusted as of the day it was saved, not proven clean: anything already on this computer then is in it. "
          "A diff lists changes; it never says the computer is safe.")
CLASSES = {"startup": "start-up items", "shell": "shell start-up files", "git": "git settings that run programs", "ai": "AI-tool settings"}
SEVERITY = {"high": 3, "medium": 2, "low": 1}


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def record(cls, kind, key, path="", digest="", size=0, mode=None, summary="", flags=()):
    return {"class": cls, "kind": kind, "key": kitlib.scrub(key, 300), "path": kitlib.tilde(path), "sha256": digest, "size": size, "mode": mode,
            "summary": kitlib.scrub(" ".join(str(summary).split()), 200), "flags": sorted(flags)}


def file_digest(path):
    """(sha256, size, mode) of a file, with 'unreadable' as the digest when it can't be read. Only the first 16 MB are hashed."""
    try:
        st = os.stat(path)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            h.update(f.read(MAX_HASH))
        return h.hexdigest(), st.st_size, None if IS_WIN else format(st.st_mode & 0o777, "04o")
    except OSError:
        return "unreadable", 0, None


def file_record(cls, kind, path, summary="", flags=(), key=None):
    digest, size, mode = file_digest(path)
    return record(cls, kind, key or kitlib.tilde(path), path, digest, size, mode, summary, flags)


def files_in(folder, suffixes=None):
    return sorted(os.path.join(folder, n) for n in (os.listdir(folder) if os.path.isdir(folder) else [])
                  if (suffixes is None or n.endswith(suffixes)) and os.path.isfile(os.path.join(folder, n)))


def command_flags(command):
    return {"runs-hidden-or-downloaded-code"} if hostcheck.suspicious_command(command) else set()


def code_flags(text):
    """The flag for start-up text that downloads code and runs it."""
    return {"runs-hidden-or-downloaded-code"} if hostcheck.FETCH_RUN_RE.search(text) else set()


def own(path_or_name):
    return any(label in str(path_or_name) for label in OWN_ROUTINE)


# ---------------------------------------------------------------- collectors: each returns (records, notes)
def cron_records():
    try:
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return [], ["cron could not be read (no `crontab` command)"]
    lines = [l.strip() for l in r.stdout.splitlines() if r.returncode == 0 and l.strip() and not l.lstrip().startswith("#")]
    return [record("startup", "cron job", "cron:" + sha(l)[:16], "", sha(l), len(l), None, l, command_flags(l)) for l in lines], []


def startup_mac():
    recs = []
    for folder, kind in ((os.path.join(HOME, "Library", "LaunchAgents"), "LaunchAgent"), ("/Library/LaunchAgents", "LaunchAgent (all users)"),
                         ("/Library/LaunchDaemons", "LaunchDaemon (runs as root)")):
        for path in files_in(folder, ".plist"):
            cmd = hostcheck._plist_command(path)
            recs.append(file_record("startup", kind, path, cmd, command_flags(cmd)))
    more, notes = cron_records()
    return recs + more, notes + ["Login Items in System Settings are not read (macOS keeps them in a private database)"]


def startup_linux():
    recs = []
    for sub, suffixes, kind, field in ((".config/systemd/user", (".service", ".timer"), "systemd user unit", "Exec"),
                                       (".config/autostart", (".desktop",), "autostart entry", "Exec")):
        for path in files_in(os.path.join(HOME, *sub.split("/")), suffixes):
            cmds = re.findall(r"^\s*%s\w*\s*=\s*(.+)$" % field, hostcheck._read_text(path), re.M)
            recs.append(file_record("startup", kind, path, " ; ".join(cmds), command_flags(" ; ".join(cmds))))
    more, notes = cron_records()
    return recs + more, notes + ["systemd system services and /etc/cron.* are not read"]


def _winreg():
    try:
        import winreg
        return winreg
    except ImportError:
        return None


def registry_run_values(winreg, hive, subkey):
    """[(name, command)] of one Run key; [] when it does not exist."""
    try:
        with winreg.OpenKey(hive, subkey) as key:
            return [(name, str(data)) for name, data, _ in (winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1]))]
    except OSError:
        return []


def scheduled_tasks():
    """[(task name, program)] outside \\Microsoft\\, from `schtasks /query /fo CSV /v` (columns by position: the headers are translated)."""
    import csv
    import io
    r = subprocess.run(["schtasks", "/query", "/fo", "CSV", "/v", "/nh"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    rows = [row for row in csv.reader(io.StringIO(r.stdout)) if len(row) > 8]
    return sorted({(row[1], row[8]) for row in rows if not row[1].startswith("\\Microsoft\\")})


def startup_windows():
    recs, notes = [], []
    winreg = _winreg()
    if winreg:
        for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                for name, cmd in registry_run_values(winreg, hive, sub):
                    key = f"{label}\\{sub.rsplit(chr(92), 1)[1]}\\{name}"
                    recs.append(record("startup", "Run key", key, "", sha(cmd), len(cmd), None, f"{name} = {cmd}", command_flags(cmd)))
    else:
        notes.append("Run keys could not be read (no registry access)")
    startup = os.path.join(os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    recs += [file_record("startup", "Startup folder item", p) for p in files_in(startup)]
    try:
        recs += [record("startup", "scheduled task", name, "", sha(program), len(program), None, program, command_flags(program))
                 for name, program in scheduled_tasks()]
    except (OSError, subprocess.SubprocessError):
        notes.append("scheduled tasks could not be read (`schtasks` failed)")
    return recs, notes + ["Services, WMI event subscriptions, Winlogon and Image File Execution Options are not read"]


def sourced_files(text):
    """Existing files a shell start-up file loads with `source` / `.` (one level): that is where a payload can hide."""
    found = []
    for ref in SOURCE_RE.findall(text):
        path = os.path.normpath(os.path.expandvars(ref.replace("~", HOME, 1) if ref.startswith("~") else ref))
        if os.path.isfile(path) and path not in found:
            found.append(path)
    return found


def shell_files():
    docs = os.path.join(HOME, "Documents")
    names = [os.path.join(HOME, n) for n in SHELL_NAMES]
    names += [os.path.join(HOME, ".config", "fish", "config.fish")]
    names += [os.path.join(docs, d, p) for d in ("PowerShell", "WindowsPowerShell") for p in ("Microsoft.PowerShell_profile.ps1", "profile.ps1")]
    return [p for p in names if os.path.isfile(p)]


def shell_records():
    recs = []
    for path in shell_files():
        text = RC_BLOCK.sub("", hostcheck._read_text(path, MAX_HASH)).rstrip()      # Ardvane's own block is not a change
        st = os.stat(path)
        recs.append(record("shell", "shell start-up file", kitlib.tilde(path), path, sha(text), len(text), None if IS_WIN else format(st.st_mode & 0o777, "04o"), "", code_flags(text)))
        recs += [file_record("shell", "file loaded by a shell start-up file", p, f"loaded from {kitlib.tilde(path)}", code_flags(hostcheck._read_text(p, MAX_HASH)))
                 for p in sourced_files(text)]
    return recs, ["PATH order and shell functions are not read; only the start-up files and the files they load"]


GIT_RISKS = (
    (r"core\.hookspath", "medium", "git runs the hooks in this folder in every repository, so whoever controls it controls what runs on each commit and push."),
    (r"core\.(?:fsmonitor|sshcommand|askpass|gitproxy|pager|editor)", "medium", "git runs this program whenever it does something ordinary, with your permissions."),
    (r"init\.templatedir", "medium", "every `git init` and `git clone` copies hooks from this folder into the new repository."),
    (r"credential(?:\..+)?\.helper", "medium", "this program receives your git passwords and tokens."),
    (r"gpg(?:\..+)?\.program", "medium", "git runs this program to sign commits."),
    (r"url\..+\.(?:push)?insteadof", "medium", "git quietly sends requests meant for one address to another."),
    (r"(?:filter\..+\.(?:clean|smudge|process)|(?:diff|merge)\..+\.(?:textconv|command|driver))", "medium", "git runs this program on files in your repositories."),
    (r"include(?:if\..+)?\.path", "low", "git reads more settings from that file, so what it holds counts as part of your git settings."),
)


def git_records():
    try:
        r = subprocess.run(["git", "config", "--global", "--includes", "--list", "-z"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None, "git could not be run"
    recs, seen, templates, includes = [], {}, [], []
    for entry in r.stdout.split("\0") if r.returncode == 0 else []:
        name, _, value = entry.partition("\n")
        watched = any(re.fullmatch(rx, name, re.I) for rx, _, _ in GIT_RISKS) or (re.fullmatch(r"alias\..+", name, re.I) and value.startswith("!"))
        if not watched:
            continue
        seen[name] = seen.get(name, 0) + 1
        key = name if seen[name] == 1 else f"{name}[{seen[name]}]"
        recs.append(record("git", "git setting", key, "", sha(value), len(value), None, f"{name} = {value}", command_flags(value)))
        if name.lower() == "init.templatedir":
            templates.append(value)
        if re.fullmatch(r"include(?:if\..+)?\.path", name, re.I):
            includes.append(value)
    for value in templates:
        folder = os.path.join(os.path.expanduser(value), "hooks")
        recs += [file_record("git", "git template hook", p, "copied into every new repository") for p in files_in(folder)]
    recs += [file_record("git", "git settings file", os.path.expanduser(v)) for v in includes if os.path.isfile(os.path.expanduser(v))]
    return recs, ""


AI_TOOL_FOLDERS = ((".claude", ("commands", "agents", "hooks", "skills")), (".cursor", ("rules", "hooks")), (".gemini", ("commands", "extensions")),
                   (".codex", ("prompts", "hooks")), (".codeium/windsurf", ("global_workflows", "rules")))


def ai_records():
    import surface
    recs = []
    for path, how in surface.user_files():
        recs.append(file_record("ai", "AI-tool settings file" if how == "agent" else "AI-tool instructions file" if how == "instructions" else "editor settings file", path))
    report = surface.user_report()
    counts = {}
    for e in (e for e in report["entries"] if e["kind"] != "AI instructions"):     # the file's own record covers those
        base = (e["where"], e["kind"], e["name"])
        counts[base] = counts.get(base, 0) + 1
        key = " | ".join(base) + ("" if counts[base] == 1 else f" #{counts[base]}")
        flags = command_flags(e["command"]) | ({"scanner-danger"} if e["verdict"] == "danger" else {"scanner-warning"} if e["verdict"] == "warning" else set())
        recs.append(record("ai", e["kind"], key, "", sha(e["command"] + e["name"]), len(e["command"]), None, f"{e['name']}: {e['command']}", flags))
    notes, total = [], 0
    for tool, subs in AI_TOOL_FOLDERS:
        for sub in subs:
            for dp, dns, fns in os.walk(os.path.join(HOME, *tool.split("/"), sub)):
                dns[:] = sorted(d for d in dns if d != ".git" and not os.path.islink(os.path.join(dp, d)))
                for fn in sorted(fns):
                    total += 1
                    if total <= MAX_TOOL_FILES:
                        recs.append(file_record("ai", "AI-tool prompt or script", os.path.join(dp, fn)))
    if total > MAX_TOOL_FILES:
        notes.append(f"only the first {MAX_TOOL_FILES} of {total} files in your AI tools' folders were recorded")
    return recs, notes + ["Copilot, Cline, Roo, Continue and Amazon Q settings, and installed AI-tool plugins, are not read"]


def collect():
    """(records, not_checked, notes): every class is collected on its own, so one that fails is reported as not checked
    and its items are never mistaken for 'removed'."""
    startup = startup_windows if IS_WIN else startup_mac if IS_MAC else startup_linux
    recs, not_checked, notes = [], {}, []
    for cls, fn in (("startup", startup), ("shell", shell_records), ("git", git_records), ("ai", ai_records)):
        try:
            found, more = fn()
        except Exception as e:
            not_checked[cls] = f"{e.__class__.__name__}: {e}"[:160]
            continue
        if found is None:
            not_checked[cls] = more
            continue
        recs += found
        notes += more if isinstance(more, list) else [more] if more else []
    return {f"{r['class']}|{r['kind']}|{r['key']}": r for r in recs}, not_checked, notes


# ---------------------------------------------------------------- the stored baseline
def digest_of(records):
    return hashlib.sha256(json.dumps(records, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def link(prev, action, when, digest):
    return hashlib.sha256(f"{prev}|{action}|{when}|{digest}".encode()).hexdigest()


def load():
    """The stored baseline, or None."""
    data = kitlib.read_json(STORE, {})
    return data if data.get("format") == FORMAT and isinstance(data.get("records"), dict) and isinstance(data.get("events"), list) else None


def chain_ok(base):
    """True when the stored records match the last event and every event links to the one before it."""
    prev = ""
    for e in base["events"]:
        try:
            if e["prev"] != prev or e["hash"] != link(prev, e["action"], e["time"], e["digest"]):
                return False
        except (KeyError, TypeError):
            return False
        prev = e["hash"]
    return bool(base["events"]) and base["events"][-1]["digest"] == digest_of(base["records"])


def head(base):
    return base["events"][-1]["hash"][:32] if base["events"] else ""


def store(records, not_checked, notes, action, accepted=0, old=None):
    now = round(time.time(), 3)
    events = (old or {}).get("events", [])
    prev = events[-1]["hash"] if events else ""
    digest = digest_of(records)
    event = {"time": now, "action": action, "records": len(records), "accepted": accepted, "digest": digest, "prev": prev,
             "hash": link(prev, action, now, digest)}
    base = {"format": FORMAT, "os": "windows" if IS_WIN else "mac" if IS_MAC else "linux", "created": (old or {}).get("created", now), "updated": now,
            "how": "ardvane baseline save" + (" --update" if action == "update" else ""), "statement": HONEST, "not_checked": not_checked, "notes": notes, "records": records,
            "events": events + [event]}
    os.makedirs(FOLDER, mode=0o700, exist_ok=True)
    if old:
        kitlib.write_json(PREVIOUS, old)
    kitlib.write_json(STORE, base)
    kitlib.write_json(NOTICED, {})
    return base


# ---------------------------------------------------------------- the diff and its explanations
START_KINDS = {"LaunchAgent", "LaunchAgent (all users)", "LaunchDaemon (runs as root)", "systemd user unit", "autostart entry", "cron job", "Run key",
               "Startup folder item", "scheduled task"}
AI_COMMAND_KINDS = {"MCP server", "AI hook", "AI status line", "AI key helper", "AI preload", "AI pre-approval"}


def git_risk(rec):
    name = rec["summary"].split(" = ", 1)[0]
    return next(((sev, why) for rx, sev, why in GIT_RISKS if re.fullmatch(rx, name, re.I)),
                ("low", "git runs this alias as a shell command (it starts with !)."))


def judge(change, old, new):
    """(severity, why) for one change, in plain words. Severity comes from what the item can do, not from its name."""
    rec = new or old
    kind, cls, flags = rec["kind"], rec["class"], set((new or {}).get("flags", ()))
    verb = {"added": "was added", "removed": "was removed", "changed": "changed"}[change]
    if "scanner-danger" in flags or ("runs-hidden-or-downloaded-code" in flags and change != "removed"):
        why = ("it downloads code and runs it, or runs a program from a hidden or temporary folder - the way malware keeps itself running"
               if "runs-hidden-or-downloaded-code" in flags else "Ardvane's scanner rules flag what it runs")
        return "high", f"This {kind} {verb}, and {why}. If you did not add it, treat it as a sign of malware."
    if own(rec["key"]) or own(rec["path"]):
        return ("medium", "Ardvane's own daily check is no longer scheduled, so nothing runs it.") if change == "removed" else \
            ("low", "This is Ardvane's own daily check.")
    if change == "removed":
        return "low", f"This {kind} was removed. If you did not remove it, find out what did."
    if cls == "startup":
        return "medium", (f"A {kind} {verb}. Items like this start by themselves, which is how malware stays on after a restart. "
                          "If you did not just install something, look at what it starts.")
    if cls == "shell":
        return "medium", (f"A file that runs every time you open a terminal {verb}. If you did not edit it, or install a tool that does, "
                          "check what it now contains.")
    if cls == "git":
        if kind != "git setting":
            return "medium", f"A {kind} {verb}: git reads it or copies it into new repositories."
        sev, why = git_risk(rec)
        return sev, f"A git setting {verb}: {why}"
    if kind in AI_COMMAND_KINDS:
        return "medium", f"An AI tool can run something by itself: a {kind} {verb}. Check what it runs."
    return "low", f"A file your AI tools read ({kind}) {verb}. Instructions and scripts there steer what an AI agent does."


def diff(base, now, not_checked):
    """Changes between the stored records and `now`, worst first. Classes that could not be read now are left out, never 'removed'."""
    skipped = set(not_checked) | set(base.get("not_checked", {}))
    old = {k: r for k, r in base["records"].items() if r["class"] not in skipped}
    new = {k: r for k, r in now.items() if r["class"] not in skipped}
    out = []
    for key in sorted(set(old) | set(new)):
        o, n = old.get(key), new.get(key)
        change = "added" if o is None else "removed" if n is None else "changed" if (o["sha256"], o["mode"], o["summary"]) != (n["sha256"], n["mode"], n["summary"]) else ""
        if change:
            sev, why = judge(change, o, n)
            rec = n or o
            out.append({"id": key, "change": change, "class": rec["class"], "kind": rec["kind"], "path": rec["path"] or rec["key"], "summary": rec["summary"],
                        "severity": sev, "why": why, "was": o["summary"] if o and change == "changed" else ""})
    return sorted(out, key=lambda c: (-SEVERITY[c["severity"]], c["class"], c["path"]))


def noticed(changes, record_them):
    """Add `first_noticed` to each change; with record_them, remember it until the changes are accepted."""
    seen = kitlib.read_json(NOTICED, {})
    now, fresh = time.time(), False
    for c in changes:
        stamp = c["id"] + "|" + c["change"] + "|" + sha(c["summary"])[:12]
        if stamp not in seen:
            seen[stamp], fresh = now, True
        c["first_noticed"] = seen[stamp]
    if record_them and fresh:
        os.makedirs(FOLDER, mode=0o700, exist_ok=True)
        kitlib.write_json(NOTICED, {s: t for s, t in seen.items() if any(s.startswith(c["id"]) for c in changes)})
    return changes


def status_of(base):
    if base is None:
        return {"exists": False, "statement": HONEST}
    age = (time.time() - base["updated"]) / 86400
    return {"exists": True, "created": base["created"], "updated": base["updated"], "how": base["how"], "os": base["os"], "records": len(base["records"]),
            "by_class": {c: sum(1 for r in base["records"].values() if r["class"] == c) for c in CLASSES}, "age_days": int(age), "old": age > OLD_AFTER_DAYS,
            "chain_ok": chain_ok(base), "head": head(base), "events": len(base["events"]), "not_checked": base.get("not_checked", {}),
            "notes": base.get("notes", []), "statement": HONEST}


def compare(record_them=False):
    """(status, changes, not_checked now) of this computer against the saved baseline; changes is None without a baseline."""
    base = load()
    status = status_of(base)
    if base is None:
        return status, None, {}
    now, not_checked, notes = collect()
    status["not_checked_now"] = not_checked
    status["notes"] = notes
    return status, noticed(diff(base, now, not_checked), record_them), not_checked


# ---------------------------------------------------------------- command line
def counts(changes):
    return {sev: sum(1 for c in changes if c["severity"] == sev) for sev in SEVERITY}


def describe_status(st):
    if not st["exists"]:
        return ["No baseline saved yet. `ardvane baseline save` records the start-up items, shell files, git settings and AI-tool settings on this computer.",
                HONEST]
    taken = time.strftime("%Y-%m-%d", time.localtime(st["updated"]))
    lines = [f"Baseline saved {taken} ({st['age_days']} days ago) by `{st['how']}` on {st['os']}: {st['records']} items ("
             + ", ".join(f"{n} {CLASSES[c]}" for c, n in st["by_class"].items()) + ").", HONEST, f"Its fingerprint: {st['head']} (copy it somewhere else to notice if the file is altered)."]
    if st["old"]:
        lines.append(f"This baseline is more than {OLD_AFTER_DAYS} days old: review `ardvane baseline diff`, then `ardvane baseline save --update` to refresh it.")
    if not st["chain_ok"]:
        lines.append("WARNING: the baseline file was changed outside Ardvane (its fingerprint chain is broken). Do not trust it; scan this computer, then save a new one.")
    lines += [f"Not checked when it was saved - {CLASSES.get(c, c)}: {why}" for c, why in st["not_checked"].items()]
    return lines


def describe_diff(st, changes):
    lines = describe_status(st)[:1] if st["exists"] else []
    if st.get("not_checked_now"):
        lines += [f"NOT CHECKED just now - {CLASSES[c]}: {why}. Changes there are not shown." for c, why in st["not_checked_now"].items()]
    if not changes:
        lines.append("Nothing changed in the places this baseline watches. That does not mean the computer is safe: other places are not watched, "
                     "and anything already present when the baseline was saved is in it.")
    for c in changes:
        stamp = time.strftime("%Y-%m-%d", time.localtime(c["first_noticed"]))
        lines += [f"[{c['severity'].upper()}] {c['change']}: {c['kind']} - {c['path']}", f"    {c['why']}", f"    first noticed {stamp}" + (f"; was: {c['was']}" if c["was"] else "")]
        if c["summary"] and c["change"] != "removed":
            lines.append(f"    now: {c['summary']}")
    return lines


def lines_for_daily_check(st, changes):
    """hostcheck's line format: level <tab> message <tab> path <tab> group."""
    if not st["exists"]:
        return []
    out = [("W", f"the baseline of this computer is {st['age_days']} days old - review `ardvane baseline diff`, then refresh it with `ardvane baseline save --update`", "")] if st["old"] else []
    if not st["chain_ok"]:
        out.append(("W", "the baseline file was changed outside Ardvane - do not trust it", ""))
    out += [("W", f"{CLASSES[c]} were NOT checked against the baseline: {why}", "") for c, why in st.get("not_checked_now", {}).items()]
    out += [("D" if c["severity"] == "high" else "W" if c["severity"] == "medium" else "I", f"{c['change']} since your baseline: {c['kind']} {c['path']} - {c['why']}", "")
            for c in changes or []]
    return out


def cmd_save(update):
    old = load()
    if old and not update:
        print("A baseline already exists. Look at what changed with `ardvane baseline diff`; if you accept it, run `ardvane baseline save --update`.", file=sys.stderr)
        return 3
    if update and not old:
        print("There is no baseline to update. Run `ardvane baseline save`.", file=sys.stderr)
        return 3
    records, not_checked, notes = collect()
    accepted = len(diff(old, records, not_checked)) if old else 0
    base = store(records, not_checked, notes, "update" if update else "save", accepted, old)
    kitlib.log_change("Baseline " + ("updated" if update else "saved"), "", f"{len(records)} items; {accepted} changes accepted" if update else f"{len(records)} items")
    print(f"Baseline saved: {len(records)} items, trusted as of now - not proven clean. Fingerprint: {head(base)}")
    if update:
        print(f"{accepted} change(s) accepted. The previous baseline is kept in {kitlib.tilde(PREVIOUS)}.")
    for c, why in not_checked.items():
        print(f"Not checked - {CLASSES[c]}: {why}")
    return 0


def main(argv):
    kitlib.safe_output()
    cmd, flags = (argv[0] if argv else ""), set(argv[1:])
    if cmd not in ("save", "diff", "status", "check") or flags - {"--update", "--json"} or ("--update" in flags and cmd != "save"):
        print(__doc__, file=sys.stderr)
        return 3
    try:
        if cmd == "save":
            return cmd_save("--update" in flags)
        if cmd == "status":
            st = status_of(load())
            print(json.dumps(st) if "--json" in flags else "\n".join(describe_status(st)))
            return 0
        st, changes, _ = compare(record_them=True)
    except Exception as e:      # a failure must never read as "nothing changed"
        print(f"baseline: could not finish ({e.__class__.__name__}: {e})", file=sys.stderr)
        return 4
    if changes is None:                         # no baseline: nothing to compare with (the daily check just skips it)
        if cmd != "check":
            print("\n".join(describe_status(st)), file=sys.stderr)
        return 0 if cmd == "check" else 3
    if cmd == "check":
        for level, text, path in lines_for_daily_check(st, changes):
            print(f"{level}\t{text}\t{path}\tbaseline")
        return 0
    print(json.dumps({"status": st, "changes": changes, "counts": counts(changes)}) if "--json" in flags else "\n".join(describe_diff(st, changes)))
    return 1 if counts(changes)["high"] else 2 if changes else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
