#!/usr/bin/env python3
"""autofix — fix what the kit can fix safely, with undo. Part of Ardvane (MIT License).

Python 3.8+, standard library only.

Safety rules
  * Nothing is ever deleted. Malware is MOVED to ~/.checkrepo/quarantine (with a record of where it came from) and
    made non-executable, so it is kept as evidence and can be restored.
  * Every fix is recorded in ~/.checkrepo/fixes.json and can be undone (except stopping a process).
  * Fixes only act on targets this tool detects itself: a fixed list of known malware locations
    (lists/malware-paths.txt), exact malware file names, the editor/npm/git settings the kit manages, and project
    folders that checkrepo still flags as DANGER at the moment of the fix. A path is never taken from text inside a
    scanned file, a symlink is moved as a link (never followed), and protected folders (~/.ssh, keychains, the home
    folder itself, …) are refused.
  * Each fix is checked afterwards: the problem must no longer be detected.
  * "Automatic" only applies fixes marked auto-safe (the kit's own settings and known malware locations).
    "Automatic, including malware" also removes everything this tool finds that can be undone - malware files and
    folders, malicious editor extensions, the code malware injected into project files - and stops malware processes.
    Moving a whole project is never automatic. Both modes run only when the user chose them in Settings.
  * Inside a project, only the parts checkrepo flags right now are touched: an injected line is cut out, a malware
    file is quarantined, a worm's install script is removed. The original file is kept in quarantine for undo.

Usage
  autofix.py list [--json]                 what can be fixed right now
  autofix.py fix ID [--project DIR] [--json]   apply one fix (as a person, from the dashboard or terminal)
  autofix.py auto [--project DIR ...] [--json]   apply the fixes the chosen mode allows (used by the daily check)
  autofix.py undo HISTORY_ID [--force] [--json]   undo a fix (--force even if you edited the file since)
  autofix.py history [--json]
Exit code: 0 ok, 1 a fix failed, 3 usage error / refused.
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kitlib import DEST, HOME, IS_MAC, IS_WIN, find, load_checkrepo, read_json, safe_output, setting, write_json  # noqa: E402

QUARANTINE = os.path.join(DEST, "quarantine")
HISTORY = os.path.join(DEST, "fixes.json")
MODES = ("ask", "auto", "all", "off")
DEFAULT_MODE = "ask"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Never moved, whatever a list or a scan says (compared after resolving the parent folder)
PROTECTED = [HOME, DEST, os.path.join(HOME, ".ssh"), os.path.join(HOME, ".gnupg"), os.path.join(HOME, ".aws"),
             os.path.join(HOME, ".config", "gh"), os.path.join(HOME, "Library", "Keychains"),
             os.path.join(HOME, "Library"), os.path.join(HOME, "Documents"), os.path.join(HOME, "Desktop"),
             os.path.join(HOME, "Downloads"), os.path.join(HOME, "AppData")]
# Exact file names that only the malware uses (searched 2 levels deep in these folders)
MALWARE_NAMES = {"SvcHostUpdate.py", "SvcHostUpdate.js", "MicrosoftCLROptimization.vbs", "MicrosoftSystem64.exe"}
NAME_ROOTS = ([os.environ.get(v, "") for v in ("TEMP", "APPDATA", "LOCALAPPDATA")] if IS_WIN else [])
# Names the malware runs under. A process only counts when the program (or the script it runs) is called this - a command that
# merely MENTIONS a name (a search, an editor, an assistant's prompt, ssh) never does.
PROCESS_RE = re.compile(r"MicrosoftSystem64|SvcHostUpdate|MicrosoftCLROptimization|tg14xq|gh-token-monitor|kitty-monitor"
                        r"|bun_environment\.js|tanstack_runner\.js|router_runtime\.js", re.I)
EXACT_STEMS = {"microsoftsystem64", "svchostupdate", "microsoftclroptimization", "tg14xq", "gh-token-monitor", "kitty-monitor"}
EXACT_FILES = {"bun_environment.js", "tanstack_runner.js", "router_runtime.js"}
FONT_EXT = (".eot", ".woff", ".woff2", ".ttf", ".otf", ".llf")
INTERPRETER_RE = re.compile(r"(?:node|nodejs|bun|deno|python[\d.]*|pythonw|py|ruby|perl|php|sh|bash|zsh|dash|ksh|fish|pwsh|powershell|cscript|wscript)")
# interpreter options that take a value, and ones after which there is no script file (code on the command line)
VALUE_OPTS = {"-r", "--require", "--import", "--loader", "-W", "-X", "--experimental-loader"}
CODE_OPTS = {"-c", "-e", "-p", "-m", "-pe", "--eval", "--print", "-command", "-encodedcommand"}
# A command whose program is one of these only mentions a malware name (someone searching or reading), it isn't malware
TEXT_TOOLS = {"grep", "egrep", "rg", "ag", "ack", "less", "more", "cat", "head", "tail", "vi", "vim", "nvim", "nano", "emacs", "code", "find", "findstr", "select-string"}
# a shell started with -c only wraps another command (a terminal, an AI assistant, a script): what it runs is listed as its own
# process, so a malware name in the wrapper's text is somebody typing it, not the malware
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "pwsh", "powershell", "cmd"}
EDITORS = ("Code", "Cursor", "Windsurf")
EDITOR_NAMES = {"Code": "VS Code", "Cursor": "Cursor", "Windsurf": "Windsurf"}


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
        out = (r.stdout or "").strip()
        if r.returncode != 0 and (r.stderr or "").strip():      # say why it failed: a bare "git config failed" can't be acted on
            out = (out + "\n" + r.stderr.strip()).strip()
        return r.returncode, out
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def short(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def pretty(path):
    return "~" + path[len(HOME):] if path.startswith(HOME + os.sep) else path


def fix(fid, kind, title, detail, auto, target="", changes=(), undo=True, clean=None, how=""):
    """auto: safe enough for "Automatic". clean: removes malware, so it runs in "Automatic, including malware"."""
    return {"id": fid, "kind": kind, "title": title, "detail": detail, "auto": auto, "target": target,
            "changes": list(changes), "undoable": undo, "clean": auto if clean is None else clean, "how": how}


# ---------------------------------------------------------------------------------------------- safety
def _inside(path, folder):
    path, folder = os.path.normcase(path), os.path.normcase(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def check_movable(path):
    """Raise ValueError unless `path` may be moved to quarantine. Symlinks are judged (and moved) as links."""
    p = os.path.abspath(path)
    if not os.path.lexists(p):
        raise ValueError(f"{pretty(p)} no longer exists")
    _check_place(p)


def _check_place(p):
    """The location rules of check_movable (the path itself need not exist): not protected, inside home / temp."""
    resolved = os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
    if not os.path.islink(p):
        resolved = os.path.realpath(p)
    for candidate in {p, resolved}:
        for protected in PROTECTED:
            if os.path.normcase(candidate) == os.path.normcase(os.path.realpath(protected)) or os.path.normcase(candidate) == os.path.normcase(protected):
                raise ValueError(f"refusing to move a protected folder: {pretty(candidate)}")
        for secret in (".ssh", ".gnupg", ".aws", "Keychains"):
            for base in (HOME, os.path.realpath(HOME)):
                if _inside(candidate, os.path.join(base, secret)) or _inside(candidate, os.path.join(base, "Library", secret)):
                    raise ValueError(f"refusing to touch {pretty(candidate)}")
    allowed = [HOME, os.path.realpath(HOME), tempfile.gettempdir(), os.path.realpath(tempfile.gettempdir()), "/tmp", "/private/tmp"]
    allowed += [os.environ.get(v, "") for v in ("LOCALAPPDATA", "APPDATA", "TEMP") if os.environ.get(v)]
    if not any(a and _inside(resolved, a) for a in allowed):
        raise ValueError(f"refusing to move something outside your home or temp folder: {pretty(resolved)}")
    if _inside(resolved, DEST) or _inside(resolved, os.path.realpath(DEST)):
        raise ValueError("refusing to move the kit's own files")


# ---------------------------------------------------------------------------------------------- detection
def known_paths():
    """(path, auto) for this system from lists/malware-paths.txt."""
    listing = find("lists", "malware-paths.txt")
    system = "windows" if IS_WIN else "mac" if IS_MAC else "linux"
    out = []
    try:
        with open(listing, encoding="utf-8") as f:
            for line in f:
                parts = line.split("#", 1)[0].split(None, 2)
                if len(parts) != 3:
                    continue
                scope, mode, path = parts
                if scope == "all" or scope == system or (scope == "unix" and not IS_WIN):
                    path = os.path.expandvars(os.path.expanduser(path.strip()))
                    if "%" not in path and "$" not in path:      # an unset variable must never become a relative path
                        out.append((os.path.normpath(path.replace("/", os.sep) if IS_WIN else path), mode == "auto"))
    except (OSError, TypeError):
        pass
    return out


def editor_settings():
    for name in EDITORS:
        if IS_WIN:
            folder = os.path.join(os.environ.get("APPDATA", ""), name, "User")
        elif IS_MAC:
            folder = os.path.join(HOME, "Library", "Application Support", name, "User")
        else:
            folder = os.path.join(HOME, ".config", name, "User")
        if os.path.isdir(folder):
            yield name, os.path.join(folder, "settings.json")


def _read_settings(path):
    """dict, or None when the file has comments / trailing commas (then it's left for the person to edit)."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    try:
        value = json.loads(text or "{}")
        return value if isinstance(value, dict) else None
    except ValueError:
        return None


EDITOR_FIX = {"task.allowAutomaticTasks": "off", "security.workspace.trust.enabled": True}


def detect_editors():
    out = []
    for name, path in editor_settings():
        d = _read_settings(path)
        if d is None:
            continue
        wrong = {k: v for k, v in EDITOR_FIX.items() if d.get(k) != v and not (k == "security.workspace.trust.enabled" and k not in d)}
        if wrong:
            out.append(fix("editor:" + name, "editor", f"Make {EDITOR_NAMES[name]} safe to open projects in",
                           "Any folder you open can run code automatically with the current settings.", True, path,
                           [f'set "{k}": {json.dumps(v)}' for k, v in wrong.items()] + ["the original file is backed up first"]))
    return out


def npm_path():
    return shutil.which("npm")


def detect_npm():
    npm = npm_path()
    if not npm:
        return []
    code, out = run([npm, "config", "get", "ignore-scripts"])
    if code != 0 or out.splitlines()[-1:] == ["true"]:
        return []
    return [fix("npm", "npm", "Block npm install scripts", "Packages can run code on your computer while they install.", True, "",
                ["npm config set ignore-scripts true"])]


def detect_hooks():
    hooks = os.path.join(DEST, "hooks")
    if not (os.path.isfile(os.path.join(DEST, "hooks-enabled")) and os.path.isfile(os.path.join(hooks, "dispatch"))):
        return []
    code, current = run(["git", "config", "--global", "--get", "core.hooksPath"])
    if os.path.normcase(os.path.normpath(current or "")) == os.path.normcase(os.path.normpath(hooks)):
        return []
    return [fix("git-hooks", "hooks", "Switch the git protection back on", "Something turned off the kit's git hooks, so clones and pushes aren't checked.",
                True, "", [f"git config --global core.hooksPath {hooks}"])]


def detect_paths():
    out = []
    for path, auto in known_paths():
        if os.path.lexists(path):
            out.append(fix("path:" + short(path), "quarantine", f"Quarantine {pretty(path)}", "A known location of this malware.", auto, path,
                           [f"move {pretty(path)} to ~/.checkrepo/quarantine (not deleted, can be restored)"]
                           + (["stop it from starting automatically"] if path.endswith((".plist", ".service", ".desktop")) else []), clean=True))
    for root in NAME_ROOTS:
        if not root or not os.path.isdir(root):
            continue
        base = root.rstrip(os.sep).count(os.sep)
        for dp, dns, fns in os.walk(root):
            if dp.count(os.sep) - base >= 2:
                dns[:] = []
            for fn in fns:
                if fn in MALWARE_NAMES:
                    p = os.path.join(dp, fn)
                    out.append(fix("path:" + short(p), "quarantine", f"Quarantine {p}", "A file name only this malware uses.", False, p,
                                   [f"move {p} to quarantine (not deleted, can be restored)"], clean=True))
    return out


def detect_scripts():
    """Loose scripts in ~/Library/Application Support that carry this malware's own code (how the dropper hid). Always asks, and is
    never part of the automatic modes: minified third-party code looks "obfuscated" too, so only a marker, a known hash or a
    loader signature gets a script offered at all."""
    if not IS_MAC:
        return []
    root = os.path.join(HOME, "Library", "Application Support")
    if not os.path.isdir(root):
        return []
    skip = re.compile(r"^(Code|Cursor|Windsurf|Claude|Google|Slack|Notion|Microsoft|Docker|Linear|Figma|Discord|BraveSoftware|Arc|Chromium|Firefox|Electron|JetBrains)$")
    cr, out = load_checkrepo(), []
    for entry in os.scandir(root):
        if skip.match(entry.name):
            continue
        candidates = [entry] if entry.is_file(follow_symlinks=False) else []
        if entry.is_dir(follow_symlinks=False):
            try:
                candidates = [e for e in os.scandir(entry.path) if e.is_file(follow_symlinks=False)]
            except OSError:
                continue
        for e in candidates:
            if not e.name.endswith((".js", ".cjs", ".mjs")):
                continue
            try:
                if e.stat(follow_symlinks=False).st_size < 10_000:
                    continue
                with open(e.path, encoding="utf-8", errors="replace") as f:
                    text = f.read(5_000_000)
            except OSError:
                continue
            known = hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest() in getattr(cr, "KNOWN_HASHES", ())
            if cr.marker_hits(text) or known or cr.loader_reason(text, freeform=True):
                out.append(fix("path:" + short(e.path), "quarantine", f"Quarantine {pretty(e.path)}",
                               "A script with this malware's code, hidden among app files.", False, e.path,
                               [f"move {pretty(e.path)} to quarantine (not deleted, can be restored)"], clean=False))
    return out


def list_processes():
    """[(pid, command line)] of every process."""
    if IS_WIN:
        code, out = run(["powershell", "-NoProfile", "-Command",
                         "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)`t$(if ($_.CommandLine) { $_.CommandLine } else { $_.Name })\" }"], timeout=60)
        rows = [l.split("\t", 1) for l in out.splitlines() if "\t" in l]
    else:
        code, out = run(["ps", "-axo", "pid=,args="])
        rows = [l.strip().split(None, 1) for l in out.splitlines() if l.strip()]
    return [(int(r[0]), r[1] if len(r) > 1 else "") for r in rows if r and r[0].strip().isdigit()]


def is_shell_wrapper(program, cmd):
    """`zsh -c "..."`, `bash -lc "..."`, `cmd /c ...`: a shell that only runs the command it was given."""
    if program not in SHELLS:
        return False
    return re.search(r"\s-[a-z]*c(?:\s|$)|\s/[ck](?:\s|$)", cmd[len(cmd.split()[0]):], re.I) is not None


_PATH_END = re.compile(r"\s(?=-|/|~|[A-Za-z]:[\\/])")


def _split_command(cmd):
    """(program path, [arguments]) of a `ps` line. An absolute program path may contain spaces ("Application Support")."""
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        prog, rest = (cmd[1:end], cmd[end + 1:]) if end > 0 else (cmd[1:], "")
    elif re.match(r"(?:/|[A-Za-z]:[\\/]|~)", cmd):
        cut = _PATH_END.search(cmd, 1)
        prog = cmd[:cut.start()] if cut else cmd
        first = prog.split(None, 1)[0]
        if len(first) < len(prog) and (_base(first).lower() == "env" or INTERPRETER_RE.fullmatch(_base(first).lower().replace(".exe", ""))):
            prog = first                                    # `/usr/bin/node app.js`: the spaces after an interpreter are not part of its path
        rest = cmd[len(prog):]
    else:
        parts = cmd.split(None, 1)
        prog, rest = (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")
    return prog, [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', rest)]


def _base(path):
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _odd_place(path):
    """A hidden folder or a temp / app-data folder: where malware hides, and ordinary programs rarely live."""
    p = path.replace("\\", "/")
    if any(x.startswith(".") and x not in (".", "..") for x in p.split("/")[:-1] if x):
        return True
    low = p.lower()
    tmp = tempfile.gettempdir().replace("\\", "/").lower().rstrip("/") + "/"
    return low.startswith(tmp) or any(m in low for m in ("/tmp/", "/var/tmp/", "/dev/shm/", "/temp/", "/appdata/"))


def _name_hit(path):
    """True when the file `path` is one the malware uses: exactly one of its names, or a name that looks like it AND sits in a
    hidden / temp folder."""
    name = _base(path).lower()
    stem = name.rsplit(".", 1)[0] if "." in name else name
    if name in EXACT_FILES or stem in EXACT_STEMS or name in EXACT_STEMS:
        return True
    return PROCESS_RE.search(name) is not None and _odd_place(path)


def running_target(cmd):
    """The file a process is really running: its own program, or the script it was given. None when it only runs code typed on
    the command line (`python -c`, `node -e`), or its arguments are just text."""
    prog, args = _split_command(cmd)
    if _base(prog).lower() == "env":                         # `env node x.js`
        while args and (args[0].startswith("-") or "=" in args[0]):
            args = args[1:]
        if not args:
            return None
        prog, args = args[0], args[1:]
    name = _base(prog).lower()
    for ext in (".exe", ".cmd", ".bat"):
        if name.endswith(ext):
            name = name[:-len(ext)]
    if not INTERPRETER_RE.fullmatch(name):
        return prog                                          # a program run directly
    i = 0
    while i < len(args):
        a = args[i]
        if a.lower() in CODE_OPTS:
            return None
        if a in VALUE_OPTS:
            i += 2
            continue
        if a.startswith("-") or (name in ("pwsh", "powershell", "cscript", "wscript") and a.startswith("/")):
            i += 1
            continue
        return a
    return None


def is_malware_process(cmd):
    """Does this command line run one of the malware's files? Looks only at the program and its script, never at other text."""
    parts = cmd.split()
    program = os.path.basename(parts[0] if parts else "").lower().replace(".exe", "")
    if not parts or program in TEXT_TOOLS or is_shell_wrapper(program, cmd):
        return False
    target = running_target(cmd)
    if not target:
        return False
    if _name_hit(target):
        return True
    prog, _ = _split_command(cmd)
    # node running a font / dictionary file: the disguised-payload trick
    return _base(prog).lower().replace(".exe", "") in ("node", "nodejs", "bun") and target.lower().endswith(FONT_EXT)


def process_command(pid):
    """The command line of one process right now, or None when it has gone."""
    if IS_WIN:
        code, out = run(["powershell", "-NoProfile", "-Command", f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine"], timeout=30)
    else:
        code, out = run(["ps", "-p", str(int(pid)), "-o", "args="])
    return out.strip() if code == 0 and out.strip() else None


def detect_processes(processes=None):
    me = {os.getpid(), os.getppid()}
    out = []
    for pid, cmd in (processes if processes is not None else list_processes()):
        if pid in me or pid <= 1 or not is_malware_process(cmd):
            continue
        out.append(fix(f"process:{pid}:{short(cmd)}", "process", f"Stop malware process {pid}", cmd[:160], False, str(pid),
                       [f"stop process {pid}: {cmd[:120]}"], undo=False, clean=True))
    return out


def detect_projects(folders):
    """Project folders that checkrepo flags as DANGER right now. Always asks."""
    if not folders:
        return []
    cr, out = load_checkrepo(), []
    for folder in folders:
        p = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(p):
            continue
        try:
            check_movable(p)
        except ValueError:
            continue
        s = cr.Scan(p)
        s.walk()
        if any(f[0] == "DANGER" for f in s.findings):
            out.append(fix("project:" + short(p), "quarantine", f"Move the infected project {pretty(p)} to quarantine",
                           "Use this for downloads and coding tests. For your own repository, clean it on GitHub instead.", False, p,
                           [f"move {pretty(p)} to ~/.checkrepo/quarantine (not deleted, can be restored)"]))
    return out


# What checkrepo found, and how to remove just that part. Files only malware writes are quarantined whole; files that are
# also yours (a build config, .gitignore, package.json, an AI instructions file) get only the malicious part cut out.
QUARANTINE_RULES = {"fake-font", "disguised-payload", "worm-file", "implant-file", "worm-script", "known-payload", "hex-dropper",
                    "autorun-payload", "pth-autorun", "git-hook", "vscode-autorun", "vscode-settings", "ai-agent-config",
                    "campaign-marker", "invisible-code", "remote-code", "image-payload", "workflow", "devcontainer", "ai-cli-abuse"}
# Findings that exist only because of a detection-list entry (a marker, host or IP): a list can be wrong, so these are never
# removed automatically or in "remove malware too" mode. A person may still press the button.
ASK_ONLY_RULES = {"feed-indicator"}
NEVER_QUARANTINE = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", ".gitignore"}
CUT = {"hidden-code": "hidden", "gitignore-worm": "gitignore", "install-script": "scripts", "worm-loader": "scripts",
       "ai-cli-abuse": "scripts", "ai-instructions": "invisible", "campaign-marker": None}


def _inside_project(project, rel):
    """The real path of `rel` inside `project`, or None (a link out of the project, a folder, gone)."""
    full = os.path.join(project, *rel.split("/"))
    real = os.path.realpath(full)
    if os.path.islink(full) or not os.path.isfile(real) or not _inside(real, os.path.realpath(project)):
        return None
    return full


def detect_project_cleanups(folders):
    """For each project checkrepo flags as DANGER: one fix per malicious file, removing only what is malicious."""
    if not folders:
        return []
    cr, out = load_checkrepo(), []
    for folder in folders:
        root = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(root):
            continue
        s = cr.Scan(root)
        s.walk()
        for sev, rule, rel, detail in s.findings:
            if sev != "DANGER":
                continue
            path = _inside_project(root, rel)
            if not path:
                continue
            name = os.path.basename(path).lower()
            cut = CUT.get(rule)
            where = pretty(path)
            if rule == "campaign-marker":     # a config file with the payload appended: cut it out if that leaves it clean
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    left = _cut(text, "hidden", cr)
                    cut = "hidden" if left != text and not cr.marker_hits(left) else None
                except OSError:
                    cut = None
            if cut and (rule != "ai-cli-abuse" or name == "package.json"):
                titles = {"hidden": f"Cut the hidden code out of {where}", "gitignore": f"Remove the worm's lines from {where}",
                          "scripts": f"Remove the malicious install script from {where}",
                          "invisible": f"Remove the hidden instructions from {where}"}
                out.append(fix(f"clean:{short(path + rule)}", "clean-file", titles[cut], detail, False, path,
                               [f"edit {where}: remove only the malicious part", "the original is kept in quarantine (undo restores it)"],
                               clean=True, how=cut))
            elif rule in ASK_ONLY_RULES and name not in NEVER_QUARANTINE:
                out.append(fix(f"clean:{short(path + rule)}", "quarantine", f"Quarantine {where}", detail, False, path,
                               [f"move {where} to quarantine (not deleted, can be restored)"], clean=False))
            elif rule in QUARANTINE_RULES and name not in NEVER_QUARANTINE:
                out.append(fix(f"clean:{short(path + rule)}", "quarantine", f"Quarantine {where}", detail, False, path,
                               [f"move {where} to quarantine (not deleted, can be restored)"], clean=True))
    return out


def detect_machine_cleanups():
    """Malware hostcheck finds outside the known-path list: sabotage lines in shell files, malicious extensions."""
    if IS_WIN:
        return []
    script = find("hostcheck.py")
    if not script:
        return []
    spec = __import__("importlib.util").util.spec_from_file_location("hostcheck", script)
    hc = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(hc)
    out, cr = [], load_checkrepo()
    found = []
    hc.check_shell_files(found)
    for lvl, text, path in found:
        out.append(fix("clean:" + short(path + "sabotage"), "clean-file", f"Remove the shutdown line from {pretty(path)}", text, False, path,
                       [f"edit {pretty(path)}: delete the shutdown / wipe line", "the original is kept in quarantine (undo restores it)"],
                       clean=True, how="sabotage"))
    found = []
    hc.check_extensions(cr, found)
    for lvl, text, path in found:
        if lvl == "D" and path:
            out.append(fix("path:" + short(path), "quarantine", f"Remove the malicious editor extension {os.path.basename(path)}", text, False, path,
                           [f"move {pretty(path)} to quarantine - the editor no longer loads it"], clean=True))
    return out


def detect(projects=()):
    found = (detect_processes() + detect_editors() + detect_npm() + detect_hooks() + detect_paths() + detect_scripts()
             + detect_machine_cleanups() + detect_project_cleanups(projects) + detect_projects(projects))
    seen, out = set(), []
    for f in found:
        if f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out


# ---------------------------------------------------------------------------------------------- applying
def _neutralise(path):
    """Make quarantined files non-executable. Returns the original modes so a restore can put them back."""
    modes = {}

    def one(p, is_dir):
        try:
            st = os.lstat(p)
            if os.path.islink(p):
                return
            modes[os.path.relpath(p, path) if p != path else "."] = st.st_mode & 0o7777
            os.chmod(p, 0o700 if is_dir else 0o600)
        except OSError:
            pass
    if os.path.isdir(path) and not os.path.islink(path):
        for dp, dns, fns in os.walk(path):
            one(dp, True)
            for fn in fns:
                one(os.path.join(dp, fn), False)
            if len(modes) > 20000:
                break
    else:
        one(path, False)
    return modes


def _stop_autostart(path):
    if IS_MAC and path.endswith(".plist"):
        run(["launchctl", "bootout", f"gui/{os.getuid()}", path])
    elif not IS_WIN and path.endswith(".service"):
        run(["systemctl", "--user", "disable", "--now", os.path.basename(path)])


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _write_file_atomic(path, data, mode=None):
    """Replace `path` with `data` via a temp file in the same folder, so a crash never leaves half a file. Keeps the file's mode
    (or uses `mode`) and writes through a symlink instead of replacing it."""
    real = os.path.realpath(path)
    if mode is None:
        try:
            mode = os.stat(real).st_mode & 0o7777
        except OSError:
            mode = 0o600
    os.makedirs(os.path.dirname(real), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(real), prefix=os.path.basename(real) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, real)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def quarantine(path, reason):
    check_movable(path)
    _stop_autostart(path)
    folder = os.path.join(QUARANTINE, time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    os.makedirs(folder, mode=0o700)
    sha = None
    if os.path.isfile(path) and not os.path.islink(path):
        sha = _sha256_file(path)
    target = os.path.join(folder, "item")
    shutil.move(path, target)
    modes = _neutralise(target)
    write_json(os.path.join(folder, "manifest.json"), {"original": path, "sha256": sha, "reason": reason,
                                                       "time": time.time(), "modes": modes})
    return {"folder": folder, "original": path, "modes": modes}


def _backup(path):
    folder = os.path.join(QUARANTINE, "settings-backups")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    dest = os.path.join(folder, time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3) + "-" + os.path.basename(path))
    if os.path.exists(path):
        shutil.copy2(path, dest)
        return dest
    return None


def _apply(f, projects):
    kind = f["kind"]
    if kind == "editor":
        path = f["target"]
        d = _read_settings(path)
        if d is None:
            raise ValueError("the settings file has comments — edit it by hand")
        backup = _backup(path)
        d.update(EDITOR_FIX)
        data = (json.dumps(d, indent=4, ensure_ascii=False) + "\n").encode("utf-8")
        _write_file_atomic(path, data)
        return {"backup": backup, "path": path, "after_sha256": hashlib.sha256(data).hexdigest(),
                "mode": (os.stat(backup).st_mode & 0o7777) if backup else None}
    if kind == "npm":
        npm = npm_path()
        _, before = run([npm, "config", "get", "ignore-scripts"])
        code, out = run([npm, "config", "set", "ignore-scripts", "true"])
        if code != 0:
            raise ValueError(out or "npm config failed")
        return {"before": (before.splitlines() or [""])[-1]}
    if kind == "hooks":
        _, before = run(["git", "config", "--global", "--get", "core.hooksPath"])
        code, out = run(["git", "config", "--global", "core.hooksPath", os.path.join(DEST, "hooks")])
        if code != 0:
            raise ValueError(out or "git config failed")
        return {"before": before}
    if kind == "quarantine":
        return quarantine(f["target"], f["title"])
    if kind == "clean-file":
        return clean_file(f["target"], f["how"], f["title"])
    if kind == "process":
        return _stop_process(int(f["target"]), f["id"].split(":")[-1])
    raise ValueError("unknown fix")


def _still_that_process(pid, want):
    cmd = process_command(pid)
    if cmd is None:
        raise ValueError("that process has already stopped")
    if short(cmd) != want or not is_malware_process(cmd):
        raise ValueError(f"process {pid} is not the one that was found any more (the number was reused) - left alone")


def _stop_process(pid, want):
    """Stop a process, after reading it again: the number may belong to something else by now."""
    _still_that_process(pid, want)
    if IS_WIN:
        code, out = run(["taskkill", "/PID", str(pid), "/F"])
        if code != 0:
            raise ValueError(out or "could not stop the process")
        return {"pid": pid}
    os.kill(pid, signal.SIGTERM)
    for _ in range(20):
        time.sleep(0.1)
        try:
            os.kill(pid, 0)
        except OSError:
            break
        if _reaped(pid):
            break
    else:
        _still_that_process(pid, want)
        os.kill(pid, signal.SIGKILL)
    return {"pid": pid}


def _reaped(pid):
    """A child that has exited but is not collected yet still answers kill(pid, 0); count it as gone."""
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        return done == pid
    except OSError:
        return False


def _cut(text, how, cr):
    """`text` with the malicious part removed (the same patterns checkrepo / hostcheck detect)."""
    if how == "hidden":
        def drop(m):
            code = m.group(2)
            return "" if (cr.HIDDEN_CODE_RE.match(code) or (len(m.group(1)) >= cr.HIDDEN_CONFIG_SPACES and len(code) >= cr.HIDDEN_CONFIG_CODE)) else m.group(0)
        return cr.HIDDEN_RE.sub(drop, text)
    if how == "gitignore":
        return "".join(l for l in text.splitlines(True) if not re.fullmatch(r"\s*/?(?:temp_auto_push|temp_interactive_push)\.bat\s*", l))
    if how == "invisible":
        return re.sub("[\U000e0000-\U000e007f\ufe00-\ufe0f\U000e0100-\U000e01ef]", "", text)
    if how == "sabotage":
        return "".join(l for l in text.splitlines(True) if not re.match(r"\s*(?:sudo\s+)?(?:shutdown\s+-h\s+(?:0|now)\b|rm\s+-rf\s+(?:~|\$HOME)/?\s*$)", l))
    if how == "scripts":
        j = json.loads(text)
        scripts = j.get("scripts") if isinstance(j, dict) else None
        if not isinstance(scripts, dict):
            return text
        bad = [k for k in cr.AUTO_SCRIPTS if isinstance(scripts.get(k), str)
               and (cr.WORM_LOADER_RE.search(scripts[k]) or cr.AI_YOLO_RE.search(scripts[k]) or cr.LIFECYCLE_DANGER_RE.search(scripts[k]))]
        for k in bad:
            del scripts[k]
        indent = re.match(r"\{\s*\n([ \t]+)", text)
        return json.dumps(j, indent=indent.group(1) if indent else 2, ensure_ascii=False) + ("\n" if text.endswith("\n") else "")
    raise ValueError("unknown cleanup")


def clean_file(path, how, reason):
    """Cut the malicious part out of a file. The original goes to quarantine first, so undo can put it back."""
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(f"{pretty(path)} is not a regular file any more")
    with open(path, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8", "surrogateescape")
    new = _cut(text, how, load_checkrepo())
    if new == text:
        raise ValueError(f"nothing left to remove in {pretty(path)}")
    mode = os.stat(path).st_mode & 0o7777
    folder = os.path.join(QUARANTINE, time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    os.makedirs(folder, mode=0o700)
    backup = os.path.join(folder, "item")
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)
    data = new.encode("utf-8", "surrogateescape")
    after = hashlib.sha256(data).hexdigest()
    write_json(os.path.join(folder, "manifest.json"), {"original": path, "reason": reason, "time": time.time(), "edited": True,
                                                       "sha256": hashlib.sha256(raw).hexdigest(), "after_sha256": after, "mode": mode})
    if _sha256_file(path) != hashlib.sha256(raw).hexdigest():
        raise ValueError(f"{pretty(path)} changed while it was being cleaned - nothing was edited")
    _write_file_atomic(path, data, mode)
    return {"backup": backup, "path": path, "folder": folder, "after_sha256": after, "mode": mode}


def _history():
    return read_json(HISTORY, [])


class _Lock:
    """A lock between processes (the dashboard's threads and the daily check) around reading and rewriting fixes.json. The system
    drops it by itself if a process dies, so it can't get stuck."""
    path = os.path.join(DEST, "fixes.lock")

    def __init__(self, timeout=30):
        self.timeout, self.fd = timeout, None

    def __enter__(self):
        os.makedirs(DEST, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        end = time.time() + self.timeout
        while True:
            try:
                if IS_WIN:
                    import msvcrt
                    msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > end:
                    os.close(self.fd)
                    raise OSError("another fix is running right now - try again in a moment")
                time.sleep(0.05)

    def __exit__(self, *exc):
        try:
            if IS_WIN:
                import msvcrt
                os.lseek(self.fd, 0, os.SEEK_SET)
                msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)


def _record(entry):
    with _Lock():
        hist = _history()
        hist.append(entry)
        write_json(HISTORY, hist[-500:])


def apply(fix_id, how="manual", projects=()):
    """Apply one fix that is detected right now. how: 'manual' (a person confirmed) or 'auto'."""
    current = {f["id"]: f for f in detect(projects)}
    f = current.get(fix_id)
    if f is None:
        raise LookupError("nothing to fix — it's already fixed or no longer found")
    if how == "auto" and not f["auto"]:
        raise PermissionError("this fix always needs a person to confirm it")
    if how == "auto-all" and not (f["auto"] or f["clean"]):
        raise PermissionError("this fix always needs a person to confirm it")
    entry = {"id": secrets.token_hex(6), "fix": f["id"], "kind": f["kind"], "title": f["title"], "target": f["target"],
             "how": how, "time": time.time(), "ok": False, "verified": False, "undoable": f["undoable"], "undone_at": None}
    try:
        entry["undo"] = _apply(f, projects)
        entry["ok"] = True
        entry["verified"] = fix_id not in {x["id"] for x in detect(projects)}
    except (OSError, ValueError, shutil.Error) as e:
        entry["error"] = str(e)
    _record(entry)
    return entry


def apply_auto(projects=()):
    """What the mode chosen in Settings allows: "auto" = the auto-safe fixes, "all" = also every malware removal
    (malware processes first, so nothing restarts what is being removed)."""
    mode = setting("autofix", DEFAULT_MODE)
    if mode not in ("auto", "all"):
        raise PermissionError("automatic fixes are not turned on (Settings → Fixes)")
    how = "auto-all" if mode == "all" else "auto"
    todo = [f for f in detect(projects) if f["auto"] or (mode == "all" and f["clean"])]
    todo.sort(key=lambda f: f["kind"] != "process")
    done = []
    for f in todo:
        try:
            done.append(apply(f["id"], how, projects))
        except LookupError:              # an earlier fix already removed it (e.g. the same file found twice)
            continue
    return done


def _under(path, root):
    return _inside(os.path.realpath(path), os.path.realpath(root))


def _need_str(value, what):
    if not isinstance(value, str) or not value or "\0" in value:
        raise ValueError(f"the fix history has a damaged entry ({what}) - refusing to act on it")
    return value


def _checked_original(path):
    """A place a fix may put a file back: absolute, and passing the same rules as moving something away."""
    path = _need_str(path, "path")
    if not os.path.isabs(path):
        raise ValueError("the fix history has a damaged entry (path) - refusing to act on it")
    _check_place(os.path.abspath(path))
    return path


def _checked_backup(path):
    """A backup the kit made: inside the quarantine folder and a plain file."""
    path = _need_str(path, "backup")
    if not os.path.isabs(path) or not _under(path, QUARANTINE) or os.path.islink(path) or not os.path.isfile(path):
        raise ValueError("the fix history points outside the quarantine folder - refusing to act on it")
    return path


class NeedsForce(ValueError):
    """Undo was refused only because it could overwrite the file's current content: the fix history does not say what the file
    looked like after the fix (made by an older version), or the person changed the file since. Undo with force=True overwrites it."""


def _changed_since(path, expected, backup):
    """Why undoing onto `path` could lose something (a sentence), or None when the file is exactly what the fix left."""
    if not expected:
        return ("This fix was made by an older version that did not note what the file looked like, so undo can't tell "
                f"whether you changed it since. Copy: {backup or 'the backup in ~/.checkrepo/quarantine'}")
    if os.path.lexists(path) and (os.path.islink(path) or _sha256_file(path) != expected):
        return f"You changed this file after the fix, so undo would lose your changes. Copy: {backup or 'no backup was made'}"
    return None


def _unchanged(path, expected, backup, force):
    """Refuse to overwrite a file the person edited after the fix (unless forced)."""
    why = None if force else _changed_since(path, expected, backup)
    if why:
        raise NeedsForce(why)


def _file_fix_target(entry):
    """(path, expected hash, backup) a file-restoring fix (clean-file, editor) would overwrite on undo; None for other kinds."""
    u = entry.get("undo")
    if entry.get("kind") not in ("clean-file", "editor") or not isinstance(u, dict):
        return None
    return _checked_original(u.get("path")), u.get("after_sha256"), (_checked_backup(u["backup"]) if u.get("backup") else None)


def needs_force(entry_id):
    """True when undo of this history entry would be refused only because it could overwrite the file (see NeedsForce)."""
    with _Lock():
        entry = next((e for e in _history() if isinstance(e, dict) and e.get("id") == entry_id), None)
        if entry is None or not entry.get("ok") or entry.get("undone_at") or not entry.get("undoable"):
            raise LookupError("this fix can't be undone")
        target = _file_fix_target(entry)
        return bool(target) and _changed_since(*target) is not None


def undo(entry_id, force=False):
    """Undo a fix. A history entry is checked before anything is touched (the file is only a record, it could be forged), and a
    file edited since the fix is not overwritten unless force=True (only ever asked for explicitly, never by default)."""
    with _Lock():
        hist = _history()
        entry = next((e for e in hist if isinstance(e, dict) and e.get("id") == entry_id), None)
        if entry is None or not entry.get("ok") or entry.get("undone_at") or not entry.get("undoable"):
            raise LookupError("this fix can't be undone")
        u, kind = entry.get("undo"), entry.get("kind")
        if not isinstance(u, dict):
            raise ValueError("the fix history has a damaged entry - refusing to act on it")
        if kind == "quarantine":
            folder = _need_str(u.get("folder"), "folder")
            if not os.path.isabs(folder) or not _under(folder, QUARANTINE) or os.path.realpath(folder) == os.path.realpath(QUARANTINE):
                raise ValueError("the fix history points outside the quarantine folder - refusing to act on it")
            original = _checked_original(u.get("original"))
            item = os.path.join(folder, "item")
            if not os.path.lexists(item):
                raise ValueError("the quarantined copy is gone")
            if os.path.lexists(original):
                raise ValueError(f"{pretty(original)} exists again — move it away first")
            os.makedirs(os.path.dirname(original), exist_ok=True)
            modes = u.get("modes") or {}
            if not isinstance(modes, dict):
                raise ValueError("the fix history has a damaged entry (modes) - refusing to act on it")
            for rel, mode in modes.items():
                parts = rel.replace("\\", "/").split("/") if isinstance(rel, str) else [".."]
                if rel != "." and (os.path.isabs(rel) or ".." in parts) or not isinstance(mode, int) or isinstance(mode, bool):
                    raise ValueError("the fix history has a damaged entry (modes) - refusing to act on it")
            for rel, mode in modes.items():
                try:
                    os.chmod(item if rel == "." else os.path.join(item, rel), mode & 0o7777)
                except OSError:
                    pass
            shutil.move(item, original)
        elif kind in ("clean-file", "editor"):
            path = _checked_original(u.get("path"))
            if kind == "editor" and os.path.realpath(path) not in {os.path.realpath(p) for _, p in editor_settings()}:
                raise ValueError("the fix history names a file that is not an editor settings file - refusing to act on it")
            backup = _checked_backup(u["backup"]) if u.get("backup") else None
            if kind == "clean-file" and not backup:
                raise ValueError("the backup of this file is gone")
            _unchanged(path, u.get("after_sha256"), backup, force)
            mode = u.get("mode") if isinstance(u.get("mode"), int) and not isinstance(u.get("mode"), bool) else None
            if backup:
                with open(backup, "rb") as fh:
                    _write_file_atomic(path, fh.read(), (mode & 0o7777) if mode is not None else 0o600)
            elif os.path.lexists(path):
                os.remove(path)                      # the file didn't exist before the fix
        elif kind == "npm":
            npm = npm_path()
            run([npm, "config", "set", "ignore-scripts", u["before"]] if u.get("before") in ("true", "false") else [npm, "config", "delete", "ignore-scripts"])
        elif kind == "hooks":
            before = u.get("before")
            run(["git", "config", "--global", "core.hooksPath", before] if isinstance(before, str) and before and "\0" not in before
                else ["git", "config", "--global", "--unset", "core.hooksPath"])
        else:
            raise ValueError("the fix history has a damaged entry - refusing to act on it")
        entry["undone_at"] = time.time()
        write_json(HISTORY, hist)
        return entry


def history():
    return list(reversed(_history()))


# ---------------------------------------------------------------------------------------------- command line
def _arg(argv, name):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None


def main(argv):
    safe_output()
    as_json = "--json" in argv
    args = [a for a in argv if a != "--json"]
    cmd = args[0] if args else ""
    say = (lambda v: print(json.dumps(v))) if as_json else None
    try:
        if cmd == "list":
            items = detect()
            if say:
                return say(items) or 0
            for f in items:
                print(f"{'auto' if f['auto'] else 'ask '}  {f['id']}  {f['title']}")
            return 0
        if cmd == "fix" and len(args) > 1:
            project = _arg(args, "--project")
            e = apply(args[1], "manual", [project] if project else [])
            if say:
                say(e)
            else:
                print(("🔧 " + e["title"] + (" — verified" if e["verified"] else "")) if e["ok"] else f"✘ {e['title']}: {e.get('error')}")
            return 0 if e["ok"] else 1
        if cmd == "auto":
            done = apply_auto([args[i + 1] for i, a in enumerate(args[:-1]) if a == "--project"])
            if say:
                return say(done) or 0
            for e in done:
                print(f"  🔧 fixed automatically: {e['title']}" + ("" if e["ok"] else f" — FAILED: {e.get('error')}") + ("  (undo in the dashboard)" if e["ok"] and e["undoable"] else ""))
            return 0 if all(e["ok"] for e in done) else 1
        if cmd == "undo" and len(args) > 1:
            e = undo(args[1], force="--force" in args)
            if say:
                say(e)
            else:
                print("↩ undone: " + e["title"])
            return 0
        if cmd == "history":
            items = history()
            if say:
                return say(items) or 0
            for e in items:
                print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(e['time']))}  {e['id']}  {e['how']:6}  {'undone' if e.get('undone_at') else 'ok' if e['ok'] else 'failed'}  {e['title']}")
            return 0
    except (LookupError, PermissionError, ValueError, OSError) as e:
        if as_json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"autofix: {e}", file=sys.stderr)
        return 3
    print(__doc__)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
