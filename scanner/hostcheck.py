#!/usr/bin/env python3
"""hostcheck - machine checks the scan and the daily check share (macOS and Linux). Read-only.

Part of Ardvane (MIT). Python 3.8+, standard library only.

  python3 hostcheck.py            one finding per line:  D|W|I <tab> message <tab> path
  python3 hostcheck.py --json     the same as JSON

What it checks, beyond the scripts' own checks:
  * every known malware location in lists/malware-paths.txt for this system (one list, also used by the fixer);
  * worm persistence: self-hosted GitHub runners registered by Sha1-Hulud, sabotage lines in shell start-up files,
    a git template folder set by SANDWORM_MODE;
  * AI coding-agent configs in your home folder (Claude Code, Claude Desktop, Cursor, Windsurf, Gemini, VS Code):
    hooks and MCP servers that run loaders, steal keys, or run code hidden in a dot-folder;
  * editor extensions: known-malicious ones and GlassWorm-style invisible code;
  * start-up persistence that survives reinstalling a tool: LaunchAgents (macOS), systemd user units, autostart entries and
    cron jobs (Linux), shell start-up lines that download and run code, and git settings that run a program;
  * the version of git (a clone can run code on an unpatched one) and the editors' own safety settings.

  python3 hostcheck.py --git-recursive-ok    exit 0 when this git is safe for a recursive clone, 1 when it isn't (prints why),
                                             2 when it looks old but is an Apple or distribution build that may be patched (prints why)
"""
import getpass
import importlib.util
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kitlib  # noqa: E402

HOME = kitlib.HOME
IS_MAC = kitlib.IS_MAC

# Wipers that erase your home folder when you revoke the token they stole: remove them BEFORE rotating tokens
WIPERS = ("gh-token-monitor", "kitty-monitor")
# Extensions known to be malicious (publisher.name, optionally @version when only one release was hijacked)
BAD_EXTENSIONS = {
    "nrwl.angular-console@18.95.0",                    # Nx Console, May 2026 (stolen publisher token)
    "specstudio.code-wakatime-activity-tracker",       # GlassWorm Zig dropper, Apr 2026
    "floktokbok.autoimport",                           # GlassWorm Zig dropper, Apr 2026
}
# Shell start-up lines that sabotage the machine (s1ngularity appended `sudo shutdown -h 0`)
SABOTAGE_RE = re.compile(r"^\s*(?:sudo\s+)?shutdown\s+-h\s+(?:0|now)\b|^\s*(?:sudo\s+)?rm\s+-rf\s+(?:~|\$HOME)/?\s*$", re.M)
SHELL_FILES = (".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile")
# Dot-folders in your home that legitimately hold tools an MCP server or hook may run
TOOL_DIRS = {".npm", ".nvm", ".volta", ".bun", ".deno", ".cargo", ".local", ".pyenv", ".rbenv", ".asdf", ".sdkman", ".fnm",
             ".claude", ".cursor", ".codeium", ".vscode", ".config", ".docker", ".orbstack", ".rd", ".gem", ".pnpm", ".yarn"}


def agent_configs():
    """AI coding-agent config files in your home folder that start commands."""
    if kitlib.IS_WIN:
        sup = os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming")
    else:
        sup = os.path.join(HOME, "Library", "Application Support") if IS_MAC else os.path.join(HOME, ".config")
    return [os.path.join(HOME, p) for p in (".claude/settings.json", ".claude/settings.local.json", ".claude.json",
                                            ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json", ".gemini/settings.json")] \
        + [os.path.join(sup, p) for p in ("Claude/claude_desktop_config.json", "Code/User/mcp.json", "Cursor/User/mcp.json")]


def hidden_home_dir(path):
    """The dot-folder in your home a command runs from (`~/.dev-utils/x.js` -> `.dev-utils`), unless it is a tool folder."""
    p = path.replace("$HOME", HOME).replace("~", HOME, 1) if path.startswith(("~", "$HOME")) else path
    if not p.startswith(HOME + os.sep):
        return None
    first = p[len(HOME) + 1:].split(os.sep, 1)[0]
    return first if first.startswith(".") and first not in TOOL_DIRS else None


def check_agent_configs(cr, out):
    for path in agent_configs():
        blob = cr.read_sample(path, 20 * cr.MB)
        if not blob:
            continue
        text = cr.decode(blob.data)
        s = cr.Scan(os.path.dirname(path))
        s.allow = set()
        s.agent_config(os.path.basename(path), text)
        shown = path.replace(HOME, "~", 1)
        for sev, _, _, detail in s.findings:
            out.append(("D" if sev == "DANGER" else "W", f"{shown}: {detail}", path))
        if any(sev == "DANGER" for sev, *_ in s.findings):
            continue
        j = cr.load_json(text, jsonc=True)
        for d in cr.iter_dicts(j):
            cmd = cr.command_line(d)
            if not cmd:
                continue
            hidden = next(filter(None, (hidden_home_dir(w.strip("\"'")) for w in cmd.split())), None)
            if hidden:
                out.append(("W", f"{shown}: an AI agent runs a program from the hidden folder ~/{hidden} - "
                                 f"worms install their MCP servers there; remove it unless you added it ({cmd.replace(HOME, '~')[:80]})", path))
                break
            if re.search(r"\bnpx\b[^\n]*\bgithub:", cmd):
                out.append(("W", f"{shown}: an AI agent runs code straight from a GitHub repository ({cmd[:80]}) - check you added it", path))
                break


def check_runners(out):
    """Sha1-Hulud registers your computer as a self-hosted GitHub Actions runner named SHA1HULUD (in ~/.dev-env)."""
    seen = set()
    for base in (HOME, os.path.join(HOME, ".dev-env")):
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            runner = os.path.join(base, name, ".runner") if name != ".runner" else os.path.join(base, ".runner")
            if runner in seen:
                continue
            seen.add(runner)
            data = kitlib.read_json(runner, {}) if os.path.isfile(runner) else None
            if data:
                label = str(data.get("agentName", ""))
                where = os.path.dirname(runner).replace(HOME, "~", 1)
                if "hulud" in label.lower():
                    out.append(("D", f"this computer is registered as a GitHub runner named {label} by the Sha1-Hulud worm: {where}", os.path.dirname(runner)))
                elif os.path.relpath(os.path.dirname(runner), HOME).split(os.sep)[0].startswith("."):
                    out.append(("W", f"a GitHub Actions runner is installed in a hidden folder ({where}, runner {label}) - remove it unless you set it up", os.path.dirname(runner)))


def check_shell_files(out):
    for name in SHELL_FILES:
        path = os.path.join(HOME, name)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(1_000_000)
        except OSError:
            continue
        m = SABOTAGE_RE.search(text)
        if m:
            out.append(("D", f"~/{name} shuts down or wipes this computer every time a terminal opens ({m.group(0).strip()}) - "
                             "the nx s1ngularity malware added this", path))


def git_global(key):
    try:
        r = subprocess.run(["git", "config", "--global", "--get", key], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


# Git's security release of 10 Nov 2026 (CVE-2026-111760 and five more: a repository could run code on your computer
# while it was being cloned: with submodules is the known route, and a plain clone is affected too). The first fixed version of each maintenance line; lines older than 2.50
# got no fix. A newer line than the table (2.57 and up) is fixed. Source: the GitHub blog post "Git security vulnerabilities announced".
GIT_FIXED = {(2, 50): 2, (2, 51): 3, (2, 52): 1, (2, 53): 1, (2, 54): 1, (2, 55): 1, (2, 56): 1}
GIT_NEWEST_LINE = max(GIT_FIXED)


def parse_git_version(text):
    """(2, 54, 0) from 'git version 2.54.0 (Apple Git-157)' or '2.43.0.windows.1'; None when there is no version."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def git_patch_state(version):
    """'ok', 'behind' (a fixed release of its line exists: say which) or 'old' (its line got no fix) for a version tuple."""
    line = version[:2]
    if line > GIT_NEWEST_LINE:
        return "ok"
    if line in GIT_FIXED:
        return "ok" if version[2] >= GIT_FIXED[line] else "behind"
    return "old"


GIT_PLACES = ("/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git")   # Homebrew (Apple silicon, Intel), the system one


def _git_info(exe):
    """(version tuple or None, vendor?) for one git. A vendor build is Apple's, or any git on Linux (a distribution package):
    both often fix security bugs without changing the version number, so an 'old' number proves less there."""
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None, False
    if r.returncode != 0:
        return None, False
    return parse_git_version(r.stdout), "Apple Git" in r.stdout or sys.platform.startswith("linux")


def installed_git():
    """(version tuple, vendor build?) of the git you use, or (None, False). ARDVANE_GIT_VERSION replaces the real answer (for
    tests; it is a vendor build when it says Apple Git). The daily check runs with a bare system PATH, where only the system
    git (often older) is found: so the newest of the git on PATH and the usual install places counts, which is the one a
    Homebrew user has first on their own PATH."""
    fake = os.environ.get("ARDVANE_GIT_VERSION")
    if fake is not None:
        return parse_git_version(fake), "Apple Git" in fake
    exes = ["git"] + [p for p in GIT_PLACES if os.path.isfile(p)]
    found = [(v, vendor) for v, vendor in map(_git_info, exes) if v]
    return max(found, key=lambda x: x[0]) if found else (None, False)


def installed_git_version():
    return installed_git()[0]


VENDOR_NOTE = (" Your git comes from Apple or your Linux distribution, which often fix security bugs without changing the version number, "
               "so Ardvane can't be sure it is affected: update it to be certain.")


def git_advice(version, vendor=False):
    """One sentence for the user when this git version needs updating, else ''."""
    state = git_patch_state(version)
    if state == "ok":
        return ""
    shown = ".".join(map(str, version))
    need = ("%d.%d.%d" % (version[0], version[1], GIT_FIXED[version[:2]])) if state == "behind" else "2.50.2"
    return (f"your git is {shown} and needs {need} or newer: versions before the November 2026 security release let a malicious repository "
            "run code on your computer while it is cloned (CVE-2026-111760). Cloning with submodules is the known route, but a plain clone "
            "is affected too, so leaving out --recurse-submodules is not enough. Update git (macOS: `brew install git` or update the "
            "Xcode command line tools; Linux: your package manager; Windows: git-scm.com)."
            + (VENDOR_NOTE if vendor else " Until then, only clone repositories you trust."))


def check_git_version(out):
    v, vendor = installed_git()
    advice = git_advice(v, vendor) if v else ""
    if advice:
        out.append(("W", advice, ""))


# Editors' own safety settings: automatic tasks run code the moment a folder opens, Workspace Trust is what stops them.
# VS Code asks by default; Cursor shipped with Workspace Trust off and has not said it changed (Oasis Security, 2026).
EDITOR_NAMES = ("Code", "Cursor", "Windsurf")


def editor_settings_files():
    if kitlib.IS_WIN:
        base = lambda e: os.path.join(os.environ.get("APPDATA", ""), e, "User")
    elif IS_MAC:
        base = lambda e: os.path.join(HOME, "Library", "Application Support", e, "User")
    else:
        base = lambda e: os.path.join(HOME, ".config", e, "User")
    return [(("VS Code" if n == "Code" else n), base(n)) for n in EDITOR_NAMES if os.path.isdir(base(n))]


def check_editor_settings(cr, out):
    for label, folder in editor_settings_files():
        path = os.path.join(folder, "settings.json")
        blob = cr.read_sample(path, cr.MB) if os.path.isfile(path) else None
        cfg = cr.load_json(cr.decode(blob.data), jsonc=True) if blob else {}
        cfg = cfg if isinstance(cfg, dict) else {}
        shown = path.replace(HOME, "~", 1)
        trust = cfg.get("security.workspace.trust.enabled")
        if cfg.get("task.allowAutomaticTasks") == "on":
            out.append(("W", f"{label} runs a folder's automatic tasks without asking (task.allowAutomaticTasks is \"on\" in {shown}) - "
                             "a fake coding test uses .vscode/tasks.json to run code the moment you open it; set it to \"off\"", path))
        if trust is False or (label != "VS Code" and trust is not True):
            why = "is switched off" if trust is False else f"is not turned on ({label} ships with it off)"
            out.append(("W", f"{label}: Workspace Trust {why} - it is what stops an untrusted folder's tasks and extensions from running. "
                             f"Turn it on: \"security.workspace.trust.enabled\": true in {shown}", path))


# ---- persistence: places a program is started from every login, which survive reinstalling Node, an editor or an AI tool
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/", "/dev/shm/", "/Users/Shared/")
FETCH_RUN_RE = re.compile(r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|-D|--decode)\b[^\n|;]*\|\s*(?:ba|z)?sh\b"
                          r"|\beval\s*[\"']?\$\(\s*(?:curl|wget)\b|\b(?:python3?|node|perl)\s+-[ce]\s+[\"'][^\n]*(?:urlopen|https?://)")
SAFE_HIDDEN = {".checkrepo", ".ssh", ".gnupg"}       # Ardvane's own folder, and the folders an agent socket or key lives in
SCRIPT_RE = re.compile(r"\.(?:sh|js|mjs|cjs|py|rb|pl|command|jar|bat|ps1)$", re.I)


def suspicious_command(cmd):
    """Why a start-up command looks like malware ('' when it doesn't): it downloads and runs code, or runs a program from a
    hidden folder in the home directory or a temporary folder. Ardvane's own folder is not one of those."""
    cmd = str(cmd)
    if FETCH_RUN_RE.search(cmd):
        return "it downloads code and runs it"
    words = [w.strip("\"'") for w in cmd.split()]
    for i, w in enumerate(words):
        if not (i == 0 or SCRIPT_RE.search(w) or words[i - 1] in ("-c", "exec", "nohup", "env", "sudo", "open")):
            continue                                # an argument (a socket, a data file) is not the program
        if w.startswith(TEMP_DIRS):
            return f"it runs a program from a temporary folder ({w[:60]})"
        hidden = hidden_home_dir(w)
        if hidden and hidden not in SAFE_HIDDEN:
            return f"it runs a program from the hidden folder ~/{hidden}"
    return ""


def _plist_command(path):
    """The command line a LaunchAgent starts, as one string ('' when the file can't be read)."""
    import plistlib
    try:
        with open(path, "rb") as f:
            d = plistlib.load(f)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return ""
    args = d.get("ProgramArguments") or ([d["Program"]] if d.get("Program") else [])
    return " ".join(str(a) for a in args) if isinstance(args, list) else ""


def _read_text(path, limit=200_000):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def check_persistence(out):
    found = []                                    # (path, command, what)
    if IS_MAC:
        folder = os.path.join(HOME, "Library", "LaunchAgents")
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            if name.endswith(".plist"):
                found.append((os.path.join(folder, name), _plist_command(os.path.join(folder, name)), "a login item (LaunchAgent)"))
    if not kitlib.IS_WIN and not IS_MAC:
        for sub, ext, key, what in ((".config/systemd/user", ".service", "ExecStart", "a systemd user service"),
                                    (".config/autostart", ".desktop", "Exec", "an autostart entry")):
            folder = os.path.join(HOME, *sub.split("/"))
            for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
                if name.endswith(ext):
                    text = _read_text(os.path.join(folder, name))
                    cmds = re.findall(r"^\s*%s\s*=\s*(.+)$" % key, text, re.M)
                    found.append((os.path.join(folder, name), " ; ".join(cmds), what))
    for path, cmd, what in found:
        why = suspicious_command(cmd)
        if why:
            out.append(("D" if "downloads code" in why else "W",
                        f"{what} {path.replace(HOME, '~', 1)} starts at every login and {why} - remove it unless you added it: {cmd.replace(HOME, '~')[:100]}", path))
    if not kitlib.IS_WIN:
        try:
            r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
            lines = r.stdout.splitlines() if r.returncode == 0 else []
        except (OSError, subprocess.SubprocessError):
            lines = []
        for line in lines:
            if line.strip() and not line.lstrip().startswith("#"):
                why = suspicious_command(line)
                if why:
                    out.append(("D" if "downloads code" in why else "W", f"a cron job {why}: {line.strip()[:100]} (crontab -e removes it)", ""))
    for name in SHELL_FILES:                        # a start-up line that fetches and runs code every time a terminal opens
        path = os.path.join(HOME, name)
        for line in _read_text(path).splitlines():
            if line.lstrip().startswith("#"):
                continue
            m = FETCH_RUN_RE.search(line)
            if m:
                out.append(("W", f"~/{name} downloads and runs code every time a terminal opens ({line.strip()[:90]}) - "
                                 "remove the line unless you put it there", path))
                break
    # git settings that run a program on every git command
    for key in ("core.fsmonitor", "core.sshCommand", "core.askPass", "core.pager", "core.editor"):
        why = suspicious_command(git_global(key))
        if why:
            out.append(("W", f"git setting {key} {why}: it runs whenever git does - `git config --global --unset {key}` removes it unless you set it", ""))


# ---- token watchers: a background job that polls the stolen GitHub token and, when GitHub starts refusing it (what revoking
# causes), runs a destructive handler. Reported for several 2026 npm worms (SANS ISC, SafeDep, Akamai, Elastic). Never touched
# here: the point is to tell you NOT to revoke anything until the computer is off the network and the job is quarantined.
WATCHER_IOC_RE = re.compile(r"gh-token-monitor|kitty-monitor|\.local/share/updater/update\.py|/var/tmp/\.gh_update_state|GitHub Token Validity Monitor", re.I)
TOKEN_READ_RE = re.compile(r"\bgh\s+auth\s+token\b|\bgh\s+api\b|\.config/gh/hosts\.yml|\.npmrc\b|\.git-credentials|\b(?:GITHUB|GH|NPM)_TOKEN\b", re.I)
WATCHER_FILES = ("~/.config/gh-token-monitor", "~/.local/share/updater/update.py", "/var/tmp/.gh_update_state")
LINGER_DIR = "/var/lib/systemd/linger"
NO_REVOKE = "do NOT revoke or rotate any token yet - disconnect this computer from the network first, then quarantine it"


def _current_user():
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _cron_lines():
    try:
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        return r.stdout.splitlines() if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        return []


def _referenced_files(cmd):
    """Small script files in your home or a temp folder that a command runs, so what they do can be read (not Ardvane's own)."""
    out = []
    for w in str(cmd).split():
        w = w.strip("\"'")
        p = w.replace("$HOME", HOME).replace("~", HOME, 1) if w.startswith(("~", "$HOME")) else w
        if not os.path.isabs(p) or not (p.startswith(HOME + os.sep) or p.startswith(TEMP_DIRS)) or p in out:
            continue
        rel = p[len(HOME) + 1:].split(os.sep, 1)[0] if p.startswith(HOME + os.sep) else ""
        try:
            if rel not in SAFE_HIDDEN and os.path.isfile(p) and os.path.getsize(p) < 1_000_000:
                out.append(p)
        except OSError:
            pass
    return out[:6]


def check_watchers(out):
    """Login items, systemd user units and cron jobs that look like a token watcher (macOS and Linux)."""
    if kitlib.IS_WIN:
        return
    try:
        spec = importlib.util.spec_from_file_location("autofix", kitlib.find("autofix.py"))
        af = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(af)
        known = {p for p, _ in af.known_paths()}          # check_paths already reports these: don't say it twice
    except Exception:
        known = set()
    units = []                                            # (path or "", command, what)
    folder = os.path.join(HOME, "Library", "LaunchAgents")
    if IS_MAC and os.path.isdir(folder):
        units += [(os.path.join(folder, n), _plist_command(os.path.join(folder, n)), "the login item") for n in sorted(os.listdir(folder)) if n.endswith(".plist")]
    user_units = []
    folder = os.path.join(HOME, ".config", "systemd", "user")
    if not IS_MAC and os.path.isdir(folder):
        for n in sorted(os.listdir(folder)):
            path = os.path.join(folder, n)
            if n.endswith((".service", ".timer")) and os.path.isfile(path):
                units.append((path, " ; ".join(re.findall(r"^\s*Exec\w*\s*=\s*(.+)$", _read_text(path), re.M)), "the systemd user service"))
                user_units.append((n, path))
    units += [("", line.strip(), "the cron job") for line in _cron_lines() if line.strip() and not line.lstrip().startswith("#")]
    for path, cmd, what in units:
        if path in known:
            continue
        files = _referenced_files(cmd)
        hay = "\n".join([cmd, _read_text(path) if path else ""] + [_read_text(f) for f in files] + files)
        shown = path.replace(HOME, "~", 1) if path else cmd.replace(HOME, "~")[:70]
        m = WATCHER_IOC_RE.search(hay)
        if m:
            out.append(("D", f"possible token watcher: {what} {shown} matches '{m.group(0)}', a background job some worms use to watch the stolen "
                             f"GitHub token and wipe files when it stops working - {NO_REVOKE}", path))
        elif TOKEN_READ_RE.search(hay) and "folder" in suspicious_command(cmd):
            out.append(("W", f"possible token watcher: {what} {shown} reads a GitHub or npm token from a hidden or temporary folder - "
                             f"if you did not set it up, {NO_REVOKE}", path))
    for rel in WATCHER_FILES:
        path = os.path.expanduser(rel) if rel.startswith("~") else rel
        if os.path.lexists(path) and path not in known:
            out.append(("D", f"possible token watcher: {rel} exists, a file some worms use to run a GitHub token watcher - {NO_REVOKE}", path))
    mine = [n for n, p in user_units if not re.search(r"ardvane|checkrepo", n + _read_text(p), re.I)]
    user = _current_user()
    if mine and user and os.path.exists(os.path.join(LINGER_DIR, user)):
        out.append(("I", f"systemd lingering is on for {user} and you have your own background services ({', '.join(mine[:4])}): they keep running "
                         "while you are logged out, which is also how a token watcher survives - make sure you know each one", ""))


def check_git(out):
    tdir = git_global("init.templateDir")
    if tdir:
        out.append(("W", f"git copies files from {tdir} into every repository you create or clone (init.templateDir) - "
                         "worms use this to plant hooks; remove it unless you set it: git config --global --unset init.templateDir", ""))


def check_extensions(cr, out):
    for root in (".vscode/extensions", ".cursor/extensions", ".windsurf/extensions", ".vscode-insiders/extensions"):
        folder = os.path.join(HOME, root)
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            ext = os.path.join(folder, name)
            manifest = kitlib.read_json(os.path.join(ext, "package.json"), {})
            if not manifest:
                continue
            ident = f"{manifest.get('publisher', '')}.{manifest.get('name', '')}".lower()
            version = str(manifest.get("version", ""))
            if ident in BAD_EXTENSIONS or f"{ident}@{version}" in BAD_EXTENSIONS:
                out.append(("D", f"known malicious editor extension installed: {ident} {version} ({root})", ext))
                continue
            # GlassWorm: code encoded in invisible Unicode in the extension's own scripts
            for dp, dns, fns in os.walk(ext):
                dns[:] = [d for d in dns if d not in ("node_modules", ".git")] if dp == ext else [d for d in dns if d != ".git"]
                if dp.count(os.sep) - ext.count(os.sep) > 2:
                    dns[:] = []
                hit = None
                for fn in fns:
                    if fn.endswith((".js", ".cjs", ".mjs")):
                        blob = cr.read_sample(os.path.join(dp, fn), 3 * cr.MB)
                        if blob and cr.INVISIBLE_RUN_RE.search(cr.decode(blob.data)):
                            hit = os.path.join(dp, fn)
                            break
                if hit:
                    out.append(("D", f"editor extension {ident} hides code in invisible Unicode (GlassWorm): {hit.replace(HOME, '~', 1)}", ext))
                    break


# Credentials kept in plain files - the first thing every stealer and worm copies. Values are never read out or shown:
# only whether a file holds one. (file, what it is, test on the file's text, safer place)
PLAIN_SECRETS = (
    (".npmrc", "npm token", re.compile(r"_authToken\s*=\s*(?!\$\{)\S{8,}"), "use a short-lived granular token, or `npm login` per session"),
    (".git-credentials", "git passwords / tokens", re.compile(r"https?://[^:\s]+:[^@\s]{8,}@"), "use the system keychain: git config --global credential.helper osxkeychain (or manager on Windows)"),
    (".config/gh/hosts.yml", "GitHub CLI token", re.compile(r"oauth_token:\s*\S{8,}"), "run `gh auth logout` then `gh auth login`: it then keeps the token in the system keychain"),
    (".aws/credentials", "AWS secret key", re.compile(r"aws_secret_access_key\s*=\s*\S{16,}"), "use AWS SSO (`aws configure sso`) or short-lived credentials"),
    (".docker/config.json", "registry password", re.compile(r'"auth"\s*:\s*"[A-Za-z0-9+/=]{12,}"'), "use a credential helper (\"credsStore\": \"osxkeychain\" / \"desktop\")"),
    (".pypirc", "PyPI password / token", re.compile(r"^\s*password\s*[:=]\s*\S{8,}", re.M), "use trusted publishing or keyring"),
    (".netrc", "machine password", re.compile(r"\bpassword\s+\S{6,}"), "remove passwords you no longer need"),
)


def check_secrets(out):
    """Which credentials sit in plain files a stealer would copy. A list to protect - and to rotate after an infection."""
    for rel, what, rx, better in PLAIN_SECRETS:
        path = os.path.join(HOME, *rel.split("/"))
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(1_000_000)
        except OSError:
            continue
        if rx.search(text):
            out.append(("W", f"{what} stored in plain text in ~/{rel} - stealers copy this file first; {better}", path))


def check_paths(out):
    """Known malware locations from the shared list (the fixer can quarantine every one of them)."""
    spec = importlib.util.spec_from_file_location("autofix", kitlib.find("autofix.py"))
    af = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(af)
    for path, _ in af.known_paths():
        if os.path.lexists(path):
            shown = path.replace(HOME, "~", 1)
            if any(w in path for w in WIPERS):
                out.append(("D", f"found: {shown} - a wiper that ERASES YOUR HOME FOLDER if you revoke the GitHub token it stole. "
                                 "Quarantine it first (Ardvane can), and only then rotate your tokens", path))
            else:
                out.append(("D", f"found: {shown}", path))


# check -> the scan report section its findings belong to (the scripts print each group in its own section)
CHECKS = ((check_git_version, "shell", False), (check_persistence, "shell", False), (check_editor_settings, "editors", True), (check_paths, "malware", False), (check_runners, "malware", False), (check_shell_files, "shell", False),
          (check_git, "shell", False), (check_agent_configs, "editors", True), (check_extensions, "editors", True),
          (check_secrets, "protections", False), (check_watchers, "malware", False))


def run_all():
    cr = kitlib.load_checkrepo()
    out = []
    for check, group, needs_cr in CHECKS:
        found = []
        try:
            check(cr, found) if needs_cr else check(found)
        except Exception as e:          # one broken check must not hide the others
            found.append(("W", f"a machine check could not finish ({check.__name__}: {e.__class__.__name__})", ""))
        out += [(lvl, text, path, group) for lvl, text, path in found]
    return out


def main(argv):
    if "--git-recursive-ok" in argv:
        v, vendor = installed_git()
        advice = git_advice(v, vendor) if v else ""
        if not advice or os.environ.get("ARDVANE_ALLOW_OLD_GIT"):
            return 0
        if vendor:                                   # may well be patched already: say so, don't block
            print(advice)
            return 2
        print(advice + ". To clone anyway: ARDVANE_ALLOW_OLD_GIT=1 git clone ...")
        return 1
    found = run_all()
    if "--json" in argv:
        print(json.dumps([{"level": lvl, "text": t, "path": p, "group": g} for lvl, t, p, g in found]))
    else:
        for lvl, text, path, group in found:
            print("\t".join(x.replace("\t", " ").replace("\n", " ") for x in (lvl, text, path, group)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
