#!/usr/bin/env python3
"""surface - every place a folder, or your AI-tool settings, can run code without you typing a command. Read-only.

Part of Ardvane (MIT License). Python 3.8+, no dependencies.

  surface.py [FOLDER] [--json]      what opening, installing in or committing to FOLDER can start (default: this folder)
  surface.py --user [--json]        the same for your own AI-tool and editor settings (Claude Code, Cursor, Gemini, MCP servers)

It lists, it does not run: package.json install scripts, VS Code / Cursor tasks that start when a folder opens, dev
containers, git hooks (husky, lefthook, .githooks), AI-agent hooks, MCP servers and pre-approvals, instruction files that
AI agents obey, Python start-up (.pth) files and setup.py. The verdict on each item comes from the scanner's own rules
(checkrepo.py): "nothing flagged" means no rule fired on that file, never that it is safe.

Exit code: 0 nothing flagged, 1 malware found, 2 something worth a look, 3 usage, 4 could not finish.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostcheck  # noqa: E402
import kitlib     # noqa: E402

cr = kitlib.load_checkrepo()

NOT_COVERED = (
    "Files git ignores, except in editor and AI-tool folders (the scan reads what a clone would contain).",
    "Install scripts of the packages inside node_modules: npm runs them when you install, and they are not listed here.",
    "What an editor extension does by itself once installed (`ardvane scan` checks the extensions you have).",
    "GitHub Actions workflows: they run on GitHub's servers, not on your computer (see the GitHub page for their audit).",
    "Scripts you start yourself (Makefile, shell scripts, `npm run build`): they only run when you run them.",
)

WHEN_SCRIPT = {
    "preinstall": "before `npm install` finishes, for anyone who installs this package", "install": "when `npm install` runs",
    "postinstall": "right after `npm install`, for anyone who installs this package", "prepare": "on `npm install` in this folder, and when it is packed or installed from git",
    "prepublish": "on `npm install` here and before `npm publish`", "preprepare": "on `npm install` here", "postprepare": "on `npm install` here",
    "prepack": "when the package is packed or installed from git", "postpack": "when the package is packed or installed from git",
    "dependencies": "when this package is installed from git",
}
WHEN_HOOK = {"SessionStart": "every time an AI session starts in this folder", "UserPromptSubmit": "every time you send the AI a prompt",
             "PreToolUse": "before the AI runs a tool", "PostToolUse": "after the AI runs a tool", "Stop": "when the AI finishes answering",
             "Notification": "when the AI tool shows a notification"}
WHY = {
    "npm script": "npm runs it by itself, so whoever installs or builds the project runs this command with their own permissions.",
    "editor task": "an editor runs it the moment the folder is opened (this is how fake coding tests infect people).",
    "editor setting": "this setting lets a folder run commands or AI tools without asking you.",
    "dev container": "it runs when the dev container is created or opened; `initializeCommand` runs on your own computer, not in the container.",
    "git hook": "git runs it on every commit or push once hooks are installed, with your permissions and your credentials in reach.",
    "AI hook": "the AI tool runs it by itself, with your permissions, whenever that event happens.",
    "MCP server": "the AI tool starts this program and lets it act for the AI; it runs with your permissions.",
    "AI status line": "the AI tool runs this command continuously while it is open.",
    "AI key helper": "the AI tool runs this command to get your API key, so it sees the key.",
    "AI pre-approval": "the AI tool skips asking you before it runs commands or starts servers.",
    "AI preload": "every program the AI tool starts loads this extra code first.",
    "AI instructions": "AI agents treat this text as orders; text hidden in it is a known way to steer an agent into running commands.",
    "Python start-up file": "Python runs its `import` lines every time it starts in that environment.",
    "Python install script": "pip runs it when someone installs or builds this folder.",
}


def short(text, n=120):
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n - 1] + "…"


class SurfaceScan(cr.Scan):
    """The scanner's own walk (same files, same rules, same limits); each handler first writes down what the file can run."""

    def __init__(self, root, **kw):
        super().__init__(root, **kw)
        self.entries = []
        self.unread = set()                 # files the scanner could not read in full

    def skip(self, why, rel, own_finding=False):
        self.unread.add(rel)
        super().skip(why, rel, own_finding)

    def note(self, rel, kind, name, command, when):
        self.entries.append({"kind": kind, "where": rel, "name": name, "command": short(command), "when": when, "why": WHY[kind]})

    # ---- package.json
    def package(self, rel, text):
        scripts = cr.as_dict(cr.as_dict(cr.load_json(text)).get("scripts"))
        for key in cr.AUTO_SCRIPTS:
            if isinstance(scripts.get(key), str):
                self.note(rel, "npm script", f'"{key}"', scripts[key], WHEN_SCRIPT.get(key, f"when `npm run {key[3:] or key}` runs"))
        super().package(rel, text)

    # ---- .vscode
    def vscode(self, rel, low, text):
        if low == "tasks.json":
            for cmd, hidden in cr.folder_open_tasks(text) or []:
                self.note(rel, "editor task", "runs on folder open" + (" (hidden)" if hidden else ""), cmd,
                          "when you open this folder in VS Code or a fork and allow its automatic tasks (some forks do not ask)")
        elif low == "settings.json":
            auto, trust_off, _ = cr.settings_risks(text)
            if auto:
                self.note(rel, "editor setting", "task.allowAutomaticTasks", "runs this folder's automatic tasks without asking", "whenever you open this folder in the editor")
            if trust_off:
                self.note(rel, "editor setting", "security.workspace.trust.enabled", "Workspace Trust is switched off", "whenever you open this folder in the editor")
        super().vscode(rel, low, text)

    # ---- AI-agent settings and MCP files
    def agent_config(self, rel, text):
        j = cr.as_dict(cr.load_json(text, jsonc=True))
        for event, groups in cr.as_dict(j.get("hooks")).items():
            for cmd in (cr.command_line(d) for d in cr.iter_dicts(groups)):
                if cmd:
                    self.note(rel, "AI hook", event, cmd, WHEN_HOOK.get(event, f"when the AI tool fires its {event} event"))
        for key in ("mcpServers", "servers"):
            for name, server in cr.as_dict(j.get(key)).items():
                server = cr.as_dict(server)
                self.note(rel, "MCP server", str(name), cr.command_line(server) or server.get("url") or "(remote server)",
                          "when the AI tool starts and the server is approved (a folder's own servers need your approval unless pre-approved)")
        line = cr.as_dict(j.get("statusLine"))
        if line.get("command"):
            self.note(rel, "AI status line", "statusLine", line["command"], "continuously, while the AI tool is open")
        if j.get("apiKeyHelper"):
            self.note(rel, "AI key helper", "apiKeyHelper", j["apiKeyHelper"], "whenever the AI tool needs your API key")
        perms = cr.as_dict(j.get("permissions"))
        for flag in cr.AGENT_AUTO_APPROVE:
            if j.get(flag) is True:
                self.note(rel, "AI pre-approval", flag, "every MCP server this folder ships starts without asking", "whenever the AI tool opens this folder")
        if perms.get("defaultMode") == "bypassPermissions":
            self.note(rel, "AI pre-approval", "permissions.defaultMode", "bypassPermissions: no question before any command", "whenever the AI tool runs here")
        for allowed in cr.as_list(perms.get("allow")):
            if allowed in ("Bash", "Bash(*)", "Bash(*:*)"):
                self.note(rel, "AI pre-approval", "permissions.allow", f"{allowed}: any shell command without asking", "whenever the AI tool runs here")
        for key in cr.PRELOAD_ENV:
            value = cr.as_dict(j.get("env")).get(key)
            if isinstance(value, str) and value.strip():
                self.note(rel, "AI preload", key, value, "every time the AI tool starts a program")
        super().agent_config(rel, text)

    def instructions(self, rel, text):
        self.note(rel, "AI instructions", os.path.basename(rel), "", "whenever an AI agent opens this folder")
        super().instructions(rel, text)

    # ---- git hooks, dev containers, Python
    def git_hook(self, rel, text):
        body = next((l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")), "")
        self.note(rel, "git hook", os.path.basename(rel), body, "when you commit or push, once git uses this folder's hooks (husky installs them from `prepare`)")
        super().git_hook(rel, text)

    def devcontainer(self, rel, text):
        j = cr.as_dict(cr.load_json(text, jsonc=True))
        for key in cr.DEVCONTAINER_HOST_CMDS + cr.DEVCONTAINER_CMDS:
            if key in j:
                where = "on your computer" if key in cr.DEVCONTAINER_HOST_CMDS else "inside the container"
                self.note(rel, "dev container", f"{key} ({where})", json.dumps(j[key]) if not isinstance(j[key], str) else j[key],
                          "when the dev container is created or opened")
        super().devcontainer(rel, text)

    def pth(self, rel, text):
        imports = [l for l in text.splitlines() if cr.PTH_IMPORT_RE.match(l)]
        if imports:
            self.note(rel, "Python start-up file", os.path.basename(rel), imports[0], "every time Python starts in the environment that holds it")
        super().pth(rel, text)

    def py_manifest(self, rel, text):
        if os.path.basename(rel).lower() == "setup.py":
            self.note(rel, "Python install script", "setup.py", "", "when someone runs `pip install` on this folder or builds it")
        super().py_manifest(rel, text)


def verdicts(scan):
    """Give each entry the verdict of the scanner's rules on its file: danger, warning, unread (not fully checked) or nothing flagged."""
    by_file = {}
    for sev, _rule, rel, detail in scan.findings:
        by_file.setdefault(rel, []).append((sev, detail))
    for e in scan.entries:
        found = by_file.get(e["where"], [])
        worst = "danger" if any(s == "DANGER" for s, _ in found) else "warning" if found else "unread" if e["where"] in scan.unread else "clear"
        e["verdict"] = worst
        e["detail"] = short("; ".join(d for _, d in found), 300)
    return scan.entries


def unlisted(scan):
    """What the scanner flagged in files that gave no entry above (a file too large or damaged to list, a worm file name, a
    workflow): a report that left these out could read as cleaner than the scan was."""
    listed = {e["where"] for e in scan.entries}
    return [{"where": rel, "severity": sev.lower(), "detail": short(detail, 300)} for sev, _rule, rel, detail in scan.findings if rel not in listed]


def exit_code(entries, scan):
    if any(e["verdict"] == "danger" for e in entries) or any(f[0] == "DANGER" for f in scan.findings):
        return 1
    return 2 if any(f[0] == "WARNING" for f in scan.findings) else 0


def folder_report(root):
    scan = SurfaceScan(root)
    scan.walk()
    return {"mode": "folder", "root": root, "entries": verdicts(scan), "other": unlisted(scan), "not_covered": list(NOT_COVERED), "exit": exit_code(scan.entries, scan),
            "not_scanned": scan.not_scanned_summary(), "findings": len(scan.findings)}


def user_files():
    """(path, how to read it) for each of your own AI-tool and editor settings files that exists."""
    files = [(p, "agent") for p in hostcheck.agent_configs()]
    files += [(os.path.join(folder, "settings.json"), "editor") for _label, folder in hostcheck.editor_settings_files()]
    files += [(os.path.join(kitlib.HOME, p), "instructions") for p in (".claude/CLAUDE.md", ".gemini/GEMINI.md", ".codex/AGENTS.md")]
    return [(p, how) for p, how in files if os.path.isfile(p)]


def user_report():
    entries, other, findings, unread = [], [], 0, []
    for path, how in user_files():
        blob = cr.read_sample(path, 20 * cr.MB)
        if blob is None:
            unread.append(path)
            continue
        scan = SurfaceScan(os.path.dirname(path))
        scan.allow = set()
        text, name = cr.decode(blob.data), os.path.basename(path)
        if how == "agent":
            scan.agent_config(name, text)
        elif how == "instructions":
            scan.instructions(name, text)
        else:
            scan.vscode(name, "settings.json", text)
        scan.finish()
        found = verdicts(scan)
        for e in found:
            e["where"] = kitlib.tilde(path)
        entries += found
        other += [dict(o, where=kitlib.tilde(path)) for o in unlisted(scan)]
        findings += len(scan.findings)
    worst = 1 if any(e["verdict"] == "danger" for e in entries) else 2 if findings or unread else 0
    return {"mode": "user", "root": "~", "entries": entries, "other": other, "not_covered": [
        "Tools whose settings are not in the list above (Copilot, Cline, Roo, Continue, Amazon Q): their files are not read yet.",
        "Projects' own settings: run `ardvane surface FOLDER` on each folder.", NOT_COVERED[2]],
        "exit": worst, "not_scanned": ("Could not read: " + ", ".join(kitlib.tilde(p) for p in unread)) if unread else "", "findings": findings}


VERDICT_TEXT = {"danger": "DANGER", "warning": "worth a look", "unread": "NOT fully checked", "clear": "nothing flagged"}


def render(report):
    """The report as plain text: one block per item - what, where, when it runs, why it matters, the verdict."""
    where = "your AI-tool and editor settings" if report["mode"] == "user" else report["root"]
    lines = [f"What can run by itself in {where}", ""]
    if not report["entries"]:
        lines.append("  Nothing found in the places this report reads.")
    for e in report["entries"]:
        lines += [f"  {VERDICT_TEXT[e['verdict']]:<16} {e['kind']}: {e['name']}", f"                   in {e['where']}",
                  f"                   runs: {e['when']}"]
        if e["command"]:
            lines.append(f"                   command: {e['command']}")
        lines.append(f"                   why it matters: {e['why']}")
        if e["detail"]:
            lines.append(f"                   scanner: {e['detail']}")
        lines.append("")
    if report["other"]:
        lines += ["  Also flagged by the scanner, in files this list could not break down:"]
        lines += [f"   - {o['where']}: {o['detail']}" for o in report["other"]]
        lines.append("")
    if report["not_scanned"]:
        lines.append(f"  {report['not_scanned']}")
    lines += ["  Not covered:"] + [f"   - {n}" for n in report["not_covered"]]
    lines += ["", "  'Nothing flagged' means no rule fired on that file. It does not mean the file is safe."]
    return "\n".join(lines)


def main(argv):
    kitlib.safe_output()
    args = [a for a in argv if not a.startswith("--")]
    flags = set(argv) - set(args)
    if flags - {"--json", "--user"} or len(args) > 1 or ("--user" in flags and args):
        print(__doc__, file=sys.stderr)
        return 3
    try:
        if "--user" in flags:
            report = user_report()
        else:
            root = os.path.abspath(args[0] if args else ".")
            if not os.path.isdir(root):
                print(f"surface: '{root}' is not a folder", file=sys.stderr)
                return 3
            report = folder_report(root)
    except Exception as e:      # a bug here must never look like "nothing can run"
        print(f"surface: could not finish ({e.__class__.__name__}: {e})", file=sys.stderr)
        return 4
    print(json.dumps(report) if "--json" in flags else render(report))
    return report["exit"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
