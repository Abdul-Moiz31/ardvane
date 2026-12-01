"""Start / reuse the dashboard, and the `launcher` sub-command."""
import http.server
import json
import os
import secrets
import signal
import sys
import threading
import time
import urllib.request
import webbrowser

import subprocess

from . import actions, doctor, launcher
from .config import APP_NAME, IDLE_LIMIT, INSTALLED, INSTANCE, KIT, VERSION
from .server import App, Handler
from .system import kit_env, python_exe, read_json, write_private

PROG = "ardvane" if INSTALLED else "python3 app/dashboard.py"
USAGE = f"""{APP_NAME} {VERSION}: protection against malware that spreads through code. Runs only on this computer.

  {PROG}                             open the dashboard (add --no-browser to print its address instead)
  {PROG} scan [--quick] [FOLDER ...]  read-only scan of this computer and your projects
  {PROG} check [FOLDER]               scan one folder before you open it: a download, a coding test, a colleague's repo
                                       add --sarif FILE (or --format sarif) for code scanning's SARIF format
  {PROG} check-github REPO ...        scan every branch of GitHub repositories (owner/name or link) without cloning them
  {PROG} surface [FOLDER | --user]    everything in a folder, or in your AI-tool settings, that can run code by itself
  {PROG} baseline save|diff|status    remember what starts by itself on this computer, then see what changed since
  {PROG} update-detections            download the latest signed detection list now (scans and the daily check do this)
  {PROG} protect [--dry-run]          turn on protection: git hooks, safe clone, npm and editor hardening
  {PROG} unprotect                    remove protection and restore your previous settings
  {PROG} fixes [list | history | fix ID | undo ID]
                                       fixes Ardvane can make for you, with undo
  {PROG} history scan FOLDER|OWNER/NAME  check every commit, branch and tag of a repository for malware
  {PROG} history clean OWNER/NAME     prepare a clean history (backup + rewrite + check); nothing is pushed
  {PROG} history push WORKDIR         push a prepared clean history (refused if anyone pushed meanwhile)
  {PROG} branches [list | protect REPO ... | protect --all | undo REPO]
                                       block force pushes to your repositories with a GitHub ruleset
  {PROG} report-owner OWNER/NAME      scan a repository shared with you and write the report its owner needs
  {PROG} sandbox OWNER/NAME|FOLDER    open a coding test in a throwaway container, after scanning it
  {PROG} log [N]                      everything Ardvane has changed (fixes, GitHub rulesets, issues, sandboxes)
  {PROG} doctor                       print versions and what is switched on, to paste into a bug report (no secrets)
  {PROG} secrets                      find credentials in plain text files and see how to move off them
  {PROG} launcher [--remove]          add (or remove) the app icon
  {PROG} --version

The dashboard runs on 127.0.0.1 and closes itself about 20 minutes after you close the page.
"""


def running_instance():
    """Address of a dashboard that is already running (so a second click reuses it), or None."""
    info = read_json(INSTANCE, {})
    port, token = info.get("port"), info.get("token")
    if not isinstance(port, int) or not isinstance(token, str):
        return None
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/ping", headers={"X-Guard-Key": token})
        with urllib.request.urlopen(req, timeout=2) as r:
            return f"http://127.0.0.1:{port}/#k={token}" if r.status == 200 else None
    except Exception:
        return None


def _watchdog():
    while True:
        time.sleep(15)
        scanning = (App.job is not None and App.job.finished is None) or (App.hjob is not None and App.hjob.finished is None)
        if not scanning and not App.busy and time.time() - App.last_seen > IDLE_LIMIT:
            App.httpd.shutdown()
            return


def _stop_on_sigterm(signum, frame):
    """Stopped by the system or `kill`: shut down cleanly, exactly like Ctrl+C."""
    raise KeyboardInterrupt


def serve(open_browser=True, port=0):
    restart_port, restart_token = os.environ.pop("ARDVANE_PORT", ""), os.environ.pop("ARDVANE_TOKEN", "")
    if restart_port.isdigit() and restart_token:                 # restarted by an update from the dashboard
        time.sleep(float(os.environ.pop("ARDVANE_RESTART_DELAY", "2") or 2))
        port, open_browser = int(restart_port), False
    url = running_instance()
    if url:
        print(f"{APP_NAME} is already open.", flush=True)
        if open_browser:
            webbrowser.open(url)
        return 0
    App.token = restart_token if restart_port.isdigit() and restart_token else secrets.token_urlsafe(32)
    try:
        App.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:                                 # that port was taken in the meantime: any free one
        App.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    App.httpd.daemon_threads = True
    App.port = App.httpd.server_address[1]
    App.last_seen = time.time()
    write_private(INSTANCE, json.dumps({"port": App.port, "token": App.token, "pid": os.getpid()}))
    url = f"http://127.0.0.1:{App.port}/#k={App.token}"
    threading.Thread(target=_watchdog, daemon=True).start()
    signal.signal(signal.SIGTERM, _stop_on_sigterm)
    print(f"{APP_NAME} is running on this computer only (port {App.port}).", flush=True)
    print("It closes itself about 20 minutes after you close the page, or press Ctrl+C.", flush=True)
    if open_browser:
        webbrowser.open(url)
    else:
        print("Open this address — it contains your private key, don't share it:", url, flush=True)
    try:
        App.httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if App.job:
            App.job.cancel()
        if read_json(INSTANCE, {}).get("pid") == os.getpid():
            try:
                os.remove(INSTANCE)
            except OSError:
                pass
    return 0


def _call(cmd):
    """Run one of the kit's own scripts in this terminal and return its exit code."""
    try:
        return subprocess.call(cmd, env=kit_env())
    except KeyboardInterrupt:
        return 130
    except OSError as e:
        print(f"{APP_NAME}: could not start {cmd[0]}: {e}", file=sys.stderr)
        return 3


def _scanner(name, args):
    return _call([python_exe(), os.path.join(KIT, "scanner", name), *args])


def _check_github(args):
    """Every word that isn't an option is a repository; github_check.py validates each one."""
    repos = [a for a in args if not a.startswith("-")]
    if not repos:
        print(f"Usage: {PROG} check-github OWNER/NAME [more repositories ...] [--rescan]", file=sys.stderr)
        return 3
    return _scanner("github_check.py", [x for r in repos for x in ("--repo", r)] + [a for a in args if a.startswith("-")])


def _logged(code, really, action):
    """Note a finished protect / unprotect in the change log (not a dry run, not a failure); passes the exit code on."""
    if code == 0 and really:
        sys.path.insert(0, os.path.join(KIT, "scanner"))
        try:
            import kitlib
            kitlib.log_change(action, "git hooks, safe clone, npm and editor settings")
        except Exception:
            pass
    return code


# `ardvane <command> ...`: each command runs the same reviewed script the dashboard uses
COMMANDS = {
    "scan": lambda a: _call(actions.scan_command("--quick" in a, [x for x in a if x != "--quick"])),
    "check": lambda a: _scanner("checkrepo.py", a),
    "check-github": lambda a: _check_github(a),
    "surface": lambda a: _scanner("surface.py", a),
    "baseline": lambda a: _scanner("baseline.py", a or ["status"]),
    "update-detections": lambda a: _scanner("feed.py", ["update"]),
    "protect": lambda a: _logged(_call(actions.installer_command("install", "--dry-run" in a)), "--dry-run" not in a, "Protection: turned on"),
    "unprotect": lambda a: _logged(_call(actions.installer_command("uninstall")), True, "Protection: turned off"),
    "fixes": lambda a: _scanner("autofix.py", a or ["list"]),
    "history": lambda a: _scanner("history.py", a or ["--help"]),
    "branches": lambda a: _scanner("github_protect.py", a or ["list"]),
    "report-owner": lambda a: _scanner("report_owner.py", a or ["--help"]),
    "sandbox": lambda a: _scanner("sandbox.py", a or ["--help"]),
    "secrets": lambda a: _scanner("credaudit.py", a),
    "log": lambda a: _scanner("activity.py", a),
    "doctor": lambda a: doctor.main(a),
    "launcher": lambda a: print((launcher.remove() if "--remove" in a else launcher.install())[1]) or 0,
}


def main(argv):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if argv[:1] in (["-h"], ["--help"], ["help"]):
        print(USAGE)
        return 0
    if argv[:1] in (["--version"], ["version"]):
        print(APP_NAME, VERSION)
        return 0
    if argv and argv[0] in COMMANDS:
        return COMMANDS[argv[0]](argv[1:])
    unknown = [a for a in argv if a != "--no-browser"]
    if unknown:
        print(f"unknown command: {unknown[0]}\n\n{USAGE}", file=sys.stderr)
        return 3
    return serve(open_browser="--no-browser" not in argv)
