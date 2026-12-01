"""Helpers shared by the kit's standalone tools (github_check.py, autofix.py). Python 3.8+, standard library only.

The tools run from the repository (scanner/) and from the installed copy (~/.checkrepo), so files are looked up
next to this module first and in ~/.checkrepo second.
"""
import importlib.util
import json
import os
import sys
import re
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
DEST = os.path.join(HOME, ".checkrepo")
SETTINGS = os.path.join(DEST, "settings.json")
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"


def find(*names):
    """First existing file among <here>/<names...> and ~/.checkrepo/<last name>."""
    for p in (os.path.join(HERE, *names), os.path.join(DEST, names[-1])):
        if os.path.isfile(p):
            return p
    return None


def load_checkrepo():
    path = find("checkrepo.py")
    if not path:
        raise SystemExit("checkrepo.py not found")
    spec = importlib.util.spec_from_file_location("checkrepo", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
        return value if isinstance(value, type(default)) else default
    except (OSError, ValueError):
        return default


def write_atomic(path, data):
    """Write bytes atomically, readable only by this user. Each write uses its own temporary file, so two processes
    writing at the same moment can't collide, and a crash never leaves half a file."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=os.path.basename(path) + ".", suffix=".tmp")   # mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def write_json(path, value):
    write_atomic(path, json.dumps(value, indent=1).encode("utf-8"))


def setting(key, default=None):
    return read_json(SETTINGS, {}).get(key, default)


def safe_output():
    """Never crash on emoji when output goes to a pipe with a legacy code page."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


CHANGES = os.path.join(DEST, "changes.jsonl")


def tilde(path):
    """`path` with the home folder written as ~ and forward slashes, so the same item reads the same on every system."""
    if not path:
        return ""
    path = os.path.normpath(str(path))
    if os.path.normcase(path) == os.path.normcase(HOME) or os.path.normcase(path).startswith(os.path.normcase(HOME) + os.sep):
        path = "~" + path[len(HOME):]
    return path.replace("\\", "/") if IS_WIN else path


def scrub(text, limit):
    """`text` cut to `limit` characters, without the credentials a URL or an option can carry (`//user:pass@`, `token=...`)."""
    return re.sub(r"(?i)(token|password|secret)=\S+", r"\1=…", re.sub(r"//[^@/\s]*@", "//", str(text)))[:limit]


def log_change(action, target="", detail=""):
    """Record one change Ardvane made, one JSON line in ~/.checkrepo/changes.jsonl (`ardvane log` shows it). Only names and
    short descriptions: never a token, a password or file contents. Logging must never break what it records."""
    try:
        os.makedirs(DEST, exist_ok=True)
        line = json.dumps({"time": time.time(), "action": scrub(action, 80), "target": scrub(target, 200), "detail": scrub(detail, 300)})
        fd = os.open(CHANGES, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def read_changes(limit=0):
    """The recorded changes, oldest first (the last `limit` when given). Damaged lines are skipped."""
    rows = []
    try:
        with open(CHANGES, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and isinstance(row.get("time"), (int, float)) and row.get("action"):
                    rows.append(row)
    except OSError:
        pass
    return rows[-limit:] if limit else rows
