"""Daily-check and scan reports kept in ~/.checkrepo/reports (read-only)."""
import os
import re

from .config import REPORTS, SCANS
from .system import ANSI, read_text

DAILY_RE = re.compile(r"\d{4}-\d{2}-\d{2}\.txt")
SCAN_RE = re.compile(r"scan-report-\d{4}-\d{2}-\d{2}-\d{4}\.txt")
FOLDERS = {"daily": (REPORTS, DAILY_RE), "scan": (SCANS, SCAN_RE)}
# Finding lines written by the macOS/Linux scripts (emoji) and the Windows scripts (ASCII)
FINDING_RE = re.compile(r"^\s*(🛑|\[DANGER\]|⚠️|\[CHECK\])\s*(.+?)\s*$", re.M)


def level_of(verdict):
    if re.match(r"(?:ACTION NEEDED|INFECTED)", verdict):
        return "danger"
    if "worth a look" in verdict:
        return "warn"
    if re.match(r"(?:ALL CLEAN|CLEAN)", verdict):
        return "ok"
    return "unknown"


def summarize(text):
    m = re.search(r"^(?:VERDICT|RESULT): ?(.*)$", text, re.M)
    verdict = m.group(1).strip() if m else ""
    levels = [level for level, _ in findings(text)]
    return {"verdict": verdict, "level": level_of(verdict), "danger": levels.count("danger"), "warn": levels.count("warn")}


def findings(text):
    """[(level, message)] for every DANGER / CHECK line of a report."""
    return [("danger" if m.group(1) in ("🛑", "[DANGER]") else "warn", m.group(2)) for m in FINDING_RE.finditer(text)]


HEADING_RE = re.compile(r"^\s*\d+\.\s+(.+?)\s*$", re.M)
PROJECT_SECTION_RE = re.compile(r"projects|packages", re.I)
FOLDERS_RE = re.compile(r"^Scanned folders: (.+)$", re.M)


def scope_of(title):
    """What a scan or daily-check section looks at: "projects" (your projects and the packages in them), "github" (your GitHub
    account, which a scan only checks when asked) or "machine" (this computer)."""
    return "github" if title.strip().lower().startswith("github") else "projects" if PROJECT_SECTION_RE.search(title) else "machine"


def scoped_findings(text):
    """[(level, message, scope)] for every finding line of a report; scope is what its section looks at (see scope_of)."""
    headings = [(m.start(), m.group(1)) for m in HEADING_RE.finditer(text)]
    out = []
    for m in FINDING_RE.finditer(text):
        title = next((t for pos, t in reversed(headings) if pos < m.start()), "")
        out.append(("danger" if m.group(1) in ("🛑", "[DANGER]") else "warn", m.group(2), scope_of(title)))
    return out


def coverage(text):
    """What a scan report looked at: {"projects": its projects were scanned (not a quick scan), "folders": the folders it
    scanned, or None when the report does not say (older reports: then nothing is assumed to be covered)}."""
    quick = re.search(r"\(quick scan\)", text) is not None or re.search(r"^\s*\d+\.\s+.*projects.*\n\s*(?:\S+\s+)?skipped", text, re.I | re.M) is not None
    m = FOLDERS_RE.search(text)
    return {"projects": not quick, "folders": [os.path.expanduser(f.strip()) for f in m.group(1).split(" | ") if f.strip()] if m else None}


def list_all(limit=400):
    rows = []
    for kind, (folder, pattern) in FOLDERS.items():
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            if not pattern.fullmatch(name):
                continue
            full = os.path.join(folder, name)
            text = read_text(full, 400_000)
            if text is None:
                continue
            row = {"id": f"{kind}:{name}", "kind": kind, "time": os.path.getmtime(full)}
            row.update(summarize(text))
            rows.append(row)
    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows[:limit]


BLOCKED_RE = re.compile(r"can't read (.+?) — ")


def blocked_folders():
    """Folders the newest daily check couldn't open (macOS keeps background jobs out of Documents, Desktop and
    Downloads), unless a scan made after it has covered them. The dashboard runs with your permissions and can."""
    rows = list_all()
    daily = next((r for r in rows if r["kind"] == "daily"), None)
    scan = next((r for r in rows if r["kind"] == "scan"), None)
    if not daily or (scan and scan["time"] > daily["time"]):
        return []
    text = read(daily["id"]) or ""
    out = []
    for m in BLOCKED_RE.finditer(text):
        folder = m.group(1).strip()
        if folder not in out and os.path.isdir(os.path.expanduser(folder)):
            out.append(folder)
    return out


def latest_daily():
    rows = [r for r in list_all() if r["kind"] == "daily"]
    return rows[0] if rows else None


def read(report_id):
    """Text of one report, or None. The id is validated against the known file-name patterns."""
    kind, _, name = str(report_id).partition(":")
    if kind not in FOLDERS or not FOLDERS[kind][1].fullmatch(name):
        return None
    text = read_text(os.path.join(FOLDERS[kind][0], name))
    return ANSI.sub("", text) if text is not None else None
