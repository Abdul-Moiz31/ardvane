"""Fixes for the dashboard. The work is done by scanner/autofix.py (the same file the daily check uses), so there is
exactly one implementation of every fix and its safety checks."""
from . import kit, settings


def autofix():
    return kit.module("autofix")


def mode():
    return settings.load()["autofix"]


def overview(projects=()):
    af = autofix()
    current = mode()
    return {"mode": current, "available": af.detect(projects) if current != "off" else [], "history": af.history()[:50]}


def apply(fix_id, projects=()):
    return autofix().apply(fix_id, "manual", projects)


def apply_auto_if_enabled(projects=()):
    """After a scan: apply what the chosen mode allows ("auto": safe fixes, "all": also remove the malware found,
    including the malicious parts of the infected projects). Returns the history entries."""
    return autofix().apply_auto(projects) if mode() in ("auto", "all") else []


def undo(entry_id, force=False):
    return autofix().undo(entry_id, force=force)


def needs_force(entry_id):
    """Would undoing this entry be refused only because it could overwrite the file's current content?"""
    return autofix().needs_force(entry_id)


def refused_for_overwrite(error):
    """Is this error from undo the 'would overwrite the file' refusal (the only one a forced undo can get past)?"""
    return isinstance(error, autofix().NeedsForce)
