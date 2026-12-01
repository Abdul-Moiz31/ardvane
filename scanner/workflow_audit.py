#!/usr/bin/env python3
"""workflow_audit - read-only audit of the GitHub Actions workflows in a repository you own.

Part of Ardvane (MIT License). Python 3.8+, standard library only. Used by github_check.py's account audit.

Nothing is run and nothing on GitHub is changed: each workflow file is read through the API and judged as text. The
rules look for the weaknesses the 2025-2026 CI attacks rode on (see docs/github-workflows.md for what each means):

  workflow-malware                    a known malware indicator or backdoor pattern (the scanner's own workflow rules)
  workflow-pr-code-with-secrets       pull_request_target / workflow_run that checks out the pull request's own code
  workflow-script-injection           ${{ github.event.* }} text anyone can write, pasted into a `run:` command
  workflow-pull-request-target        pull_request_target in a public repository (GitHub blocks it by default from 2 Dec 2026)
  workflow-unpinned-action            a third-party action chosen by tag or branch instead of a full commit hash
  workflow-permissions-missing        no `permissions:` block, so the token gets the repository's default
  workflow-permissions-write-all      `permissions: write-all`
  workflow-secrets-inherit            `secrets: inherit` hands every secret to the called workflow
  workflow-self-hosted-public         a self-hosted runner in a public repository
  workflow-id-token-untrusted         `id-token: write` in a workflow that untrusted people can trigger

Every finding carries a rule id, severity, a plain sentence on what it allows and a fix to copy. What could not be read
is reported as not checked (never as clean).
"""
import base64
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kitlib  # noqa: E402

WORKFLOW_DIR = ".github/workflows"
MAX_WORKFLOWS = 50                  # per repository: a monorepo with more gets a visible "not all checked"
MAX_BYTES = 256 * 1024              # a workflow file is small; a much bigger one is not read
SHA_RE = re.compile(r"[0-9a-f]{40}")
USES_RE = re.compile(r"(?m)^[ \t]*(?:-[ \t]*)?uses:[ \t]*['\"]?([^\s'\"#]+)")
ON_RE = re.compile(r"(?m)^['\"]?on['\"]?:[ \t]*(.*(?:\n[ \t-].*)*)")
TOP_PERMISSIONS_RE = re.compile(r"(?m)^permissions:")
ANY_PERMISSIONS_RE = re.compile(r"(?m)^[ \t]*permissions:")
WRITE_ALL_RE = re.compile(r"(?m)^[ \t]*permissions:[ \t]*write-all\b")
SECRETS_INHERIT_RE = re.compile(r"(?m)^[ \t]*secrets:[ \t]*inherit\b")
SELF_HOSTED_RE = re.compile(r"(?m)^[ \t]*runs-on:[ \t]*(?:[^\n]*self-hosted|\n(?:[ \t]*-[^\n]*\n)*?[ \t]*-[ \t]*['\"]?self-hosted)")
ID_TOKEN_RE = re.compile(r"(?m)^[ \t]*id-token:[ \t]*write\b")
UNTRUSTED_TRIGGER_RE = re.compile(r"\b(?:pull_request_target|issue_comment)\b")     # workflow_run is the usual release pattern: not flagged
PR_TARGET_RE = re.compile(r"\bpull_request_target\b")
GITHUB_OWNED = ("actions", "github")        # actions maintained by GitHub itself are not "third-party"

# rule -> (severity, what it allows, how to fix it). One line each: they are shown in a list and pasted into reports.
RULES = {
    "workflow-malware": ("DANGER", "", "Treat this as an infection: follow the steps in docs/after-a-scan/if-danger-found.md, and rotate every secret this repository can read."),
    "workflow-pr-code-with-secrets": (
        "WARNING", "Runs a pull request's own code with this repository's secrets and write access, so anyone who can open a pull request can steal them.",
        "Use `pull_request` (which has no secrets) for anything that builds or tests pull request code. If you need `pull_request_target` "
        "(labels, comments), never check out the pull request's head; do the privileged part in a separate workflow that only reads results."),
    "workflow-script-injection": (
        "WARNING", "Pastes text anyone can write (a pull request title, branch name or comment) into a shell command, so a crafted title runs commands in your CI.",
        "Pass the value through an environment variable instead: set `env: TITLE: ${{ github.event.pull_request.title }}` on the step and use \"$TITLE\" in the script."),
    "workflow-pull-request-target": (
        "WARNING", "From 2 December 2026 GitHub Actions blocks `pull_request_target` by default in public repositories, so this workflow stops running unless an Actions event policy allows it.",
        "If it only labels or comments and never checks out or runs pull request code, allow it for this workflow file in an Actions event policy "
        "(GitHub's guide: docs.github.com, \"Controlling workflow execution\"); otherwise change the trigger to `pull_request`."),
    "workflow-unpinned-action": (
        "WARNING", "Runs code from another account chosen by a tag or branch, and the owner (or whoever steals their token) can move it to different code at any time.",
        "Pin each one to the full commit hash of the release you reviewed, e.g. `uses: owner/repo@<40-character hash> # v1.2.3`. "
        "`gh api repos/OWNER/REPO/commits/TAG --jq .sha` prints the hash."),
    "workflow-permissions-missing": (
        "WARNING", "Has no `permissions:` block, so the job token gets the repository's default, which can include write access to the code.",
        "Add `permissions: contents: read` at the top of the file and widen it only for the job that needs more."),
    "workflow-permissions-write-all": (
        "WARNING", "Gives the job token write access to everything in the repository.",
        "Replace `permissions: write-all` with the few permissions the job needs, starting from `contents: read`."),
    "workflow-secrets-inherit": (
        "WARNING", "Hands every secret of this repository to the called workflow, including ones it does not need.",
        "Pass only what it needs: `secrets:` followed by `NAME: ${{ secrets.NAME }}` for each one."),
    "workflow-self-hosted-public": (
        "WARNING", "Runs on your own computer or server in a public repository, so a pull request from a stranger can run code there.",
        "Use GitHub-hosted runners (`runs-on: ubuntu-latest`) in public repositories, or make the repository private."),
    "workflow-id-token-untrusted": (
        "WARNING", "Lets a workflow that untrusted people can trigger mint cloud-login tokens (`id-token: write`).",
        "Give `id-token: write` only to the publish or deploy job that needs it, and never in a workflow started by pull_request_target or issue_comment."),
}

_cr = None


def checkrepo():
    """The scanner module (its workflow patterns are reused, not copied). Loaded once."""
    global _cr
    if _cr is None:
        _cr = kitlib.load_checkrepo()
    return _cr


def finding(rule, path, detail=""):
    severity, impact, fix = RULES[rule]
    return {"rule": rule, "severity": severity, "path": path, "impact": detail or impact, "fix": fix}


def third_party_refs(text):
    """Actions and reusable workflows used from other accounts that are not pinned to a commit: ['owner/name@ref', ...]."""
    found = []
    for ref in USES_RE.findall(text):
        name, _, version = ref.partition("@")
        if ref.startswith(("./", "docker://")) or not version or "/" not in name:
            continue
        if name.split("/", 1)[0].lower() in GITHUB_OWNED or SHA_RE.fullmatch(version):
            continue
        found.append(ref)
    return found


def audit_text(text, path, public=True, default_write=None):
    """The findings for one workflow file's text. public: the repository is public. default_write: True/False when the
    repository's default token permission is known to be write / read, None when it could not be read."""
    cr = checkrepo()
    scan = cr.Scan(os.getcwd())
    scan.workflow(path, text)
    malware = [f[3] for f in scan.findings if f[0] == "DANGER"]
    if malware:
        return [finding("workflow-malware", path, malware[0])]
    out = []
    trigger = ON_RE.search(text)
    on = trigger.group(1) if trigger else ""
    if re.search(r"\bpull_request_target\b|\bworkflow_run\b", on) and cr.WORKFLOW_PR_HEAD_RE.search(text):
        out.append(finding("workflow-pr-code-with-secrets", path))
    inject = cr.WORKFLOW_INJECT_RE.search("\n".join(cr.WORKFLOW_RUN_RE.findall(text)))
    if inject:
        out.append(finding("workflow-script-injection", path, RULES["workflow-script-injection"][1] + f" Found: {inject.group(0)}"))
    if public and PR_TARGET_RE.search(on):
        out.append(finding("workflow-pull-request-target", path))
    unpinned = third_party_refs(text)
    if unpinned:
        shown = ", ".join(unpinned[:3]) + (f" and {len(unpinned) - 3} more" if len(unpinned) > 3 else "")
        out.append(finding("workflow-unpinned-action", path, RULES["workflow-unpinned-action"][1] + f" Not pinned: {shown}."))
    if WRITE_ALL_RE.search(text):
        out.append(finding("workflow-permissions-write-all", path))
    elif not ANY_PERMISSIONS_RE.search(text) and default_write is not False:
        known = "this repository's default is write access" if default_write else "the repository's default could not be read"
        out.append(finding("workflow-permissions-missing", path, RULES["workflow-permissions-missing"][1] + f" ({known})"))
    if SECRETS_INHERIT_RE.search(text):
        out.append(finding("workflow-secrets-inherit", path))
    if public and SELF_HOSTED_RE.search(text):
        out.append(finding("workflow-self-hosted-public", path))
    if ID_TOKEN_RE.search(text) and UNTRUSTED_TRIGGER_RE.search(on):
        out.append(finding("workflow-id-token-untrusted", path))
    return out


def read_workflow(client, repo, path, probe, why):
    """(text, None) or (None, why it could not be read)."""
    entry, kind = probe(client, f"/repos/{repo}/contents/{path}")
    if kind:
        return None, why(kind)
    if not isinstance(entry, dict) or entry.get("encoding") != "base64" or not isinstance(entry.get("content"), str):
        return None, "GitHub gave an answer Ardvane could not read"
    if int(entry.get("size") or 0) > MAX_BYTES:
        return None, f"the file is larger than {MAX_BYTES // 1024} KB"
    try:
        return base64.b64decode(entry["content"]).decode("utf-8", "replace"), None
    except ValueError:
        return None, "GitHub gave an answer Ardvane could not read"


def audit_repo(client, repo, probe, why):
    """Audit every workflow of one repository dict from GitHub's repository list.
    probe(client, path) -> (answer, kind) and why(kind) -> text are github_check's own (so rate limits and refusals are
    worded the same everywhere). Returns {"findings": [...], "workflows": N, "unchecked": [{"path", "reason"}]}.
    A repository without a workflows folder has 0 workflows: that is a complete answer, not a gap."""
    name = repo["full_name"]
    listing, kind = probe(client, f"/repos/{name}/contents/{WORKFLOW_DIR}")
    if kind == "missing":
        return {"findings": [], "workflows": 0, "unchecked": []}
    if kind or not isinstance(listing, list):
        return {"findings": [], "workflows": 0, "unchecked": [{"path": WORKFLOW_DIR, "reason": why(kind) if kind else "GitHub gave an answer Ardvane could not read"}]}
    files = sorted(str(e.get("path")) for e in listing if isinstance(e, dict) and e.get("type") == "file" and str(e.get("name", "")).endswith((".yml", ".yaml")))
    unchecked = [{"path": WORKFLOW_DIR, "reason": f"only the first {MAX_WORKFLOWS} of {len(files)} workflow files were read"}] if len(files) > MAX_WORKFLOWS else []
    settings, _ = probe(client, f"/repos/{name}/actions/permissions/workflow")
    default = settings.get("default_workflow_permissions") if isinstance(settings, dict) else None
    default_write = (default == "write") if default in ("read", "write") else None
    findings, read = [], 0
    for path in files[:MAX_WORKFLOWS]:
        text, reason = read_workflow(client, name, path, probe, why)
        if text is None:
            unchecked.append({"path": path, "reason": reason})
            continue
        read += 1
        findings += audit_text(text, path, public=not repo.get("private"), default_write=default_write)
    return {"findings": findings, "workflows": read, "unchecked": unchecked}
