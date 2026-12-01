"""sarif - Ardvane scanner findings as SARIF 2.1.0, the format GitHub code scanning reads. Python 3.8+, standard library only.

One rule per scanner rule name (`ardvane/<rule>`), one result per finding. A result points at a file, never at a line:
the scanner does not record lines, so none is invented. A scan that did not finish is an unsuccessful invocation with an
error notification, never an empty (clean-looking) result, and files that could not be read are notifications too.
"""
import hashlib
import json
import re
import urllib.parse

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/Abdul-Moiz31/ardvane"
HELP_URI = INFO_URI + "/blob/main/docs/after-a-scan/if-danger-found.md"
LEVELS = {"DANGER": "error", "WARNING": "warning"}
SECURITY_SEVERITY = {"DANGER": "9.0", "WARNING": "5.0"}     # GitHub's 0-10 scale: 9+ is critical, 4-6.9 is medium

# rule name -> what it means, in one sentence. Rules not listed here still get a result and a generic description.
DESCRIPTIONS = {
    "campaign-marker": "Code from a known malware campaign",
    "known-payload": "A file whose hash is a known malware payload",
    "feed-indicator": "An indicator from Ardvane's signed detection list",
    "worm-file": "A file a self-spreading worm leaves behind",
    "worm-script": "A script a self-spreading worm runs",
    "worm-loader": "A loader of a self-spreading worm",
    "implant-file": "A known implant file name",
    "malicious-package": "A known malicious package is installed",
    "hijacked-version": "A hijacked release of a package is installed",
    "git-dependency": "A dependency fetched straight from a git address",
    "install-script": "An install script that runs code when the package is installed",
    "vscode-autorun": "An editor task that runs when the folder is opened",
    "vscode-settings": "Editor settings that switch off protections or run code",
    "ai-agent-config": "An AI coding agent setting that runs commands or trusts the project",
    "ai-instructions": "An AI instruction file with hidden or dangerous content",
    "ai-cli-abuse": "An AI command-line tool run with its safety checks off",
    "git-hook": "A git hook that runs code",
    "devcontainer": "A dev container setting that runs commands",
    "workflow": "A GitHub Actions workflow that steals secrets or lets others run code",
    "pth-autorun": "A Python .pth file that runs code on every start",
    "disguised-payload": "Code disguised as another kind of file",
    "fake-font": "JavaScript disguised as a font",
    "image-payload": "Code hidden in an image",
    "hidden-code": "Code hidden behind blank space",
    "invisible-code": "Code written with invisible characters",
    "hex-dropper": "A large hex blob that unpacks into code",
    "remote-code": "Code downloaded and run",
    "script-chain": "A script that runs another suspicious script",
    "autorun-payload": "A file that runs automatically and loads a payload",
    "gitignore-worm": "A .gitignore that hides a worm's files",
    "symlink": "A link that leaves the project folder",
    "secret": "A credential stored in a file",
    "unparseable-config": "A settings file the scanner could not read, so it was not checked",
    "not-scanned": "Files the scanner could not read, so a clean result does not cover them",
    "too-large": "A file too large to read completely",
    "scan-error": "A file the scanner could not analyse",
}


def rule_id(name):
    return "ardvane/" + name


def fingerprint(rule, path, detail):
    """Stable across runs and across line moves: the same finding in the same file gets the same value."""
    text = "\0".join((rule, path, re.sub(r"\s+", " ", detail).strip()))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def uri(path):
    """A relative, forward-slash URI that can't climb out of the repository."""
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return urllib.parse.quote("/".join(parts))


def _rule(name, worst):
    text = DESCRIPTIONS.get(name, "A finding from the Ardvane scanner")
    help_text = (f"{text}. Open the file and look at what it does; do not run it. "
                 f"If it reports malware, cut off access first, then clean: {HELP_URI}")
    return {"id": rule_id(name), "name": name,
            "shortDescription": {"text": text}, "fullDescription": {"text": text + "."},
            "help": {"text": help_text, "markdown": f"{text}.\n\nOpen the file and look at what it does; do not run it.\n\n"
                                                      f"[What to do if it reports malware]({HELP_URI})"},
            "helpUri": HELP_URI, "defaultConfiguration": {"level": LEVELS[worst]},
            "properties": {"tags": ["security", "malware"], "security-severity": SECURITY_SEVERITY[worst]}}


def build(findings, version, exit_code=0, error="", not_scanned=None):
    """The SARIF log for one scan. `findings` are (severity, rule, path, detail); `exit_code` is the scanner's (4: not finished);
    `not_scanned` is {"files": N, "reasons": {why: count}} as in the JSON output."""
    findings = sorted(findings, key=lambda f: (f[1], f[2], f[3], f[0]))
    worst = {}
    for sev, rule, _path, _detail in findings:
        if rule not in worst or sev == "DANGER":
            worst[rule] = sev
    names = sorted(worst)
    results = []
    for sev, rule, path, detail in findings:
        results.append({
            "ruleId": rule_id(rule), "ruleIndex": names.index(rule), "level": LEVELS[sev],
            "message": {"text": detail},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri(path), "uriBaseId": "%SRCROOT%"}}}],
            "partialFingerprints": {"ardvane/v1": fingerprint(rule, path, detail)},
            "properties": {"security-severity": SECURITY_SEVERITY[sev]}})
    notes = []
    if exit_code == 4 or error:
        notes.append({"level": "error", "message": {"text": (error or "The scan did not finish.") + " This is not a clean result."}})
    for why, count in sorted(((not_scanned or {}).get("reasons") or {}).items()):
        notes.append({"level": "warning", "message": {"text": f"{count} file(s) could not be fully scanned ({why}); a clean result does not cover them."}})
    invocation = {"executionSuccessful": exit_code in (0, 1, 2) and not error, "exitCode": exit_code}
    if notes:
        invocation["toolExecutionNotifications"] = notes
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": dict({"name": "Ardvane", "informationUri": INFO_URI, "rules": [_rule(n, worst[n]) for n in names]},
                                **({"semanticVersion": version} if version else {}))},
        "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The scanned folder"}}},
        "invocations": [invocation], "results": results}]}


def dumps(log):
    return json.dumps(log, indent=2, sort_keys=True) + "\n"
