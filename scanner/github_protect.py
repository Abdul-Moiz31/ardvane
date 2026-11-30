#!/usr/bin/env python3
"""github_protect — stop a stolen token from force-pushing your repositories, with a GitHub ruleset.

Part of Ardvane (MIT License). Python 3.8+, no dependencies.

The PolinRider worm force-pushes into every repository a stolen token can reach. A ruleset on the default branch that
blocks force pushes (and deleting the branch) turns that into a refused push. This tool adds one, and can remove it.

  github_protect.py list                      repositories the last GitHub audit found open to force pushes
  github_protect.py protect REPO ... | --all  add the ruleset  (--dry-run shows what would be sent, changes nothing)
  github_protect.py protect ... --tags        also stop release tags being rewritten or deleted (a second ruleset)
  github_protect.py undo REPO ...             remove the rulesets Ardvane added
  github_protect.py check                     are the rulesets Ardvane added still there and switched on?

It uses your signed-in GitHub CLI (`gh`); your token stays inside gh. It only ever touches repositories you administer,
and every ruleset it adds is remembered in ~/.checkrepo/github-rulesets.json so it can be undone.

--tags is off by default because some projects move a tag on purpose (a floating `v1` tag that each release force-moves):
with the tag ruleset on, that release step is refused until you undo it. Attackers rewrite release tags to make a
trusted version of an action or package run their code (the Trivy attack), which is what this prevents.

What the ruleset does not do: someone holding a token with admin rights on the repository can still delete the ruleset.
That takes an extra step and shows in the repository's audit log, and the next Ardvane audit lists the repository as
open again. If you push a cleaned history (Ardvane's History page) to a protected repository, undo the ruleset first and
add it back afterwards: a clean-up is a force push.

Exit code: 0 done, 1 a repository could not be changed, 3 not possible (no gh, bad input).
"""
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kitlib import DEST, log_change, read_json, safe_output, write_json  # noqa: E402
import github_check as gc  # noqa: E402

RULESET_NAME = "Ardvane: block force pushes"
TAG_RULESET_NAME = "Ardvane: protect tags"
RULESETS_FILE = os.path.join(DEST, "github-rulesets.json")


def ruleset_body():
    """The ruleset sent to GitHub: the default branch, force pushes and deletion blocked, nobody exempt."""
    return {"name": RULESET_NAME, "target": "branch", "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [{"type": "non_fast_forward"}, {"type": "deletion"}],
            "bypass_actors": []}


def tag_ruleset_body():
    """Every tag: rewriting (a force push) and deleting blocked, nobody exempt. Creating and fast-forwarding stay allowed."""
    return {"name": TAG_RULESET_NAME, "target": "tag", "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
            "rules": [{"type": "non_fast_forward"}, {"type": "deletion"}],
            "bypass_actors": []}


def exposed():
    """Repositories the last account audit found open to force pushes (a protected one leaves the list at once, see _forget)."""
    return [r for r in read_json(gc.AUDIT_FILE, {}).get("exposed", []) if isinstance(r, dict) and r.get("repo")]


def audit_state(login=None):
    """What the last GitHub audit can honestly say: {state, checked_at, exposed, unchecked}.
    state: "none" (no audit yet, or it was of another account), "open" (some repository is open to force pushes),
    "partial" (nothing found open, but some repositories could not be read) or "clean" (every one was read and is blocked).
    `unchecked`: [{repo, reason}], repositories whose protection could not be read: they are never counted as protected."""
    cache = read_json(gc.AUDIT_FILE, {})
    other = bool(login and cache.get("login") is not None and str(cache.get("login", "")).lower() != str(login).lower() and login != gc.CI_LOGIN)
    if not cache or not cache.get("time") or other:
        return {"state": "none", "checked_at": None, "exposed": [], "unchecked": [], "other_account": other}
    rows = [r for r in cache.get("exposed", []) if isinstance(r, dict) and r.get("repo")]
    skipped = [r for r in cache.get("unchecked", []) if isinstance(r, dict) and r.get("repo")]
    state = "open" if rows else "partial" if skipped else "clean"
    return {"state": state, "checked_at": cache.get("time"), "exposed": rows, "unchecked": skipped, "other_account": False}


def protected():
    """Repositories Ardvane added a ruleset to: {repo: {id (branch ruleset), tags_id (tag ruleset), added}}."""
    return {k: v for k, v in read_json(RULESETS_FILE, {}).items() if isinstance(v, dict) and (v.get("id") or v.get("tags_id"))}


def _forget(repo):
    """Take a protected repository out of the audit's open list (and its note), so the dashboard updates at once."""
    cache = read_json(gc.AUDIT_FILE, {})
    if cache:
        cache["exposed"] = [r for r in cache.get("exposed", []) if r.get("repo", "").lower() != repo.lower()]
        cache["notes"] = [n for n in cache.get("notes", []) if "let a stolen token force-push" not in n]
        if cache["exposed"]:
            cache["notes"].append(f"{len(cache['exposed'])} of {cache.get('admin', '?')} repositories you administer let a stolen "
                                  f"token force-push the default branch (e.g. {', '.join(r['repo'] for r in cache['exposed'][:3])}) "
                                  "- add a ruleset that blocks force pushes (`ardvane branches protect --all` does it)")
        write_json(gc.AUDIT_FILE, cache)


def _remember(repo, **ids):
    """Remember the ruleset ids added to a repository (merged with what is already remembered)."""
    done = read_json(RULESETS_FILE, {})
    key = next((k for k in done if k.lower() == repo.lower()), repo)
    entry = done.get(key) if isinstance(done.get(key), dict) else {}
    entry.update(ids)
    entry["added"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    done[key] = entry
    write_json(RULESETS_FILE, done)


def protect_one(client, repo, dry_run=False, tags=False):
    """Add the ruleset to one repository (and, with tags=True, the tag ruleset).
    {repo, status, message}; status: protected, already, dry-run or failed."""
    name = gc.parse_repo(repo)
    try:
        info = client.get(f"/repos/{name}")
        if not (info.get("permissions") or {}).get("admin"):
            return {"repo": name, "status": "failed", "message": "you aren't an administrator of this repository, so GitHub won't let you add rules"}
        if info.get("archived"):
            return {"repo": name, "status": "failed", "message": "the repository is archived (read-only already)"}
        branch = info.get("default_branch") or "main"
        rules = client.get(f"/repos/{name}/rules/branches/{branch}")
        said, added = [], []
        if isinstance(rules, list) and any(isinstance(x, dict) and x.get("type") == "non_fast_forward" for x in rules):
            status = "already"
            said.append(f"force pushes to {branch} are already blocked")
        elif dry_run:
            status = "dry-run"
            said.append(f"would add the ruleset '{RULESET_NAME}' to {branch}")
        else:
            made = client.send("POST", f"/repos/{name}/rulesets", ruleset_body())
            if not isinstance(made, dict) or not made.get("id"):
                return {"repo": name, "status": "failed", "message": "GitHub accepted the request but returned no ruleset"}
            _remember(name, id=made["id"])
            _forget(name)
            added.append("ruleset")
            status = "protected"
            said.append(f"force pushes to {branch} are now blocked")
        if tags:
            mine = protected().get(name) or next((v for k, v in protected().items() if k.lower() == name.lower()), {})
            if mine.get("tags_id"):
                said.append("tags are already protected by Ardvane")
            elif dry_run:
                said.append(f"would add the ruleset '{TAG_RULESET_NAME}' (tags can't be rewritten or deleted)")
                status = "dry-run"
            else:
                made = client.send("POST", f"/repos/{name}/rulesets", tag_ruleset_body())
                if not isinstance(made, dict) or not made.get("id"):
                    return {"repo": name, "status": "failed", "message": " and ".join(said) + ", but GitHub returned no tag ruleset"}
                _remember(name, tags_id=made["id"])
                added.append("tag ruleset")
                status = "protected"
                said.append("tags can no longer be rewritten or deleted")
        if status == "protected" and added:
            log_change("GitHub: added " + " and ".join(added), name, "; ".join(said))
        return {"repo": name, "status": status, "message": "; ".join(said)}
    except gc.RateLimited:
        raise
    except RuntimeError as e:
        msg = str(e)
        if "upgrade" in msg.lower() or "pro" in msg.lower().split():
            msg += " (rules on private repositories need a paid GitHub plan)"
        return {"repo": name, "status": "failed", "message": msg[:240]}


def _gone(error):
    return "not found" in str(error).lower() or "404" in str(error)


def undo_one(client, repo):
    name = gc.parse_repo(repo)
    entry = next((v for k, v in protected().items() if k.lower() == name.lower()), None)
    if not entry:
        return {"repo": name, "status": "failed", "message": "Ardvane didn't add a ruleset to this repository"}
    for key in ("id", "tags_id"):
        if not entry.get(key):
            continue
        try:
            client.send("DELETE", f"/repos/{name}/rulesets/{int(entry[key])}")
        except RuntimeError as e:
            if not _gone(e):
                return {"repo": name, "status": "failed", "message": str(e)[:240]}      # already gone on GitHub: fine, forget it
    done = read_json(RULESETS_FILE, {})
    done = {k: v for k, v in done.items() if k.lower() != name.lower()}
    write_json(RULESETS_FILE, done)
    what = []
    if entry.get("id"):
        what.append("force pushes to the default branch are possible again unless other rules block them")
    if entry.get("tags_id"):
        what.append("tags can be rewritten and deleted again")
    log_change("GitHub: removed ruleset", name, "undone from Ardvane")
    return {"repo": name, "status": "removed", "message": "the ruleset was removed: " + "; ".join(what)}


def watch(client):
    """Are the rulesets Ardvane added still there and switched on? Returns [{repo, what, problem}] for the ones that are not:
    someone with admin rights on the repository removed or disabled them (a stolen token does this first). A ruleset
    GitHub can't answer about (no access, no connection) is left out: no news is not bad news."""
    out = []
    for repo, entry in protected().items():
        for key, what in (("id", "force-push"), ("tags_id", "tag")):
            if not entry.get(key):
                continue
            try:
                rs = client.get(f"/repos/{repo}/rulesets/{int(entry[key])}")
            except gc.RateLimited:
                raise
            except RuntimeError as e:
                if _gone(e):
                    out.append({"repo": repo, "what": what, "problem": "was removed"})
                continue
            if isinstance(rs, dict) and rs.get("enforcement") not in (None, "active"):
                out.append({"repo": repo, "what": what, "problem": "was switched off"})
    return out


def watch_findings(client):
    """`watch` as audit findings: [level, repo, text]."""
    return [["WARNING", w["repo"], f"the {w['what']} ruleset Ardvane added {w['problem']} on GitHub - someone with admin rights on this repository did "
             "that: if it wasn't you, treat your GitHub token as stolen. `ardvane branches protect " + w["repo"] + (" --tags" if w["what"] == "tag" else "") + "` adds it back, "
             "`ardvane branches undo " + w["repo"] + "` stops this warning"] for w in watch(client)]


def client_for_changes():
    login = gc.gh_login()
    if not login or login == gc.CI_LOGIN:
        raise RuntimeError("log in with `gh auth login` first: changing GitHub needs your signed-in GitHub CLI")
    return gc.Client(use_gh=True)


def run(action, repos, dry_run=False, tags=False):
    """The results of protecting (or undoing) several repositories, one at a time."""
    client = client_for_changes()
    results = []
    for repo in repos:
        results.append(undo_one(client, repo) if action == "undo" else protect_one(client, repo, dry_run, tags))
    return results


def main(argv):
    safe_output()
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 3
    action, args = argv[0], argv[1:]
    if action == "list":
        st = audit_state(gc.gh_login())
        rows, mine = st["exposed"], protected()
        if st["state"] == "none":
            print("No GitHub audit has run yet" + (" for this account" if st["other_account"] else "") + ", so nothing is known about your repositories. "
                  "Run a scan with the GitHub check turned on (dashboard: Settings, then Scan).")
        else:
            print(f"Last GitHub audit: {gc.hours_ago(st['checked_at'])}.")
            if st["state"] == "clean" and not rows:
                print("It found no repository open to force pushes.")
        if st["unchecked"]:
            print(f"It could NOT read the protection of {len(st['unchecked'])} repositories, so they are not counted as protected:")
            for r in st["unchecked"][:20]:
                print(f"  not checked {r['repo']}  ({r.get('reason', '?')})")
        for r in rows:
            print(f"  open        {r['repo']}  ({r['branch']}{', private' if r.get('private') else ''})")
        for k, v in mine.items():
            print(f"  protected   {k}  (ruleset added {v.get('added', '?')})")
        return 0
    if action == "check":
        try:
            problems = watch(client_for_changes())
        except (RuntimeError, ValueError) as e:
            print(f"github_protect: {e}", file=sys.stderr)
            return 3
        if not protected():
            print("Ardvane hasn't added a ruleset to any repository yet.")
        for w in problems:
            print(f"  ❌ {w['repo']}: the {w['what']} ruleset {w['problem']} on GitHub")
        if protected() and not problems:
            print(f"  ✅ all {len(protected())} protected repositories still have their rulesets on")
        return 1 if problems else 0
    if action not in ("protect", "undo"):
        print(f"github_protect: unknown action '{action}'", file=sys.stderr)
        return 3
    flags = {a for a in args if a.startswith("--")}
    names = [a for a in args if not a.startswith("--")]
    if "--all" in flags and action == "protect":
        names = [r["repo"] for r in exposed()]
        if not names:
            print("Nothing to protect: no repository is listed as open to force pushes.")
            return 0
    if not names:
        print(f"github_protect: name the repositories (owner/name), or use --all with protect", file=sys.stderr)
        return 3
    try:
        results = run(action, names, "--dry-run" in flags, "--tags" in flags)
    except (RuntimeError, ValueError) as e:
        print(f"github_protect: {e}", file=sys.stderr)
        return 3
    for r in results:
        print(f"  {'✅' if r['status'] in ('protected', 'already', 'removed') else '·' if r['status'] == 'dry-run' else '❌'} {r['repo']}: {r['message']}")
    return 1 if any(r["status"] == "failed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
