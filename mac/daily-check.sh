#!/usr/bin/env bash
# Ardvane — daily security check for macOS (read-only).
# Checks this Mac for the campaign's implants, persistence and C2 connections, scans your projects with
# checkrepo, verifies the kit's protections are still on, and writes a report + shows a notification.
#
# Run by hand:        bash daily-check.sh
# Run every morning:  bash install-routine.sh
# Report:             ~/.checkrepo/reports/YYYY-MM-DD.txt
# Projects scanned:   folders listed in ~/.checkrepo/projects.txt (one per line, # for comments),
#                     default ~/Documents ~/Desktop ~/Downloads ~/code ~/projects
# Note: when run by launchd, macOS may block reading Documents/Desktop/Downloads until you give
#       /bin/bash "Full Disk Access" (System Settings > Privacy & Security). The report tells you if that happens.

set -u
# launchd starts with a minimal PATH — add the usual places for Homebrew / npm / nvm
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
DEST="$HOME/.checkrepo"; mkdir -p "$DEST/reports"
REPORT="$DEST/reports/$(date +%Y-%m-%d).txt"
# Python: the one the installer recorded (launchd's PATH is minimal), the app's (ARDVANE_PYTHON), then the PATH
PY=""; for c in "$(cat "$DEST/python" 2>/dev/null)" "${ARDVANE_PYTHON:-}" python3 python; do [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null && { PY="$c"; break; }; done
danger=0; warn=0; HOSTOK=1; FEEDOK=null
# keep launchd's log from growing for ever (the app's helper and the scheduled job both append to it)
LOG="$DEST/launchd.log"
[ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ] && : > "$LOG" 2>/dev/null
out() { echo "$*" >> "$REPORT"; }
bad() { danger=$((danger+1)); out "  🛑 $*"; }
chk() { warn=$((warn+1)); out "  ⚠️  $*"; }
# setting KEY DEFAULT: a value from the dashboard's settings.json (DEFAULT if missing or unreadable)
setting() { [ -n "$PY" ] && "$PY" -c 'import json,sys
try: v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2], sys.argv[3])
except Exception: v = sys.argv[3]
print(str(v).lower())' "$DEST/settings.json" "$1" "$2" 2>/dev/null || echo "$2"; }
: > "$REPORT"
out "Ardvane daily check — $(date '+%Y-%m-%d %H:%M')"
out ""

# ---------------------------------------------------------------- 1. implants & stealer folders
out "1. Known malware locations"
for p in "$HOME/Library/Application Support/VSCodeUpdater" "$HOME/.node_modules" "$HOME/.n2" "$HOME/.n3" "$HOME/.npl" "$HOME/.pyp" "$HOME/.sysinfo" \
         "$HOME/Library/Application Support/MicrosoftSystem64" "$HOME/.local/share/MicrosoftSystem64" "$HOME/.pcl-data" "$HOME/.pcl-state" \
         "$HOME/Library/LaunchAgents/com.launchkeeper.MicrosoftSystem64.plist" "$HOME/Library/LaunchAgents/com.bablu.helper.plist" \
         "$HOME/Library/LaunchAgents/com.avatar.update.wake.plist" /tmp/0001.dat /tmp/tmp7A863DD1.tmp; do
  [ -e "$p" ] && [ ! -f "$DEST/hostcheck.py" ] && bad "found: ${p/#$HOME/~}"     # hostcheck reads the full list
done
# machine checks shared with the full scan: the malware list, worm persistence (wiper daemons, rogue runners, shell
# sabotage, git templates), AI-agent configs in your home folder and editor extensions
# A run that fails must never look like a clean result: it becomes one clear warning.
HOST=""; HOSTWHY=""
if [ -z "$PY" ]; then HOSTWHY="Python 3.8 or newer was not found"
elif [ ! -f "$DEST/hostcheck.py" ]; then HOSTWHY="hostcheck.py is not installed (run mac/install.sh)"
else
  herr="$(mktemp 2>/dev/null || echo /dev/null)"
  HOST="$("$PY" "$DEST/hostcheck.py" 2>"$herr")" || { HOSTWHY="hostcheck.py crashed: $(tail -n 1 "$herr" 2>/dev/null | cut -c1-120)"; HOST=""; }
  [ "$herr" = /dev/null ] || rm -f "$herr"
fi
host() {  # host GROUP...: report hostcheck's findings for these groups (or every group but those, with "!")
  local lvl text path group
  while IFS=$'\t' read -r lvl text path group; do
    if [ "$1" = "!" ]; then [ "$group" = "$2" ] && continue; else [ "$group" = "$1" ] || continue; fi
    case "$lvl" in D) bad "$text" ;; W) chk "$text" ;; esac
  done <<< "$HOST"
}
host ! protections
if [ -n "$HOSTWHY" ]; then HOSTOK=0; chk "Machine checks could not run: $HOSTWHY. Startup items, AI-agent settings, editor extensions and the malware list were not checked."
elif [ $danger -eq 0 ]; then out "  ✅ none"; fi

# ---------------------------------------------------------------- 2. processes
out "2. Suspicious processes"
n=$danger
# match against the process list only (never against this script's own command line)
plist="$(ps -axo pid=,comm=,args= | grep -v -e "daily-check" -e "grep")"
procs="$(printf '%s\n' "$plist" | grep -E "MicrosoftSystem64|SvcHostUpdate|MicrosoftCLROptimization|tg14xq|VSCodeUpdater|/\.node_modules/|node [^ ]*\.(eot|woff2?|ttf|otf|llf)( |$)|gh-token-monitor|kitty-monitor|bun_environment\.js|tanstack_runner\.js|router_runtime\.js")"
[ -n "$procs" ] && while IFS= read -r l; do bad "process: ${l:0:160}"; done <<< "$procs"
# `node -e` is also used by legitimate tools: only serious when it fetches or decodes code
inline="$(printf '%s\n' "$plist" | grep -E "node -e " | grep -E "https?://|eval|base64|Buffer\.from|atob")"
[ -n "$inline" ] && while IFS= read -r l; do chk "inline node process fetching/decoding code: ${l:0:160}"; done <<< "$inline"
[ $danger -eq $n ] && [ -z "$inline" ] && out "  ✅ none"

# ---------------------------------------------------------------- 3. persistence changed in last 24h
out "3. Startup items / shell files changed in the last 24 hours"
n=$warn
# signer PLIST: the identified developer whose signed program a startup item starts ("" for anything else: unsigned or
# ad-hoc programs, scripts and the interpreters that run them, files in temporary or hidden places)
signer() {
  local prog auth
  prog="$(plutil -extract ProgramArguments.0 raw -o - "$1" 2>/dev/null || plutil -extract Program raw -o - "$1" 2>/dev/null)"
  [ -f "$prog" ] || return 0
  case "$prog" in /tmp/*|/private/tmp/*|/private/var/folders/*|/Users/Shared/*|*/.*) return 0 ;; esac
  case "$(basename "$prog")" in sh|bash|zsh|dash|fish|env|osascript|open|node|bun|deno|perl*|ruby*|python*|java|php) return 0 ;; esac
  codesign -v --strict "$prog" >/dev/null 2>&1 || return 0
  auth="$(codesign -dv --verbose=2 "$prog" 2>&1 | sed -n 's/^Authority=Developer ID Application: //p' | head -1)"
  printf '%s' "$auth"
}
while IFS= read -r f; do
  [ -n "$f" ] && [ "$(basename "$f")" != "com.polinrider-survival-kit.daily-check.plist" ] || continue
  who="$(signer "$f")"
  if [ -n "$who" ]; then out "  updated startup item, signed by $who: ${f/#$HOME/~}"
  else chk "new/changed startup item: ${f/#$HOME/~}"; fi
done < <(find "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons -type f -mtime -1 2>/dev/null)
# Shell startup files: warn when their content changed since the last check, leaving out Ardvane's own block (protect and
# unprotect edit it), so Ardvane never reports its own edit. The first run only records; it needs Python.
if [ -n "$PY" ]; then
  while IFS= read -r l; do [ -n "$l" ] && chk "$l"; done < <("$PY" - "$HOME" "$DEST/shell-hashes.json" <<'PYEOF'
import hashlib, json, os, re, sys
home, store = sys.argv[1:3]
BLOCK = re.compile(r"# >>> polinrider-survival-kit >>>.*?# <<< polinrider-survival-kit <<<\n?", re.S)
try: old = json.load(open(store))
except (OSError, ValueError): old = {}
new = {}
for name in (".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile"):
    path = os.path.join(home, name)
    if not os.path.isfile(path): continue
    try: text = BLOCK.sub("", open(path, encoding="utf-8", errors="replace").read()).rstrip()
    except OSError: continue
    new[name] = hashlib.sha256(text.encode()).hexdigest()
    if name in old and old[name] != new[name]:
        print("~/" + name + " changed since the last check - check it contains nothing you didn't add")
try: json.dump(new, open(store, "w"))
except OSError: pass
PYEOF
)
fi
ls "$HOME/Library/LaunchAgents" /Library/LaunchAgents 2>/dev/null | grep -qi "^com\.apple\." && chk "Apple-named item in a third-party LaunchAgents folder (fake Apple names are a red flag)"
crontab -l 2>/dev/null | grep -qE "curl|wget|node|python|base64|/tmp/" && chk "crontab runs a download/script — review: crontab -l"
[ $warn -eq $n ] && out "  ✅ nothing unusual"

# ---------------------------------------------------------------- 4. network
out "4. Connections to known attacker servers"
C2='166\.88\.(54\.158|134\.62|134\.75|134\.82|4\.2|73\.46)|198\.105\.127\.210|23\.27\.(202\.27|120\.142|13\.43|13\.135|20\.187)|154\.91\.0\.103|188\.43\.33\.249|202\.155\.8\.173|136\.0\.9\.8|179\.43\.166\.242|195\.201\.194\.107|193\.247\.144\.38|45\.137\.198\.133|181\.214\.149\.14[78]|91\.218\.183\.174|150\.251\.113\.223'
# anchored: the remote address follows "->" and is followed by ":port", so 123.27.13.43 or 136.0.9.80 can't match
hit="$(lsof -nP -iTCP 2>/dev/null | grep -E -- "->($C2):" | head -1)"
if [ -n "$hit" ]; then bad "connection to a known attacker server: $hit"; else out "  ✅ none"; fi

# ---------------------------------------------------------------- 5. projects
out "5. Projects (checkrepo)"
# new detections first: the signed feed (feed.py) - on unless turned off in the dashboard's Settings
if [ -n "$PY" ] && [ -f "$DEST/feed.py" ] && [ "$(setting feed_updates true)" = "true" ]; then
  feedout="$("$PY" "$DEST/feed.py" update 2>&1)" && FEEDOK=true || FEEDOK=false
  out "  $(printf '%s\n' "$feedout" | head -1)"
fi
if [ -n "$PY" ] && [ -f "$DEST/checkrepo.py" ]; then
  roots=(); cand=()
  if [ -f "$DEST/projects.txt" ]; then
    while IFS= read -r l || [ -n "$l" ]; do
      l="${l%%#*}"; l="$(printf '%s' "$l" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"   # drop comments / blanks
      [ -n "$l" ] && cand+=("${l/#\~/$HOME}")
    done < "$DEST/projects.txt"
  else
    cand=("$HOME/Documents" "$HOME/Desktop" "$HOME/Downloads" "$HOME/code" "$HOME/projects")
  fi
  for d in ${cand[@]+"${cand[@]}"}; do
    if [ ! -d "$d" ]; then [ -f "$DEST/projects.txt" ] && chk "project folder not found, skipped: ${d/#$HOME/~} — remove it in Ardvane › Settings › What gets scanned if it's gone for good"; continue; fi
    if ls "$d" >/dev/null 2>&1; then roots+=("$d")
    else chk "can't read ${d/#$HOME/~} — macOS keeps background checks out of Documents, Desktop and Downloads. Open Ardvane: on the Overview, \"Allow access\" lets the daily check in (once), and \"Scan them now\" scans them right away"; fi
  done
  # scan_dir DIR: report checkrepo's verdict. No result (a crash, a hang) is "could not scan", never clean.
  scan_dir() {
    local line where="${1/#$HOME/~}"
    line="$("$PY" "$DEST/checkrepo.py" --summary "$1" 2>/dev/null)"
    case "${line%% *}" in
      0) ;;
      1) bad "DANGER in $where: ${line#* }"; infected+=(--project "$1") ;;
      2) chk "worth a look in $where: ${line#* }" ;;
      *) chk "could not scan $where (${line#* }) — run: checkrepo \"$where\"" ;;
    esac
  }
  # repo_hooks DIR: a repository can switch Ardvane's hooks off for itself with its own core.hooksPath. Husky and
  # lefthook point it at a folder inside the repo (fine); pointing it anywhere else (e.g. /dev/null) is not.
  repo_hooks() {
    local hp top real
    hp="$(git -C "$1" config --local --get core.hooksPath 2>/dev/null)" || return 0
    top="$(cd "$1" && pwd -P)"; real="$(cd "$1" && cd "${hp/#\~/$HOME}" 2>/dev/null && pwd -P)"
    case "$real" in "$top"/*) ;; *) chk "git hooks are switched off in ${1/#$HOME/~} (its core.hooksPath='$hp'), so clones and pushes there aren't checked" ;; esac
  }
  repos=0; infected=()
  [ ${#roots[@]} -gt 0 ] && while IFS= read -r g; do
    repos=$((repos+1)); scan_dir "$(dirname "$g")"; repo_hooks "$(dirname "$g")"
  done < <(find "${roots[@]}" -maxdepth 5 -name .git -type d -not -path "*/node_modules/*" 2>/dev/null)
  if [ ${#cand[@]} -eq 0 ]; then out "  no project folders chosen — add yours in Ardvane › Settings › What gets scanned"
  elif [ $repos -eq 0 ]; then chk "scanned 0 repositories — nothing was checked. Choose your project folders in Ardvane › Settings › What gets scanned"
  else out "  scanned $repos repositories"; fi
  [ -d "$HOME/Downloads" ] && scan_dir "$HOME/Downloads"
else
  chk "checkrepo is not installed — run ../../mac/install.sh"
fi

# ---------------------------------------------------------------- 6. protections still on
out "6. Protections"
n=$danger; nw=$warn
# --includes: the value git really uses, even when it comes from an [include]d file
hp="$(git config --global --includes --get core.hooksPath 2>/dev/null)"
if [ "$hp" != "$DEST/hooks" ]; then
  if [ -f "$DEST/hooks-enabled" ]; then bad "TAMPERED: global git hooks were turned off (core.hooksPath='$hp') — re-run the installer"
  else chk "git hooks are not enabled (you kept your own hooks folder) — clones/pushes aren't scanned automatically"; fi
elif [ -f "$DEST/hooks-enabled" ]; then
  # every hook must still be the dispatcher: a link to it (macOS/Linux) or an identical copy
  for h in pre-push post-checkout post-merge post-rewrite; do
    f="$DEST/hooks/$h"
    if [ ! -e "$f" ]; then bad "TAMPERED: the git hook $h was removed — re-run the installer"
    elif [ -L "$f" ]; then [ "$(readlink "$f")" = "dispatch" ] || bad "TAMPERED: the git hook $h now runs $(readlink "$f") instead of Ardvane"
    elif ! cmp -s "$f" "$DEST/hooks/dispatch"; then bad "TAMPERED: the git hook $h was replaced"; fi
  done
fi
# [includeIf "gitdir:..."] only applies inside matching repos, so --includes above can't see it: read each included file
while IFS= read -r inc; do
  f="${inc/#\~/$HOME}"; v="$(git config --file "$f" --get core.hooksPath 2>/dev/null)"
  [ -n "$v" ] && [ "$v" != "$DEST/hooks" ] && bad "TAMPERED: ${f/#$HOME/~} (included by your git config) sets core.hooksPath='$v', which turns Ardvane's hooks off"
done < <(git config --global --get-regexp '^include(if\..*)?\.path$' 2>/dev/null | cut -d' ' -f2-)
if [ -f "$DEST/fingerprints.txt" ]; then
  while read -r sum file; do
    if [ ! -f "$file" ]; then bad "TAMPERED: ${file/#$HOME/~} was deleted"
    elif [ "$(shasum -a 256 "$file" | cut -d' ' -f1)" != "$sum" ]; then bad "TAMPERED: ${file/#$HOME/~} was modified"; fi
  done < "$DEST/fingerprints.txt"
fi
# the shell setup (checkrepo command, safe clone) lives in a marked block of your shell profile
if [ -f "$DEST/hooks-enabled" ] && ! grep -qsF "# >>> polinrider-survival-kit >>>" "${ZDOTDIR:-$HOME}/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; then
  chk "Ardvane's shell setup is missing from your shell profile, so safe clone is off — re-run the installer"
fi
command -v npm >/dev/null && [ "$(npm config get ignore-scripts 2>/dev/null)" != "true" ] && chk "npm ignore-scripts is off"
s="$HOME/Library/Application Support/Code/User/settings.json"
[ -f "$s" ] && ! grep -q '"task.allowAutomaticTasks": *"off"' "$s" && chk "VS Code automatic tasks are not off"
# editor extensions: a NEW extension is worth a look, an update of one you already had is not (they update weekly)
seen="$DEST/extensions-seen.txt"; now_ids="$(mktemp)"
for d in "$HOME/.vscode/extensions" "$HOME/.cursor/extensions" "$HOME/.windsurf/extensions"; do
  [ -d "$d" ] && find "$d" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sed -E 's#.*/##; s/-[0-9]+\.[0-9]+\.[0-9]+.*$//' | tr 'A-Z' 'a-z'
done | sort -u > "$now_ids"
if [ -f "$seen" ]; then
  while IFS= read -r id; do [ -n "$id" ] && chk "new editor extension installed: $id — make sure you trust its publisher"; done < <(comm -13 "$seen" "$now_ids")
  ups="$(find "$HOME/.vscode/extensions" "$HOME/.cursor/extensions" "$HOME/.windsurf/extensions" -maxdepth 1 -mindepth 1 -type d -mtime -1 2>/dev/null \
         | sed -E 's#.*/##; s/-[0-9]+\.[0-9]+\.[0-9]+.*$//' | tr 'A-Z' 'a-z' | sort -u | comm -12 "$seen" - | tr '\n' ' ')"
  [ -n "$ups" ] && out "  editor extensions updated: $ups"
fi
mv "$now_ids" "$seen"      # what is installed now: an extension removed and installed again counts as new
host protections
csrutil status 2>/dev/null | grep -q enabled || chk "System Integrity Protection is not enabled"
spctl --status 2>/dev/null | grep -q enabled || chk "Gatekeeper is not enabled"
[ $danger -eq $n ] && [ $warn -eq $nw ] && out "  ✅ intact"

# ---------------------------------------------------------------- 7. GitHub (opt-in, set in the dashboard's Settings)
# arguments for github_check.py, one per line: the account (when its check is on), then --repo <name> per listed repo.
# Names go through github_check's own parser, so a hand-edited bad entry is skipped (as in the dashboard).
gh_args=()
[ -n "$PY" ] && [ -f "$DEST/settings.json" ] && [ -f "$DEST/github_check.py" ] && while IFS= read -r a; do [ -n "$a" ] && gh_args+=("$a"); done < <("$PY" -c 'import json,sys
sys.path.insert(0, sys.argv[2])
try:
    from github_check import USER_RE, parse_repo
    s = json.load(open(sys.argv[1], encoding="utf-8"))
    if s.get("github_enabled") and USER_RE.fullmatch(str(s.get("github_user", ""))):
        print(s["github_user"])
        if s.get("github_scope") == "owned": print("--owned-only")
    for r in s.get("github_repos") or []:
        try: name = parse_repo(r)
        except ValueError: continue
        print("--repo"); print(name)
except Exception: pass' "$DEST/settings.json" "$DEST" 2>/dev/null)
if [ ${#gh_args[@]} -gt 0 ] && [ -f "$DEST/github_check.py" ]; then
  out "7. GitHub"
  ghout="$("$PY" "$DEST/github_check.py" "${gh_args[@]}" 2>&1)"; ghrc=$?
  while IFS= read -r l; do
    case "$l" in
      *"🛑"*) danger=$((danger+1)); out "$l" ;;
      *"⚠️"*) warn=$((warn+1)); out "$l" ;;
      "") ;;
      *) out "  $l" ;;
    esac
  done <<< "$ghout"
  [ $ghrc -eq 3 ] && chk "the GitHub check could not run (see the line above)"
fi

# ---------------------------------------------------------------- 8. automatic fixes (only in "Automatic" mode)
fixmode="$(setting autofix ask)"
if [ -n "$PY" ] && [ -f "$DEST/autofix.py" ] && { [ "$fixmode" = "auto" ] || [ "$fixmode" = "all" ]; }; then
  fixed="$("$PY" "$DEST/autofix.py" auto ${infected[@]+"${infected[@]}"} 2>&1)"
  if [ -n "$fixed" ]; then
    out "8. Automatic fixes"
    while IFS= read -r l; do out "$l"; done <<< "$fixed"
    [ $danger -gt 0 ] && out "  Files were removed from this computer, but anything stolen before is still stolen — finish the recovery checklist."
  fi
fi

# ---------------------------------------------------------------- 9. changes since your baseline (once you have saved one: `ardvane baseline save`)
if [ -f "$DEST/baseline/baseline.json" ]; then
  out "9. Changes since your baseline"
  n=$danger; nw=$warn; BASE=""; BASEWHY=""
  if [ -z "$PY" ] || [ ! -f "$DEST/baseline.py" ]; then BASEWHY="Python 3.8 or newer or baseline.py was not found"
  else
    berr="$(mktemp 2>/dev/null || echo /dev/null)"
    BASE="$("$PY" "$DEST/baseline.py" check 2>"$berr")" || { BASEWHY="baseline.py crashed: $(tail -n 1 "$berr" 2>/dev/null | cut -c1-120)"; BASE=""; }
    [ "$berr" = /dev/null ] || rm -f "$berr"
  fi
  if [ -n "$BASEWHY" ]; then chk "Changes since your baseline were NOT checked: $BASEWHY."
  else
    while IFS=$'\t' read -r lvl text path group; do
      case "$lvl" in D) bad "$text" ;; W) chk "$text" ;; I) out "  $text" ;; esac
    done <<< "$BASE"
    [ $danger -eq $n ] && [ $warn -eq $nw ] && out "  no changes in what the baseline watches (docs/baseline.md says what that does and does not cover)"
  fi
fi

# ---------------------------------------------------------------- verdict
out ""
if [ $danger -gt 0 ]; then verdict="ACTION NEEDED — $danger serious finding(s). Don't open affected projects; see docs/after-a-scan/if-danger-found.md"
elif [ $warn -gt 0 ]; then verdict="Clean, $warn item(s) worth a look"
else verdict="ALL CLEAN — no signs of malware, protections intact"; fi
# what this check could NOT look at on this system, and how old the detection list is (never silent about gaps)
if [ "$(uname)" = "Darwin" ]; then gaps="programs listening for connections, and anything inside folders macOS blocked this check from reading"
else gaps="no daily scheduler here, editors other than VS Code and Cursor, and systemd system services"; fi
age="$([ -n "$PY" ] && [ -f "$DEST/feed.py" ] && "$PY" "$DEST/feed.py" status 2>/dev/null | head -n 1)"
case "$age" in "Detection list:"*) ;; *) age="Detection list: age unknown" ;; esac
out ""
out "Coverage: not checked here: $gaps. $age."
{ echo "VERDICT: $verdict"; echo; cat "$REPORT"; } > "$REPORT.tmp" && mv "$REPORT.tmp" "$REPORT"
cat "$REPORT"
# a small status file for the dashboard: when the last check ran and whether its parts worked (written atomically, private)
if [ $danger -gt 0 ]; then sv=danger; elif [ $warn -gt 0 ]; then sv=warn; else sv=clean; fi
hk=true; [ $HOSTOK -eq 1 ] || hk=false
( umask 077; printf '{"time": %s, "verdict": "%s", "hostcheck_ok": %s, "feed_ok": %s}\n' "$(date +%s)" "$sv" "$hk" "$FEEDOK" > "$DEST/daily-status.json.tmp" \
  && mv -f "$DEST/daily-status.json.tmp" "$DEST/daily-status.json" ) 2>/dev/null
[ -z "${CHECKREPO_NO_NOTIFY:-}" ] && osascript -e "display notification \"$verdict\" with title \"Daily security check\" subtitle \"Report: ~/.checkrepo/reports\"" 2>/dev/null
[ $danger -gt 0 ] && exit 1 || exit 0
