#!/usr/bin/env bash
# Ardvane — uninstaller for macOS / Linux. Reverses install.sh and install-routine.sh.
# Leaves npm's ignore-scripts and your editor settings as they are (they are good defaults);
# the commands to revert them are printed at the end.

DEST="$HOME/.checkrepo"
BEGIN="# >>> polinrider-survival-kit >>>"; END="# <<< polinrider-survival-kit <<<"
PY="$(command -v python3 || command -v python)"
FAILED=0     # set when something could not be cleaned: the script then ends with an error instead of a cheerful "done"
LABEL="com.polinrider-survival-kit.daily-check"; PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

# 1. daily routine
if [ -f "$PLIST" ]; then
  launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null
  rm -f "$PLIST" && echo "✔ daily check removed"
fi

# 2. git hooks (restore a previous global hooks folder if the installer replaced one)
if [ "$(git config --global --get core.hooksPath)" = "$DEST/hooks" ]; then
  if [ -s "$DEST/previous-hooksPath" ]; then
    git config --global core.hooksPath "$(cat "$DEST/previous-hooksPath")" && echo "✔ restored your previous git hooks folder: $(cat "$DEST/previous-hooksPath")"
  else
    git config --global --unset core.hooksPath && echo "✔ global git hooks removed"
  fi
fi

# 3. shell files
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; do
  [ -f "$rc" ] || continue
  if [ -z "$PY" ]; then echo "✘ could not clean ${rc/#$HOME/~}: Python was not found. Delete the block between '$BEGIN' and '$END' by hand."; FAILED=1; continue; fi
  "$PY" - "$rc" "$BEGIN" "$END" <<'PYEOF'
import sys, re
rc, begin, end = sys.argv[1:4]
s = open(rc).read()
n = re.sub(r"\n*" + re.escape(begin) + r".*?" + re.escape(end) + r"\n?", "\n", s, flags=re.S)
if n != s:
    open(rc, "w").write(n)
    print("✔ cleaned", rc)
PYEOF
  [ $? -eq 0 ] || { echo "✘ could not clean ${rc/#$HOME/~} (is it read-only?). Delete the block between '$BEGIN' and '$END' by hand."; FAILED=1; }
done

# 4. files (reports and quarantined downloads are kept so you can review them)
if [ -d "$DEST" ]; then
  rm -rf "$DEST/bin" "$DEST/hooks" "$DEST/checkrepo.py" "$DEST/kitlib.py" "$DEST/github_check.py" "$DEST/github-seen.json" "$DEST/autofix.py" "$DEST/feed.py" "$DEST/ed25519.py" "$DEST/indicators.signed" "$DEST/safeinstall.py" "$DEST/hostcheck.py" "$DEST/baseline.py" "$DEST/surface.py" "$DEST/workflow_audit.py" "$DEST/sarif.py" "$DEST/baseline" "$DEST/github_protect.py" "$DEST/github-rulesets.json" "$DEST/osv-cache.json" "$DEST/python" "$DEST/malware-paths.txt" "$DEST/popular-npm.txt" "$DEST/popular-pypi.txt" "$DEST/daily-check.sh" "$DEST/fingerprints.txt" "$DEST/daily-status.json" "$DEST/daily-status.json.tmp" "$DEST/launchd.log" "$DEST/__pycache__" \
         "$DEST/hooks-enabled" "$DEST/previous-hooksPath"
  rmdir "$DEST" 2>/dev/null
  if [ -d "$DEST" ]; then
    echo "✔ removed the kit; kept in ~/.checkrepo for you to review or delete:"
    for k in "$DEST"/*; do [ -e "$k" ] && echo "    ${k/#$HOME/~}"; done
  else
    echo "✔ removed ~/.checkrepo"
  fi
fi
[ -d "$HOME/.config/checkrepo" ] && echo "  (your allowlist in ~/.config/checkrepo was kept)"
echo
echo "Kept on purpose (good defaults). To revert them too:"
echo "  npm config delete ignore-scripts"
echo "  remove \"task.allowAutomaticTasks\" / \"security.workspace.trust.*\" from your editor settings.json"
echo "  (the original files are saved next to them as settings.json.bak-checkrepo)"
if [ $FAILED -ne 0 ]; then
  echo
  echo "✘ Ardvane was NOT fully removed: see the lines marked ✘ above."
  exit 1
fi
echo "Open a new terminal window for the change to take effect."
