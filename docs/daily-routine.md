# Daily routine — a security check every morning

The scanner and git hooks protect you when code **arrives**. The daily routine catches anything that slips
past them — and tells you if malware has switched your protections off.

**Available on macOS and Windows. Linux has no daily check** (see [what each system gets](platforms.md)): on Linux, run
`ardvane scan` yourself, or schedule `ardvane scan --quick` with cron, which is a smaller check.

Every morning it checks (read-only). The list below is the macOS check; Windows runs a shorter version, and every report
ends with a `Coverage:` line that says what was not checked on your system:

1. **Known malware locations** — stealer folders (`~/.n2`, `~/.n3`, `~/.npl`, `~/.pyp`, `~/.node_modules`), the
   `MicrosoftSystem64` implant and its LaunchAgents / scheduled tasks, the `VSCodeUpdater` dropper folder.
2. **Suspicious processes** — `MicrosoftSystem64`, `SvcHostUpdate`, node running a "font" file, `node -e` loaders.
3. **Startup items and shell files** with a file date in the last 24 hours (a file whose date was set back is missed), fake Apple-named LaunchAgents, suspicious cron / Run keys.
4. **Connections to known attacker servers.**
5. **All your git projects** with `checkrepo`, plus your Downloads folder.
6. **Your protections** — git hooks still on, the kit's files unmodified (SHA-256 fingerprints), npm `ignore-scripts`,
   editor automatic tasks off, editor extensions installed in the last 24 hours, macOS SIP / Gatekeeper.
7. **Changes since your baseline** — only once you have run `ardvane baseline save`: start-up items, shell files, git
   settings and AI-tool settings that were added, removed or changed since, each explained in a sentence (see
   [What changed](baseline.md)). If the comparison cannot run, the report says so instead of saying nothing changed.

It ends with one line — `ALL CLEAN`, `Clean, N item(s) worth a look` or `ACTION NEEDED` — shows a notification,
and saves the full report to `~/.checkrepo/reports/YYYY-MM-DD.txt`. After each run it also writes
`~/.checkrepo/daily-status.json` (when it ran, the verdict, whether the machine checks and the detection-list update worked).

**Is it still running?** A scheduled job can stop without any sign: the computer was off, the job was removed, or the
computer checks failed. The dashboard's Overview reads that status file and shows a notice when the daily check is
switched on but has not run for more than 2 days, when its machine checks did not run, or when the detection list
is more than 14 days old. It cannot tell you about a day the dashboard was never opened, so open it now and then.

## Set it up

First install the scanner ([checkrepo.md](checkrepo.md)). Then run these from the repository folder:

| | Schedule it | Run it now |
|---|---|---|
| **macOS** | `bash mac/install-routine.sh` (or `… install-routine.sh 8:30` for 08:30) | `bash ~/.checkrepo/daily-check.sh` |
| **Windows** 🧪 beta | `powershell -ExecutionPolicy Bypass -File windows\install-routine.ps1 -At 08:30` | `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.checkrepo\daily-check.ps1"` |

- **Linux:** no scheduler is installed; see above.
- macOS uses **launchd**: if the Mac is asleep at the scheduled time, the check runs when it wakes (not if it was switched off).
- Windows uses **Task Scheduler** with "run as soon as possible after a missed start".
- **macOS privacy:** macOS doesn't let background jobs read Documents, Desktop or Downloads. With the Ardvane app
  installed (Protection → Ardvane app icon), the daily check runs *as the app*, so macOS asks once whether **Ardvane**
  may read those folders: allow it, and every daily check covers them. The Overview's **Allow access** runs the check
  now, so you can answer while you're at the computer; **Scan them now** scans the folders right away from the
  dashboard. Without the app, keep your projects in a folder macOS doesn't protect (`~/code`, `~/Developer`). Giving
  `/bin/bash` Full Disk Access is not recommended: it gives that access to every shell script on the computer.
- Choose which folders are scanned in **Ardvane → Settings → What gets scanned**: add a folder with the folder
  picker or by typing its path, remove it with ×, or go back to the defaults (Documents, Desktop, Downloads, `~/code`,
  `~/projects`, `source\repos`, whichever exist). The list is saved in `~/.checkrepo/projects.txt` (one folder per
  line, `#` for comments), which you can also edit by hand. A listed folder that is missing, such as a drive that
  isn't plugged in, is skipped and reported until it is back or you remove it. Your Downloads folder is always scanned.
- After updating the kit, re-run the install-routine script so the fingerprints are refreshed.
- Remove just the routine: `bash mac/install-routine.sh --remove` / `install-routine.ps1 -Remove`.
  (The kit's uninstaller also removes it.)

## Reading the report

| You see | Do this |
|---|---|
| `ALL CLEAN` | Nothing. |
| `worth a look` | Read the item. Usually it's something you did (installed an extension, edited `.zshrc`). If you didn't, treat it as DANGER. |
| `ACTION NEEDED` / `🛑` / `TAMPERED` | Stop. Don't open the affected project. Follow [`after-a-scan/if-danger-found.md`](after-a-scan/if-danger-found.md). |

Also do this by hand once a week (no tool can read it for you): open your **GitHub security log**, **tokens** and
**authorized apps** pages — see [`after-a-scan/hardening-checklist.md`](after-a-scan/hardening-checklist.md).

## Optional: let an AI assistant run it

If you use an AI coding assistant that can run scheduled tasks,
[`ai-assistant-routine.md`](ai-assistant-routine.md) is a ready-made prompt that runs the same checks and also looks at your
GitHub account for burst-pushes.
