# What each computer gets

Ardvane runs on macOS, Linux and Windows, but not every feature is on every system yet. This table says exactly
what you get, so you know what is and is not being checked on yours.

**yes** = works as described. **partly** = works, with the limit written next to it. **no** = not available.

| | macOS | Linux | Windows (beta) |
|---|---|---|---|
| **Dashboard and `ardvane` command** | yes | yes | yes |
| **Scan: malware locations, processes, connections to known attacker servers** | yes | yes | partly: a shorter list of known locations and process names than macOS |
| **Scan: your git projects, packages and history** | yes | yes | yes |
| **Scan: login items and startup (persistence)** | yes: LaunchAgents, cron, shell start-up files | partly: systemd user services, autostart entries, cron, shell start-up files | partly: Startup folder, Run keys, Task Scheduler. Machine-wide Run keys, services and WMI are not checked |
| **Scan: editor settings and extensions** | yes: VS Code, Cursor, Windsurf, and known-bad extensions | partly: VS Code and Cursor settings; known-bad extensions | partly: editor settings; extensions are listed, not checked against known-bad ones |
| **Scan: AI-agent settings** (Claude Code, Cursor, Gemini, Windsurf, Claude Desktop) | yes | partly: assumes `~/.config` | no |
| **Scan: plain-text secrets** | yes | partly: found by the scan, not by the daily check | no (the dashboard's Secrets page still works) |
| **What changed** (a baseline of start-up items, shell files, git settings and AI-tool settings: [baseline](baseline.md)) | yes: LaunchAgents and LaunchDaemons, cron | partly: systemd user units, autostart, cron | partly, new: Run keys, Startup folder, scheduled tasks. Tested against stand-ins, not yet on real Windows machines |
| **Auto-run report** (what a folder or your AI-tool settings can run by itself: [auto-run](auto-run.md)) | yes | yes | yes: AI-tool settings are read from `%APPDATA%` |
| **Daily check (a scheduled job)** | yes: launchd, through the Ardvane app | **no**: nothing is scheduled. The dashboard shows a cron line that runs a quick scan, which is a smaller check | yes: Task Scheduler, only while you are signed in |
| **Daily check: machine checks** (the extra checks listed above) | yes | no | partly: a shorter set; the report says what it did not check |
| **Daily check: changes since your baseline** | yes, once you have saved a baseline | no daily check; run `ardvane baseline diff` | yes, once you have saved a baseline |
| **Git hooks** (warn after clone, pull and checkout; block a push) | yes | yes | yes (through the bash that comes with Git for Windows) |
| **Safe clone** (check a repository before its files are written) | yes: zsh, bash | yes: bash, zsh | yes: PowerShell, Git Bash |
| **Safe install** (`npm`, `pnpm`, `yarn`, `bun`, `pip`) | yes: zsh, bash | yes: bash, zsh | yes: PowerShell, Git Bash |
| **Open safely (sandbox)** | yes: Docker, OrbStack, Colima or Podman | yes: Docker or Podman | yes: Docker Desktop |
| **GitHub tools** (account audit, workflow audit, scan repositories, block force pushes, tell the owner) | yes, with the GitHub CLI | yes, with the GitHub CLI | yes, with the GitHub CLI |
| **App icon** | yes: Applications folder | yes: applications menu | yes: Start menu |

Things that are the same everywhere: the scan only reads files, the detection list is checked the same way, and the
fixes ask you first by default.

## What this means for you

- **macOS** is the best-covered system and has had the most real-world use.
- **Linux** gets the scan, the git hooks, safe clone and safe install, but **no daily check**. Run `ardvane scan`
  yourself now and then, or schedule `ardvane scan --quick` with cron.
- **Windows** is beta. The scripts get less real-world use than macOS and the checks cover less (see the table).
  Reports of what worked and what did not are very welcome.

How the Windows scripts are tested: on every change the project's automatic tests parse every PowerShell script,
dry-run the installer, run the quick scan and run the dashboard's backend tests. The daily check script has its own
test where it can run. That is not the same as being used on many real computers.

See also: [the daily check](daily-routine.md) and [what `checkrepo` covers](checkrepo.md).
