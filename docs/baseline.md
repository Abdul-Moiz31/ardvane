# What changed: your baseline

A scan answers "does anything here look like malware?". A **baseline** answers a different question: **what changed
since I last looked?** Ardvane remembers the places on your computer where code can start by itself, and tells you in
plain words when something there is added, removed or changed.

```
ardvane baseline save      # remember how things are now
ardvane baseline diff      # what changed since, and why it might matter
ardvane baseline status    # when it was saved, how, and whether its file was altered
ardvane baseline save --update   # accept the changes you recognise (the old baseline is kept)
```

The dashboard has the same thing on the **What changed** page. The daily check (macOS and Windows) compares your
computer with the baseline every day, once you have saved one, and adds what it finds to the report and your to-do list.

## What a baseline is, and is not

- **Trusted as of the day you save it, not proven clean.** If something was already on the computer then, it is in the
  baseline. Run `ardvane scan` first and save the baseline once you trust the result. Ardvane says this when you save,
  and on the status page.
- **A list of changes, never a verdict.** "Nothing changed" does not mean the computer is safe: only the places listed
  below are watched.
- **It is never overwritten quietly.** `save` refuses when a baseline exists. `save --update` is the only way to replace
  it, shows how many changes you accepted, and keeps the previous baseline next to it (`previous.json`). The dashboard
  only accepts the changes you were shown.
- **Old baselines say so.** After 30 days the status and the daily check ask you to review and refresh it.
- **Changes stay until you accept them.** Each change shows the day it was first noticed.

## What it watches

| | macOS | Linux | Windows (beta) |
|---|---|---|---|
| **Start-up items** | LaunchAgents (yours and all users'), LaunchDaemons, cron jobs | systemd user services and timers, autostart entries, cron jobs | Run and RunOnce keys (current user and the whole machine), the Startup folder, scheduled tasks outside Microsoft's own |
| **Shell start-up files** | `.zshrc`, `.zprofile`, `.zshenv`, `.zlogin`, `.bash_profile`, `.bash_login`, `.bashrc`, `.bash_logout`, `.profile`, fish `config.fish`, and the files they load with `source` or `.` (one level) | the same | PowerShell profiles in `Documents\PowerShell` and `Documents\WindowsPowerShell`, and the files they load |
| **Git settings that run a program** | `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.askPass`, `core.gitProxy`, `core.pager`, `core.editor`, `init.templateDir` (and its hooks), credential helpers, `gpg.program`, `url.*.insteadOf`, filter / diff / merge drivers, aliases that start with `!`, included files | the same | the same |
| **AI tools** | Settings, hooks, MCP servers, status lines, API-key helpers and pre-approvals of Claude Code, Claude Desktop, Cursor, Gemini, Windsurf and VS Code; instruction files; the files in their `commands`, `agents`, `hooks`, `skills`, `rules`, `prompts` and `extensions` folders | the same (under `~/.config`) | the same (under `%APPDATA%`) |

**Not watched** (the status page lists these too): macOS Login Items in System Settings (macOS keeps them in a private
database); systemd system services and `/etc/cron.*`; Windows services, WMI event subscriptions, Winlogon and Image File
Execution Options; PATH order and shell functions; Copilot, Cline, Roo, Continue and Amazon Q settings; installed AI-tool
plugins; the Ardvane files themselves (the daily check has its own tamper check for those). If a part could not be
read when the baseline was saved or compared, it is reported as **not checked** and its items are never shown as
"removed".

The Windows collectors have been tested against stand-ins for the registry and `schtasks` on every system, but not yet on
real Windows machines: please report what you see.

## What it stores

A fingerprint (SHA-256), the size, the permissions and a one-line description of each item, in
`~/.checkrepo/baseline/baseline.json` (readable only by you, written atomically). **Never** the contents of a file, a key
or a password: a credential inside a URL or an option is cut out of the description. A shell start-up file is
fingerprinted without Ardvane's own block, so protecting and unprotecting is not reported as a change.

## How serious is a change?

Severity comes from what the item can do, not from its name.

| | Meaning |
|---|---|
| **Look now** | It downloads code and runs it, or runs a program from a hidden or temporary folder, or Ardvane's scanner rules flag what it runs. |
| **Review** | A start-up item, shell file, git setting or AI-tool hook/server was added or changed. Usually something you installed. |
| **FYI** | Something was removed, or an AI-tool prompt or script changed. |

Ardvane's own daily check is explained as such, and its removal is a *Review*: nothing runs the daily check without it.

## Same-user malware can rewrite a local baseline

Malware that runs as you can edit any file you can, this one included. Ardvane makes that harder to miss, not
impossible:

- the baseline is a hash chain: each save links to the one before, and `status` says when the file no longer matches;
- `status` prints a **fingerprint**: copy it somewhere Ardvane cannot reach (a private note) now and then, and compare;
- the daily check keeps running the comparison, and the dashboard warns when the daily check has stopped.

None of this replaces a scan, and none of it can prove the computer is clean.

## Exit codes of `ardvane baseline diff`

`0` nothing changed · `1` a change that needs a look now · `2` changes to review · `3` no baseline (or bad usage) ·
`4` it could not finish (never read as "nothing changed").
