# Changelog

Each version's section becomes its GitHub release notes automatically. To release, raise `VERSION` in
`app/backend/config.py`, add a section here, and merge the pull request.

## 0.15.1

**To-do items now close themselves after a re-scan once what they warned about is fixed.**

- A warning found by a scan stayed on the to-do list for ever, even after you fixed it and scanned again: only the daily
  check could close it, and an older daily report could keep it open too. A scan now closes a warning it no longer reports,
  as long as it looked there: a quick scan counts for what is on this computer but not for your projects, a scan of some folders
  counts only for those folders (scan reports now say which, in a "Scanned folders:" line, and older reports without it are
  never assumed to cover a project), and GitHub findings, event warnings and every DANGER still stay until you close them.
  A closed warning comes back if a later check finds it again. [Details](docs/dashboard.md).

## 0.15.0

**What changed since last time, what can run by itself, and a workflow audit: the trust surface, written down.**

- **What changed (baseline).** `ardvane baseline save` remembers the places where code starts by itself: start-up items
  (macOS LaunchAgents, LaunchDaemons and cron; Linux systemd user units, autostart and cron; Windows Run keys, the
  Startup folder and scheduled tasks), shell start-up files and the files they `source`, the git settings that run a
  program, and your AI-tool settings, hooks, MCP servers and prompt folders. `ardvane baseline diff` lists what was
  added, removed or changed, worst first, each with a plain explanation, and the daily check and the new **What
  changed** page show it too. The first baseline is "trusted as of now, not proven clean"; a diff never says the computer
  is safe; `save` never overwrites quietly (`save --update` shows how many changes you accepted and keeps the old
  baseline); an old baseline says so; a part that could not be read is "not checked", never "removed"; the stored file
  holds fingerprints and one-line descriptions only (never file contents or credentials), is private to you and is a
  hash chain with a printed fingerprint so an edit outside Ardvane shows. [What it watches on each system](docs/baseline.md).
  The Windows collectors are tested against stand-ins, not yet on real Windows machines.
- **Auto-run report.** `ardvane surface FOLDER` and `ardvane surface --user` (and the **Auto-run** page) list every place a
  folder or your own AI-tool settings can run code without you typing a command: npm install scripts, editor tasks that
  run on folder open, dev containers, git hooks, AI-agent hooks, MCP servers, status lines and pre-approvals, instruction
  files, `.pth` files and `setup.py`, each with when it runs, why it matters and the scanner's verdict. It runs the
  scanner's own rules (no copied patterns); "nothing flagged" never means "safe", and the report says what it does not
  list. [Details](docs/auto-run.md).
- **GitHub workflow audit.** The GitHub audit now reads the GitHub Actions workflows of repositories you own, read-only:
  `pull_request_target` and `workflow_run` that run a pull request's code with secrets, command injection from
  `github.event.*`, unpinned third-party actions, missing or `write-all` permissions, `secrets: inherit`, self-hosted
  runners on public repositories and `id-token: write` in untrusted triggers (10 rules, each with its impact and a
  copy-paste fix; Ardvane never edits your repositories). It includes GitHub's change that blocks `pull_request_target`
  by default in public repositories from 2 December 2026. A workflow that could not be read is "not checked", never green.
  [Details and the source](docs/github-workflows.md).
- **SARIF output.** `ardvane check FOLDER --sarif FILE` (or `--format sarif`) writes SARIF 2.1.0 with stable rule ids,
  severities and fingerprints, and the GitHub Action's new `sarif: true` input writes it for upload to code scanning
  (permissions and an example step are in [the Action page](docs/github-action.md)). A scan that did not finish is an
  unsuccessful run in the file, never an empty clean result. Results point at files; the scanner does not record lines.
- **One test command.** `python run_all.py` runs every suite on macOS, Linux and Windows in a throw-away home with no git
  configuration, shows every failure in one run and exits non-zero if anything failed; CI runs exactly that.
- **Undo can overwrite, when you say so.** Undoing an older fix that has no recorded file hash, or a file you edited since,
  used to be possible only from the command line. The dashboard now explains what will be overwritten, that it cannot be
  undone, and needs you to type `overwrite`; the server checks it, and it is recorded in `ardvane log`.
- **Safe clone fails closed.** When the scan cannot finish (it failed, or took longer than its time limit), nothing is
  unpacked any more: the download is moved aside like a block and the clone exits 4, with how to retry with more time or
  to clone without the check.
- **Smaller fixes.** The machine checks now read AI-tool settings from `%APPDATA%` on Windows. The installers copy and the
  uninstallers remove the new scripts.

## 0.14.0

**Every claim made true: a scan says what it could not check, a hostile file can't hang it, pushes are checked commit by commit, and nothing that can go wrong goes wrong quietly.**

This release also contains everything in 0.13.0 below, which was never released on its own.

- **A scan tells you what it did not check.** Unreadable files, pipes, binary "text", files over 5 MB and history versions
  that could not be stored are now one warning each, with a count, and the output ends with a "Not scanned:" line. Every
  scan and daily check also ends with a "Coverage:" line: what this system does not check, and how old the detection
  list is. If the machine checks could not run at all, that is now a warning instead of an empty, clean-looking section.
- **A hostile file can no longer hang Ardvane.** Two patterns that took 25 s and 12 s on crafted files are fixed, and the
  git hooks, safe clone, history scan and GitHub Action stop a scan that runs too long (120 s; 300 s in the Action) and
  say it did not finish. Settings files with a BOM or in UTF-16/32 are now read, and a damaged settings file is a
  warning, not a silent skip.
- **Pre-push checks every commit in the push**, not only the last one, so malware added and removed in the same push is
  caught. If it cannot check (no Python, scanner missing, scan not finished) it blocks and tells you how to continue:
  `ARDVANE_HOOK_FAILOPEN=1 git push ...` or `--no-verify`.
- **Recovery starts with "disconnect first".** Some worms leave a program that watches the stolen GitHub token and
  erases your files when it stops working. The scan now flags that kind of watcher (a login item, service or scheduled
  job that polls your token), and the recovery checklist opens with disconnecting the computer, then checking for
  watchers, and only then cutting off access. Cutting off access now also revokes the whole OAuth authorization
  (including the GitHub CLI) and ends with a check that it is really gone. The after-a-scan guides follow the same order.
  Risky git settings (`core.fsmonitor`, `core.sshCommand`, `core.askPass`, `core.pager`, `core.editor`) now get their own
  to-do instead of "Review this item".
- **The GitHub check never shows green for something it could not read.** A repository whose protection could not be read
  is "not checked" with the reason, missing SSH-key permission, network errors and rate limits are notes, the audit says
  how old it is and is remembered per account, and the GitHub page and `ardvane branches list` tell apart "no audit yet",
  "nothing open" and "some repositories could not be read". The change log says what was really added.
- **Reports and issues are safe to post.** Text from a scanned repository can no longer inject links, mentions or HTML
  into the report, and Ardvane refuses to open a second issue in the same repository (a double click returns the first).
- **The fixer is safer.** It stops processes by the program they run, not by text that mentions a name, and re-checks
  the process just before stopping it. Script clean-up in macOS app folders needs real evidence and is never part of
  "remove malware too". Undo refuses to overwrite a file you edited after the fix (the command line can force it), checks
  the fix history before touching anything, and the history is locked against two things writing at once. The fix list
  shows "Automatically (remove malware mode)" for that mode.
- **The detection list expires and can't be rolled back.** It is signed with an expiry (60 days, renewed weekly), an
  expired list is not used, and Ardvane remembers the newest list it accepted so deleting its cache doesn't allow an old
  one back. `python3 scanner/feed.py status` shows how old it is. Failed updates say why (no connection, a certificate
  problem such as a company proxy, a bad signature, an older list, an expired list). Entries that would flag normal
  files are refused: short or common-code markers and bare public-suffix or shared-platform hosts. A finding that exists
  only because of the detection list is reported as `feed-indicator`, still blocks pushes, but is never quarantined
  automatically and never used to delete history.
- **The dashboard tells you when protection has gone quiet.** The Overview warns when the daily check has not run for more
  than 2 days, when its machine checks did not run, or when the detection list is over 14 days old, and no longer says
  you are protected while one of those is showing.
- **The Windows daily check updates its detections.** A bug had silently skipped that step. It also needs Python 3.8+ and
  the scheduled task uses the full path to PowerShell. The macOS helper app now keeps a log at `~/.checkrepo/launchd.log`,
  and the macOS uninstaller stops with an error if it cannot clean your shell files. The daily check writes
  `~/.checkrepo/daily-status.json` for the dashboard.
- **What Ardvane says about itself is true.** The dashboard no longer says "nothing leaves this computer": Settings, Privacy
  lists every service it contacts and why, and a test fails if the code contacts a host that list does not name.
  `ardvane log` lists dashboard changes too (protection, the daily check, the app icon, updates, the settings that change
  what it does on its own or looks up online) and says what it does not list. `ardvane doctor` shows a path under your home
  as `~/...` and nothing else. An old git is flagged with a to-do ("Update git") and the advice says a plain clone is
  affected too, not only a clone with submodules. Docs no longer overstate (pre-push, "scanned fully", Windows CI, Linux
  daily check, the GitHub Action's "signed" releases and an unsourced statistic); new `docs/platforms.md` shows what each
  system gets, and a test keeps quoted numbers and known-false phrases honest.
- **Tests:** a detection corpus for each attack family with a clean-code gate (and a weekly workflow that scans popular
  open-source projects), and end-to-end tests of the daily check, scan, install and uninstall in a throw-away home folder.
  Tests never use your own git signing key.

## 0.13.0

**Close the cheap gaps: an old git is now flagged, tags and rulesets are watched, the sandbox is pinned and checked, and everything Ardvane changes is listed.**

- **Old git is flagged (scan, daily check, `ardvane doctor`).** Git's security release of 10 Nov 2026 fixed a bug that
  lets a repository run code on your computer while it is cloned (CVE-2026-111760). Cloning with submodules is the known
  route, but a plain clone is affected too, so leaving out `--recurse-submodules` is not enough: update git. Ardvane compares
  your git with the fixed release of its line (2.50.2, 2.51.3, 2.52.1 … 2.56.1) and tells you what to update. Safe clone
  also refuses `--recurse-submodules` on a git that isn't fixed, before anything is downloaded
  (`ARDVANE_ALLOW_OLD_GIT=1` overrides); a plain clone is not blocked, so the update is what protects you. On an Apple or Linux distribution git, which often
  patch without changing the version number, it only warns and the clone goes ahead. The newest git found counts, because the daily check runs with a bare system PATH where only
  the older system git is visible.
- **Editor safety settings are watched.** The scan and the daily check now warn when VS Code runs a folder's automatic
  tasks without asking, when Workspace Trust is off, or, for Cursor and Windsurf, when it isn't turned on (Cursor ships
  with it off). Until now only the Protection page looked at this.
- **Release tags (`ardvane branches protect --tags`, a switch in the protect dialog).** A second ruleset stops every tag
  being rewritten or deleted, which is how the Trivy action was hijacked. Off by default, because a project that moves
  a floating `v1` tag on purpose would have that step refused. Undo removes both rulesets.
- **A removed ruleset is noticed.** The daily GitHub audit checks that every ruleset Ardvane added is still there and
  switched on. If someone with admin rights removed or disabled it, that is a warning ("treat your token as stolen if it
  wasn't you"). `ardvane branches check` does it on demand.
- **Persistence audit.** The scan now also looks for things that start at every login and survive reinstalling a tool:
  macOS LaunchAgents, Linux systemd user services, autostart entries and cron jobs that download and run code or run a
  program from a hidden or temporary folder; shell start-up lines that fetch and run code; and git settings
  (`core.fsmonitor`, `core.sshCommand`, `core.askPass`, `core.pager`, `core.editor`) that run one. Windows start-up entries are not covered yet.
- **Sandbox image pinned.** The default image is pinned to an exact digest instead of the moving `node:22-bookworm` tag,
  so what runs in your sandbox cannot change under you. It stays as it was until a release moves the pin.
- **Sandbox checks before it starts.** It refuses to copy a folder into a Docker or Podman that points at another
  computer, and stops with a clear message when there isn't room for the image. Fixed: a copied folder that is private to
  you (mode 700) could not be taken over by the container.
- **`ardvane log` lists the changes Ardvane makes**: fixes (with their undo), GitHub rulesets and issues, a rewritten
  history pushed, protection and the daily check turned on or off (from the command line or the dashboard), the app icon,
  updates to Ardvane, the settings that change what it does on its own or looks up online, and sandboxes opened. Not
  listed: detection-list downloads and Ardvane's own reports and caches. It holds only names and short descriptions.
  Kept in `~/.checkrepo/changes.jsonl`.
- **`ardvane doctor`** prints versions and what is on or off (protection, git, editors, detection list, Docker),
  with no user name, secret or path outside your home folder (a path under it is shown as `~/...`), so it can be pasted into a
  bug report.
- **"I ran something I don't trust" (To-do page).** Opens the recovery checklist in the right order and runs a quick scan
  without waiting for a scan to find malware first. "I think I'm infected" now leads there.
- Fixed: a failed fix now says why (the git protection fix failed repeatedly on one computer with only "git config failed").
- Windows now installs `hostcheck.py` and `github_protect.py` too, which the clone check and the audit need.
- 49 new tests. The tag ruleset and the removed-ruleset watch were also run against real GitHub (rewriting and deleting a tag were refused; removing the ruleset was noticed).

## 0.12.0

**Four new tools: block force pushes, warn a repository's owner, open coding tests safely, and get off plain-text credentials.**

- **Block force pushes (GitHub page, `ardvane branches`).** The GitHub check already lists your repositories that
  a stolen token could force-push. One click (or `ardvane branches protect --all`) adds a ruleset to each one's default
  branch that refuses force pushes and deleting the branch, with no exceptions. You see exactly what will be added
  first; every ruleset is remembered and can be undone. Needs the signed-in GitHub CLI and repositories you administer.
- **Tell the owner (GitHub page, `ardvane report-owner owner/name`).** For a repository shared with you that carries
  malware, Ardvane scans every branch on GitHub (nothing is cloned) and writes the report its owner needs: what was
  found and where, why it matters, and what to do in order. Copy it, save it, send it privately, or open it as an issue
  after typing the repository's name. The report holds nothing about your computer.
- **Open safely (Protection page, `ardvane sandbox owner/name`).** Scans a coding test first, then opens it in a throwaway
  Docker or Podman container that shares none of your files, keys or environment (all capabilities dropped, memory,
  CPU and process limits), clones inside the container with git hooks off, and deletes the container when you leave.
  Nothing is opened if malware is found. If Docker (or Podman) is installed but not running, Ardvane starts it and
  waits for it (macOS: Docker Desktop, OrbStack, Colima; Windows: Docker Desktop); if neither is installed it says where
  to get one. The first run downloads the image once (about 1.6 GB).
- **Secrets page (`ardvane secrets`).** Finds credentials sitting in plain text files (AWS keys, GitHub CLI token, npm,
  Docker, git, PyPI, Kubernetes, Google Cloud), shows how long ago each file changed and walks you off them step by
  step: SSO or the keychain first, the old key last. It never shows a secret and never edits those files.
- New tests for all four, including that the sandbox mounts nothing and passes nothing from your computer.

## 0.11.3

**Ardvane no longer raises alarms about itself, and the GitHub check is easier to find.**

- Fixed false alarms from Ardvane's own files and activity:
  - the process check no longer reports a shell started with `-c` (a terminal, an AI assistant, a script) that merely
    mentions a malware name; the program it actually runs is still checked on its own;
  - scanning a folder above `~/.checkrepo` no longer reports Ardvane's own records (the to-do list quotes findings,
    quarantine and history backups hold malware on purpose);
  - the daily check no longer warns about a shell startup file because Ardvane's own protection block was added to
    it or removed; it now warns when anything else in the file changed since the last check.
  A new test scans Ardvane's source, its installed copy and its records on every change, and the Windows tests now
  scan an installed copy too.
- The Overview offers to turn on the GitHub check in one click when the GitHub CLI is already signed in.
- The history screens show `~/.checkrepo/...` instead of your full home folder path.
- The README is current: the new features, the real test counts, plain headings and the right Action version.

## 0.11.2

- Fixed a false alarm on Windows: the machine scan reported Ardvane's own documentation (`microsoftsystem64-implant.md`, inside the
  pipx install) as malware. The known-locations search now matches exact implant file names only and skips installed
  packages.

## 0.11.1

- Bigger, easier to read type in the dashboard: every text size one step up (body 15px, labels 14px), brighter secondary
  and muted text in light and dark mode, and a wider sidebar.

## 0.11.0

**A new look for the dashboard, and a new mark: the vane.**

- The dashboard is redesigned to match the new website: ink-tinted surfaces, one sea-glass teal accent, Geist and
  Geist Mono (bundled with the app, so nothing loads from the internet), sentence-case labels instead of small
  capitals, and calmer buttons and tags. Light and dark mode both follow it.
- New logo and app icon: a weather vane, the "vane" in Ardvane, replacing the shield. Re-add the app icon from
  Protection to see it in your Applications folder or Start menu.

## 0.10.0

**Ardvane now looks through a repository's whole history, cleans malware out of it, audits your GitHub account,
checks a package's reputation before you install it, and the daily check can finally cover your Documents folder.**

- **History.** A new History page (and `ardvane history scan`) checks every version of every file on every branch, tag
  and commit of a local repository or a GitHub repository, and says whether malware is in a branch's current files or
  only in older commits. A GitHub repository is downloaded with its history into a temporary folder and deleted after.
- **Clean history.** For a repository you administer, Ardvane prepares a clean history: a complete backup first, then
  every commit on every branch and tag rewritten - files that are only malware are left out, your own files lose only
  the injected part - and the result is checked again. You see what changes on each branch; nothing is pushed until
  you type the repository's name. The push is refused if anyone pushed in the meantime. No extra tools needed.
- **GitHub account audit** (with the GitHub CLI logged in, once a day): self-hosted runners (DANGER for the
  Sha1-Hulud worm's), deploy keys and SSH keys added in the last 30 days, webhooks to data-collection services,
  pending collaborator invitations, and repositories a stolen token could force-push.
  The Scan page shows the GitHub check live: each repository as it's audited, each branch as it's scanned (with how much of a
  big repository is downloaded so far), and the result for each.
  Repositories other people shared with you are labelled "shared with you".
- **Choose which GitHub repositories are checked.** Settings > GitHub: every repository you can push to (the default -
  the worm spreads through all of them), or only yours and your organizations'. **Choose from my GitHub
  repositories** lists them all - yours, your organizations' and ones shared with you - to search and tick the ones
  scanned on every branch, instead of typing their names.
- **Package reputation before installing.** For the packages you name, safe install now also checks the npm registry
  or PyPI: a package created this week, a release by someone who never published the package before, or a name one
  typo away from a popular package (`raect`, `reqeusts`) make it ask before installing. A brand-new release of an
  established package and install scripts are shown.
- **The daily check can read Documents, Desktop and Downloads.** With the Ardvane app installed, the daily check runs
  as the app, so macOS asks once whether Ardvane may read those folders - instead of advising Full Disk Access for
  every shell script. The Overview's **Allow access** asks right away.

## 0.9.0

- **Update Ardvane from the dashboard.** When a new version is out, the Overview says so, with what's new. **Update**
  shows the release notes first, then installs the new version the way you installed Ardvane (Homebrew, pipx or a git
  clone), refreshes your protection and the daily check from it, and restarts the dashboard on it - the page reloads
  by itself. Settings → Updates shows your version and has **Check now** and an on/off switch. Ardvane looks for a
  new version about twice a day while the dashboard is open: one download from GitHub (PyPI for pipx) that sends
  nothing about this computer. Homebrew is only offered versions its tap already has.
- **"I think I'm infected" is calm until it matters:** the link to the recovery guide is always in the sidebar,
  but it is only red while a scan has found a threat.
- **Fewer false alarms:** the standard `.pth` files Python tools write (virtualenv, setuptools, editable installs,
  namespace packages) are no longer reported anywhere, including inside build caches such as `.vercel/cache`.

## 0.8.0

- **Secrets committed to your repositories.** GitHub, npm, AWS, OpenAI, Anthropic, Slack, Stripe and PyPI keys and
  private keys in the files a repository would share, and `.env` files that aren't git-ignored. Only formats that can't
  be anything else count, placeholders are ignored, and git-ignored files are never reported. Shown as "worth a look",
  with the steps to revoke the key and remove it from history.
- **Credentials in plain files on this computer:** npm, GitHub CLI, AWS, Docker, PyPI, git and netrc credentials kept
  in files that stealers copy first, with the safer place for each. Their values are never read out or shown. After
  an infection, this is your list of what to rotate.
- **Worm traces in your GitHub account:** repositories the Shai-Hulud worms create to publish stolen secrets
  ("Sha1-Hulud: The Second Coming.", "Shai-Hulud: Here We Go Again.", `s1ngularity-repository`) are reported as
  DANGER by the GitHub check.
- **Fewer false alarms:** the `.pth` files every virtualenv and setuptools install creates are no longer reported;
  a `.pth` that runs hidden code is still caught, also inside a project's own `.venv`.

## 0.7.0

- **A new look for the dashboard: "Midnight".** Chosen from three directions inspired by Motion (Framer Motion), the
  tools developers already use, and the security apps in this space. Near-black surfaces, bold headlines, monospace
  labels and numbers, and one electric-lime accent for the things you act on. The verdict is a big headline with a
  status ring in its colour, which sweeps while a scan runs.
- **Light mode** keeps the same design on near-white, with a deeper lime so everything stays readable. Auto follows
  your computer.
- **Motion that feels physical**: pages spring in when you open them, lists and chart bars follow in sequence, numbers
  count up, buttons and toggles respond with a spring. It's Framer Motion's spring, computed in the browser - no
  library, no download - and it turns off when your system asks for reduced motion.

## 0.6.0

**Ardvane can now clean up what it finds, on its own if you let it.**

- **New fix mode: "Automatic: remove malware too"** (Settings → Fixes). As soon as a scan or the daily check finds
  malware, Ardvane stops malware processes, quarantines malware files, loose scripts and malicious editor extensions,
  removes the shutdown line malware adds to shell start-up files, and cleans infected projects.
- **Infected projects are cleaned, not moved away.** Only the malicious parts go: the code hidden after spaces in a
  build config, fake fonts and payload files, the worm's `.gitignore` lines and install scripts, invisible instructions in
  AI-agent files, malicious tasks, hooks and workflows. Your own code, settings and dependencies stay exactly as they
  were. The same cleanups are offered as **Fix…** buttons in "Ask me" mode.
- **Nothing is deleted, everything can be undone.** Quarantined files and the original of every edited file are kept
  in `~/.checkrepo/quarantine`, and each fix is checked afterwards. Moving a whole project, anything on GitHub and
  rotating secrets still wait for you.

## 0.5.0

**Ardvane now finds the 2025–2026 worms on the computer itself, and removes their wipers safely.**

- **Worm persistence:** the `gh-token-monitor` and `kitty-monitor` wipers, a GitHub Actions runner registered by
  Sha1-Hulud, SANDWORM_MODE's MCP folder and git template, the OtterCookie lock file, shell start-up lines that shut the
  computer down, and the worms' running processes. Every known malware location now comes from one list, which is also
  what the fixer quarantines.
- **The wipers erase your home folder when you revoke the token they stole.** Ardvane's to-do, recovery checklist and
  guide now tell you to quarantine them first; the fixer stops them before moving them.
- **AI coding assistants and editors on this computer:** hooks and MCP servers in your Claude Code, Claude Desktop,
  Cursor, Windsurf, Gemini and VS Code configs that run malware loaders, steal keys, or run from a hidden folder or
  straight from GitHub; known-malicious editor extensions and GlassWorm code hidden inside extensions.
- **A quieter daily check.** An updated startup item signed by an identified developer (Malwarebytes, say) is noted
  instead of becoming a to-do, an extension update no longer counts as a new extension, and warnings about a state that
  is fixed now close themselves.
- **Folders macOS keeps background jobs out of** (Documents, Desktop, Downloads) are named on the Overview with a
  **Scan them now** button, instead of the advice to give `/bin/bash` Full Disk Access.

## 0.4.0

**Ardvane now catches the self-spreading npm worms of 2025–2026 and reads many more places code can hide.**

- **Shai-Hulud and its successors** (Sha1-Hulud 2.0, Mini Shai-Hulud, ChainDrop): their payload and wiper file names and
  fingerprints, install scripts that run their loaders, and any script that runs on its own (install script, AI-agent hook,
  folder-open task, git hook, dev container) and is obfuscated, downloads the Bun runtime to run a payload, or is a large
  minified bundle hunting for tokens.
- **Hijacked releases** of popular packages: axios 1.14.1 / 0.30.4, the September 2025 chalk / debug releases, the nx
  "s1ngularity" releases, litellm and telnyx. Found in `package.json` pins and in npm, yarn, pnpm, bun and Python lockfiles.
- **GitHub Actions workflows** are read for the first time: backdoor workflows on self-hosted runners, secret dumps,
  runner-memory theft, and warnings for command injection and `pull_request_target` running a PR's own code.
- **AI coding assistants abused by malware**: install scripts that start `claude --dangerously-skip-permissions`,
  `gemini --yolo` or `q --trust-all-tools`. More agent files are read (Cursor rules in subfolders, Windsurf, Cline,
  Copilot instructions and prompts, Claude commands, agents and skills, Kiro, Amazon Q, Roo, Continue), and settings that
  approve a repository's MCP servers or AI tools without asking are reported.
- **Contagious Interview loaders**: code that fetches its next stage from JSON storage sites, or decodes data hidden in
  SVG images, and runs it.
- **Code that runs without being called**: Python `.pth` files, git hooks a repository ships (Husky, lefthook,
  `.githooks`, pre-commit), Dev Container commands that run on your computer, tasks a folder-open task depends on, and
  JavaScript inside `.vscode/`.
- **Malicious Python packages** are now caught by the git hooks, safe clone and the GitHub Action too, not only by the
  machine scan. New npm and PyPI names from 2026 reports were added.
- **Project folders can be added and removed again.** Settings → What gets scanned failed with "folder not found" on any
  computer without one of the default folders, so no change could be saved; "Reset to defaults" and "My project folders"
  scans failed the same way. Missing folders are now marked and skipped, every spelling of a folder is one entry, and
  text you are typing is no longer wiped when the page refreshes.

## 0.3.3

- **Allow-listing a file now also clears the "disguised payload" alarm.** A script that a package.json script, task
  or agent hook runs from a `fonts/` folder was flagged as DANGER even after you added its SHA-256 to
  `~/.config/checkrepo/allowlist`, and its package.json was flagged as "script-chain" with it. That blocked clean
  pushes of projects such as docx-editor, whose `packages/fonts/` scripts are ordinary Node scripts. The allowlist
  now applies to this rule like every other. It still covers only that exact file: change one byte and it is flagged
  again, and a fake font run as code is still caught.

## 0.3.2

- **The app icon starts Ardvane natively on Apple Silicon Macs.** An app whose program is a script has no chip type,
  so macOS could start it under Rosetta, and everything Ardvane ran inherited that: "Update protection" then failed
  with `xcrun: … need 'x86_64'` because git couldn't load Apple's command line tools. The icon now asks macOS for
  native execution and starts Ardvane natively itself. **Re-create the icon once** (Protection → Ardvane app icon →
  Remove, then Add) to get the fixed one.

## 0.3.1

- **"Update protection" works when Ardvane is opened from its app icon.** macOS gives apps started from an icon a
  minimal PATH, so the installer couldn't find Python ("Python 3.8+ is required") even though Ardvane itself was
  running on it. The app now hands every script it starts the Python it runs on, the installer records it, and the
  daily check uses that recorded Python too, so machine scans and daily checks no longer skip project checks for the
  same reason. The message for a missing Python now gives the right fix.

## 0.3.0

**The scanner can't be talked out of a finding any more.** An October 2026 audit tried to sneak malware past it;
every way that worked is now caught, and covered by a test.

- A file that breaks the analysis (a malformed value, 100,000 nested brackets) is reported as "could not be analysed"
  instead of stopping the scan. A scanner failure exits with code 4 and is shown as "could not scan" - never as clean,
  and never as malware.
- Linked `.vscode` / `.claude` folders and config files are read through the link. Files git ignores are still scanned
  where editors and AI agents read them (`.vscode`, `.claude`, MCP files, config files, fonts).
- Fake fonts are recognised by their structure, not just their first bytes: a file starting with `true;`, padded with
  non-English text or bigger than 2 MB no longer passes as a font.
- Files too large to read fully are checked at both ends, and big config files are reported instead of skipped.
- Anything run with `node` that isn't a script (an image, a data file, a preload) is checked as code. Code hidden after
  line breaks or non-standard spaces, `.VSCode` folders, JSON escapes such as `folder\u004fpen`, comments in MCP
  config and AI-agent status-line commands are all caught.
- Named pipes no longer hang a scan.
- Safe clone now scans committed `node_modules` / `.venv` folders too, and prints the right command for a false alarm.
- New `checkrepo --summary` for scripts. No new false alarms on 90,000 real project files.

**Git protection checks what you push, and notices when it is switched off.**

- `git push` scans the commits being pushed, not the folder you happen to have open: an infected branch is blocked
  even while a clean branch is checked out, and untracked files no longer block unrelated pushes. Your own pre-push
  hooks still receive the list of refs.
- The daily check now notices protection being turned off from an `[include]`/`[includeIf]` file, a git hook replaced
  or removed, a protection file deleted, a repository switching hooks off for itself (Husky folders are fine), and
  the shell setup being removed.

**Scan any GitHub repository, not only your account.**

- **Settings → GitHub → Repositories to scan:** add repositories one by one (yours, your organization's, a
  teammate's) as `owner/name`, a github.com link or a `git@github.com:` address, and remove them like folders. Every
  branch of each one is scanned with each scan and daily check. A repository that can't be checked shows as a
  warning, never as clean.
- `ardvane check-github owner/name` scans every branch of repositories from the terminal, without cloning them.
- Settings changes are saved one at a time and lists change by "add" / "remove", so quick clicks or a second tab can
  no longer lose a change.

**A GitHub Action: the scanner on GitHub's servers.**

- `uses: Abdul-Moiz31/ardvane@v0.3.0` scans every push and pull request: malware fails the check and shows up on the
  exact file. With `mode: all-branches` on a schedule it scans every branch through the GitHub API, plus any other
  repositories you list, such as your whole organization. See docs/github-action.md.
- Read-only, needs only `contents: read`, and file names from the scanned repository can't inject workflow commands.
  Ardvane's own CI runs the Action on itself.

**Safe install: malicious packages are stopped before they install.**

- `npm`, `npx`, `pnpm`, `yarn`, `bun` and `pip` now check every package an install would add - for npm the full
  dependency tree, worked out in a private copy of the project without running anything - against Ardvane's list and
  OSV.dev's database of malicious packages. A known-malicious package means nothing is installed.
- Only public package names are sent to OSV.dev (never private-registry packages), answers are cached, and the online
  check can be turned off under Settings → Detections. Everyday commands like `npm run dev` pass straight through, and
  a failure of the check never stops your package manager.
- One shell file holds the functions for macOS/Linux and Git Bash; PowerShell gets the same. The Protection page shows
  whether safe install is on.

**Detections that keep up between releases.**

- Before each scan and daily check, Ardvane downloads a signed list of new detections - attacker servers and IPs,
  malware fingerprints, code markers, malicious npm and PyPI packages - so it recognises new variants without an
  upgrade. Settings → Detections shows the list you have and can turn updates off; `ardvane update-detections` updates
  from the terminal.
- The list is used only with Ardvane's Ed25519 signature (verified by the app itself, no dependencies), only if newer
  than the copy you have, and it can only add detections. A failed update keeps the last good copy.
- Indicator matching now looks each finding up instead of trying every pattern, so a large list doesn't slow scans
  down; the package checker and the scanner share one implementation.

**Releases can't be faked.**

- Every release carries a reproducible source archive signed with GitHub's build provenance. Only the release
  workflow running on `main` can produce that signature, and the Homebrew tap now refuses any release without it -
  so a stolen token that creates a release or pushes a tag can't ship code to brew users.
- A release is refused if its version is older than the latest one, or if its tag already exists on another commit.
  PyPI is built from the release tag, releases never run twice at once, and every GitHub Action is pinned to an
  exact commit.

## 0.2.2

**The GitHub check now sees everything.** It used to stop at your first 100 repositories and skip repositories over
200 MB. A real infected 202 MB repository was missed that way.

- Every repository is listed, not just the first 100.
- No fixed size limit. Downloads are streamed to disk instead of memory, and stop only if less than 2 GB of disk space
  would be left (or after 30 minutes). Single files over 20 MB, such as videos or models, are listed as not scanned.
- New `--all-branches` option: the worm pushes into every branch, not only the main one.
- Harder to trick: files whose names differ only in upper/lower case are both scanned, one file with a name this
  computer can't store no longer stops the whole branch from being scanned, and oversized archives ("tar bombs")
  can't fill the disk.
- More reliable: GitHub's rate limit stops the check once with a clear message, timeouts and empty repositories no
  longer cause errors, and temporary folders left by an interrupted check are cleaned up.
- Scan reports are saved in `~/.checkrepo/reports/scans`, where the dashboard lists them, instead of inside the app's
  folder (which an upgrade replaces). The end of a scan now says `ardvane protect` instead of a script path.

## 0.2.1

- The "Ardvane has stopped" message now says how to reopen it: the app icon, or `ardvane` in Terminal.
- The dashboard waits 20 minutes (was 5) before closing itself, because browsers pause background tabs.
- "Add app icon" explains what it does: it adds Ardvane to your Applications folder (Start menu on Windows), so you
  can open it from Launchpad, Spotlight or the Dock.

## 0.2.0

**Install Ardvane with one command.** No cloning needed.

```bash
brew install abdul-moiz31/ardvane/ardvane     # macOS (Homebrew)
pipx install ardvane                          # macOS, Linux and Windows
```

Then run `ardvane` to open the dashboard.

- New terminal commands: `ardvane scan`, `ardvane check <folder>`, `ardvane protect`, `ardvane unprotect`,
  `ardvane fixes`, `ardvane launcher`. Run `ardvane --help` for all of them.
- Published to PyPI automatically with every release (trusted publishing, no stored passwords or tokens), and to
  Homebrew through the `abdul-moiz31/ardvane` tap, which follows releases by itself.
- The app icon now opens the installed `ardvane` command, so it keeps working after upgrades.

## 0.1.0

The first release of **Ardvane**: free, open-source protection for developers against malware that spreads through code
(fake job interviews, malicious packages and the PolinRider worm). Everything runs on your own computer.

**Get started**

```bash
git clone https://github.com/Abdul-Moiz31/ardvane.git
cd ardvane
python3 app/dashboard.py
```

**What's in 0.1.0**

- **Ardvane dashboard** — status at a glance, scans with live progress, 30-day history, protection switches, reports
  and offline guides. Runs on `127.0.0.1` only.
- **Scans your computer** — malware locations, running malware, startup items, attacker connections, editor settings,
  every git project and installed package.
- **Blocks infected code** — safe `git clone`, scans on pull / checkout, blocks infected pushes.
- **Hardening** — editors can't auto-run code from a folder; npm packages can't run install scripts.
- **Fixes with undo** — ask first (default) or automatic. Malware is quarantined, never deleted.
- **To-do list** — every finding becomes practical steps; a later scan checks your fix worked; weekly GitHub-account checks.
- **Daily check** at the time you choose, with a notification.
- **GitHub account check** (optional) — uses the GitHub CLI when you're logged in; your token stays there.

Platforms: macOS and Linux; Windows is beta. Requires Python 3.8+ and git, nothing else.
Found a false alarm or tested on Windows? Please open an issue.
