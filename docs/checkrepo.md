# checkrepo — scanner, git hooks and safe clone

`checkrepo` is a small, dependency-free Python scanner that looks for the tricks used by the
PolinRider / Contagious Interview / TasksJacker / GlassWorm campaigns. It **only reads files** — it never runs
anything from the folder it scans, so it is safe to point at an infected project.

## Install

| | Command | Status |
|---|---|---|
| **macOS / Linux** | `bash mac/install.sh` (preview first with `--dry-run`) | ✅ tested (Linux has no daily check; see [platforms](platforms.md)) |
| **Windows** | `powershell -ExecutionPolicy Bypass -File windows\install.ps1` (preview with `-DryRun`) | 🧪 beta — the automatic tests parse the scripts and dry-run the installer, but real-world use is limited. Please report results in Issues. |

Requirements: `git` and Python 3.8+. Open a **new terminal** afterwards and run `checkrepo --version`.

Undo everything (scanner, hooks, safe clone and the daily routine):
`bash mac/uninstall.sh` · `powershell -ExecutionPolicy Bypass -File windows\uninstall.ps1`

Installer options: `--dry-run` / `-DryRun` (preview), `--no-npm`, `--no-editor`, `--no-safeclone`,
`--force-hooks` (replace an existing global hooks folder — the old value is saved and restored on uninstall).

## What gets installed

| Piece | What it does |
|---|---|
| `checkrepo` command | Scan any folder: `checkrepo ~/Downloads/some-project` |
| Global git hooks (`core.hooksPath`) | **After** `git clone` / `pull` / `checkout`: scans and warns. **Before** `git push`: scans every commit in the pushed range (not only the latest files) and blocks the push if malware is found, so it can't spread from your machine. It also blocks when Python or the scanner is missing or the scan can't finish, rather than letting the push through unchecked (to allow that, set `ARDVANE_HOOK_FAILOPEN=1`, or use `git push --no-verify` once). Then hands over to the repo's own hooks, so they keep working. |
| Safe clone (`git clone` in your terminal) | Downloads the repo **without writing project files**, scans a private copy, and only writes the files if clean. If malware is found the clone is **blocked** and the download goes to the Trash / Recycle Bin. If the scan can't finish (a failure, or more than 120 seconds - `ARDVANE_SCAN_SECONDS` changes the limit) nothing is unpacked either: unchecked is not clean, so the download is moved aside the same way and the command exits with 4. The message shows how to retry with more time, or to clone without the check (`command git clone ...`; the post-clone hook still scans and warns). |
| npm hardening | `ignore-scripts=true` — packages can't run install scripts on your machine. Per trusted project, if needed: `npm install --ignore-scripts=false` |
| Editor hardening (VS Code / Cursor / Windsurf) | Automatic tasks **off**, Workspace Trust **on** — opening a folder can't silently run code. |

The installer never overwrites an existing global hooks setup without `--force-hooks`, backs up every file
it edits (`*.bak-checkrepo`), skips editor settings files that contain comments (and tells you what to add),
and is safe to run again.

## What it detects

| Severity | Meaning | Effect with the git hooks |
|---|---|---|
| 🛑 **DANGER** | Specific evidence of the campaign | Blocks safe-clone and push |
| ⚠️ **WARNING** | Unusual, but can be legitimate — worth a look. Also used for files that could not be scanned (`not-scanned`) | Shown, never blocks |
| ✅ clean | Nothing found | Silent |

Rules (each is covered by the self-test in `tests/`):

1. **Hidden code** — code appended after a long run of spaces at the end of a line, starting with the
   campaign's loader openings (`global['!']=…`, `global.i = 'A11'`, `function _0x…`). Real samples used 149–776 spaces.
2. **Fake fonts** — `.woff2/.woff/.ttf/.otf/.eot/.llf` files that don't start with real font bytes and contain JavaScript.
   (Git LFS pointer files and real fonts are recognised and ignored.)
3. **Auto-run VS Code tasks** — a task in `.vscode/tasks.json` that runs on folder open (`"runOn": "folderOpen"`)
   **and** whose own command runs a loader: `node` on a font or data file (`.woff2/.woff/.eot/.ttf/.otf/.llf/.fnt/.dict`)
   or a `fonts/` folder, `curl … | sh`, PowerShell `iwr … | iex`, or the `command -v node … || where node >nul` fingerprint,
   or contains a known campaign host. Only folder-open tasks are judged (other tasks in the file are ignored);
   `tasks.json` comments are understood. A hidden folder-open task without a loader is a WARNING; a normal visible
   auto-start task (e.g. `npm run watch`) is ignored.
4. **VS Code settings** that turn on automatic tasks together with a hidden auto-run task.
5. **Known campaign markers** — obfuscator strings, XOR keys, blockchain dead-drop wallets, C2 hosts and IPs
   (IPs only match as standalone addresses, never inside version numbers), exact SHA-256 fingerprints of known payloads.
6. **Worm traces** — `temp_auto_push.bat`, `temp_interactive_push.bat`, a `.gitignore` hiding them, a `config.bat` that pushes.
7. **Malicious packages** — 98 known-bad npm names in `package.json` (including `npm:` aliases) **and lockfiles**
   (npm, pnpm incl. v6, yarn, bun; up to 50 MB). Config files that start with a byte-order mark or are saved as UTF-16 are read correctly; one that can't be parsed is reported, not skipped. Look-alikes such as `tailwind-merge` are not matched.
8. **Install scripts** that download and run code (`curl … | sh`, PowerShell `iwr | iex`, `base64 -d | sh`).
9. **Oct 2026 variant** — a root-level `api.js` holding a hex-string-array loader on one huge line.
10. **Implant file names** — `MicrosoftSystem64*`, `SvcHostUpdate.py/.js`, `MicrosoftCLROptimization.vbs`, `fa-solid-NNN.llf`.
11. **GlassWorm-style invisible code** — long runs of invisible Unicode characters (variation selectors / tag characters) hiding encoded code.
12. **AI coding-agent traps** — `.claude/settings.json` hooks and `.mcp.json` servers that run loaders or read your SSH/AWS keys and send them out
    (the scanner also reads the in-repo scripts those hooks call), hidden invisible-Unicode instructions in `CLAUDE.md` / `AGENTS.md` / `.cursorrules`,
    and API-URL overrides that could leak your AI API keys. Also read: rules and commands in `.cursor/rules/**`, `.windsurf/rules`,
    `.clinerules`, `.github/instructions` and `prompts`, `.claude/commands`, `agents` and `skills`, `.kiro/steering`, `.amazonq/rules`,
    `.roo`, `.continue/rules`. Settings that approve every MCP server a repo ships (`enableAllProjectMcpServers`), let AI chat
    run tools without asking (`chat.tools.autoApprove`), or preload code into every program (`NODE_OPTIONS=--require …`) are reported.
13. **Self-spreading npm worms (Shai-Hulud and successors, 2025–2026)** — their file names (`bun_environment.js`,
    `tanstack_runner.js`, `truffleSecrets.json`, `shai-hulud-workflow.yml`, the `gh-token-monitor` wiper…), install scripts that
    run their loaders (`node setup_bun.js`), payload fingerprints, and any script that runs on its own (install script, agent
    hook, folder-open task, git hook, dev container) and is obfuscated, downloads the Bun runtime to run a payload, or is a
    1 MB+ minified bundle that hunts for tokens.
14. **Hijacked releases** — exact versions of popular packages that were taken over to ship malware: axios 1.14.1 / 0.30.4,
    the September 2025 chalk / debug / ansi-* releases, the nx "s1ngularity" releases, litellm 1.82.7–8, telnyx 4.87.1–2 — in
    `package.json` pins and npm / yarn / pnpm / bun / Python lockfiles. The same package at any other version is fine.
15. **AI coding CLIs abused** — an install script (or a script one runs on its own) that starts `claude
    --dangerously-skip-permissions`, `gemini --yolo` or `q --trust-all-tools`, as the nx "s1ngularity" malware did to hunt secrets.
16. **GitHub Actions workflows** — a backdoor workflow that runs discussion text on a self-hosted runner (Sha1-Hulud 2.0),
    workflows that dump every secret (`toJSON(secrets)`) and send it out or read the runner's memory (tj-actions compromise).
    Warnings for command injection (issue / PR text inside `run:`) and `pull_request_target` checking out a PR's code.
17. **Contagious Interview loaders (2025–2026)** — code that downloads its next stage from JSON storage sites (JSON Keeper,
    JSONsilo, npoint.io) and runs it, or decodes data hidden in SVG image comments and runs it.
18. **Code that runs without being called** — Python `.pth` files with `import` lines (they run at every Python start),
    git hooks a repo ships (`.husky`, `.githooks`, lefthook, pre-commit) that steal keys or run a disguised file, and Dev
    Container `initializeCommand`s that download and run code on your computer. Folder-open tasks are judged together with
    every task they `dependsOn`, JavaScript inside `.vscode/` is checked like any other code, and debug configurations that
    run a disguised file are caught.
19. **Malicious Python packages** in `requirements*.txt`, `pyproject.toml`, `Pipfile(.lock)`, `poetry.lock`, `uv.lock`,
    `pdm.lock` and `setup.py/cfg` — also in the git hooks, safe clone and the GitHub Action, not only the machine scan.

In a git repository it scans what the repo contains (tracked files + new non-ignored files — including anything
committed inside `node_modules`), skipping build output that git ignores — typically 0.1–0.7 s per repo. **Files that
`.gitignore` hides are therefore not scanned**, and a folder that has a `.git` directory is treated this way even if you
only downloaded it, so malware placed in an ignored file is missed. For an unzipped download that has no `.git`
folder, every file is scanned (except as listed next). It runs git with `core.fsmonitor` and hooks disabled, so a
booby-trapped `.git/config` in a scanned folder can't make it run anything.

**Files it could not scan.** A file that can't be read, is larger than 5 MB, can't be decoded as text, or a git
history path with an unusual name is not silently skipped. The scan reports a `not-scanned` warning and prints a
`Not scanned:` line, so "no findings" never hides a gap.

## If it says DANGER

1. **Don't open** the folder in VS Code / Cursor and **don't run** `npm install` or any script in it.
2. If it was a clone, the safe clone already blocked it and moved the download to the Trash / Recycle Bin (or `~/.checkrepo/quarantine`).
3. If it's one of **your** repositories, follow [`after-a-scan/if-danger-found.md`](after-a-scan/if-danger-found.md) — cut off access first, then clean.

## Accuracy

Measured during development (see the main README for the full method):

| Test | Result |
|---|---|
| Real malware files from an actual infection (71 unique samples, both payload variants) | **71 / 71 detected** |
| Same samples with every known marker and fingerprint switched off (behaviour rules only) | **71 / 71 detected** |
| 18 popular open-source projects (106,225 files: Font-Awesome, Babel, Webpack, Prettier, ESLint, Vite, Jest, javascript-obfuscator, VS Code samples…) | **0 false alarms** |
| A developer's own 14 projects including all installed packages (~240,000 files) | **0 false alarms**, 1 real leftover found |
| Built-in self-test (`python3 scanner/tests/run_tests.py`) | over 140 detection checks: must-catch, must-warn, must-stay-quiet, plus security and consistency checks |

## Limits — please read

- It is built for **this family of attacks**. A completely new technique may not be detected — that's why the
  kit also hardens your editor, npm and git, and why the daily routine exists.
- The automatic scan doesn't run in repos that use **Husky / lefthook** (they replace the hooks folder). The daily routine still scans them, and the hooks such a repo ships are themselves checked.
- Clones made with **GUI buttons** (VS Code "Clone Repository", GitHub Desktop) get the after-clone warning, not the block.
- Malware already running on your machine can skip git hooks. Combine the kit with the account protections in
  [`after-a-scan/hardening-checklist.md`](after-a-scan/hardening-checklist.md).
- Detection-list findings (the signed list of new indicators) are reported only: they never start an automatic quarantine or a history rewrite. The list expires, and Ardvane warns you when the copy on this computer is old.
- With `--recurse-submodules`, submodules are scanned after they are fetched (and the clone is moved away if one is infected).

## Compatibility notes

- **Global hooks folder:** tools that install hooks into `.git/hooks` keep working (the kit hands over to them),
  but the Python **`pre-commit` framework refuses to install** while a global `core.hooksPath` is set, and
  **Git LFS** can't add its hooks automatically. Run `git config --global --unset core.hooksPath` temporarily,
  install them (`pre-commit install`, `git lfs install`), then re-run the kit's installer to turn the global hooks back on.
- **npm `ignore-scripts`** also skips the `pre`/`post` steps of `npm run` (e.g. `prebuild`). For a trusted project:
  `npm install --ignore-scripts=false`, or put `ignore-scripts=false` in that project's `.npmrc`.
- **Safe clone covers `git clone` typed in a terminal** (zsh, bash, PowerShell, Git Bash). `gh repo clone`, GUI
  buttons and cmd.exe aren't wrapped — the post-clone hook still scans and warns. If you have your own shell
  alias named `git`, your alias wins and safe clone stays off.

## False alarm?

`git push --no-verify` (push; this skips the whole check) or `command git clone …` / `git.exe clone …` (clone) skip the check once.
To permanently allow one specific file, add its SHA-256 to `~/.config/checkrepo/allowlist`
(`shasum -a 256 <file>` / `Get-FileHash <file>`). It is allowed by exact content, so if the file changes it is checked again.
Please also open an issue so the rule can be improved.
