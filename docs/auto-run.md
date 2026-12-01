# Auto-run: what can run by itself

Most infections through code start the same way: you open a folder, install a package or start an AI tool, and
something runs that you never typed. `ardvane surface` lists every place that can do that.

```
ardvane surface ~/code/coding-test     # one folder: what opening, installing in or committing to it can start
ardvane surface --user                  # your own AI-tool and editor settings
ardvane surface FOLDER --json           # the same, for scripts
```

The dashboard shows the same lists on the **Auto-run** page (a project folder must be inside one of the folders in
Settings).

For each item you get **what** it is, **where** it is, **when** it runs, **why it matters** and a **verdict**.

## What it lists

| In a folder | When it runs |
|---|---|
| `package.json` install scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish` and the pre/post scripts of `dev`, `start`, `build`, `test`) | when someone runs `npm install` (or builds, or starts) |
| VS Code / Cursor tasks that run on folder open, and settings that turn automatic tasks on or Workspace Trust off | when you open the folder in the editor (VS Code asks first; some forks do not) |
| Dev container commands (`initializeCommand` runs on your computer, the rest in the container) | when the dev container is created or opened |
| Git hooks shipped in the folder (husky, lefthook, `.githooks`, pre-commit) | when you commit or push, once git uses them |
| AI-agent settings: hooks, MCP servers, status lines, API-key helpers, pre-approvals (`enableAllProjectMcpServers`, `bypassPermissions`, `Bash(*)`), preloaded environment variables | when the AI tool starts or acts in the folder |
| Instruction files AI agents obey (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, rules folders) | whenever an AI agent opens the folder |
| Python `.pth` start-up files and `setup.py` | when Python starts / when someone runs `pip install` |

`--user` reads your own settings for Claude Code, Claude Desktop, Cursor, Gemini, Windsurf and VS Code, and their
instruction files.

## The verdict

The verdict on each item comes from the same rules the scan uses (Ardvane runs the scanner over the folder and
attaches what it found to each file). "**Nothing flagged**" means no rule fired on that file. It does **not** mean the
file is safe, and the verdict is about the whole file, not only that one item. Items in a file the scanner could not read
in full are listed under "Also flagged by the scanner".

## What it does not list

- Files git ignores, except in editor and AI-tool folders (a clone would not contain them).
- Install scripts of the packages inside `node_modules`: npm runs them when you install.
- What an editor extension does once installed (`ardvane scan` checks your extensions).
- GitHub Actions workflows: they run on GitHub, not on your computer (see the GitHub page).
- Scripts you start yourself (Makefile, shell scripts, `npm run build`).
- Copilot, Cline, Roo, Continue and Amazon Q settings.

Exit codes: `0` nothing flagged, `1` malware found, `2` something worth a look, `3` bad usage, `4` could not finish.
