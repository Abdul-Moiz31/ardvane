"""What the to-do list asks people to do. Data only; the logic lives in tasks.py.

Each step is (text, link) where link is "" or an https:// URL or an in-app route ("#learn/...").
Task ids are stable: progress is saved under them in ~/.checkrepo/tasks.json.
"""
import re

GH = "https://github.com/settings/"
GUIDE = "#learn/after-a-scan/"

# ---------------------------------------------------------------------------------------------- after a DANGER
# Created together, once, when the first DANGER of an incident is found. Order follows if-danger-found.md.
# Findings that mean a token watcher may be present: while one is open, cutting off access must wait (see tasks.py).
WATCHER_FINDING = re.compile(r"possible token watcher|ERASES YOUR HOME FOLDER|gh-token-monitor|kitty-monitor", re.I)
WATCHER_WARNING = ("WARNING: a possible token watcher is still open in your to-do list. Some worms leave a background program that "
                   "wipes files when the stolen token stops working, so do not revoke, rotate or sign out of anything until "
                   "that item is dealt with. ")

INCIDENT = [
    {"id": "incident-0-isolate", "title": "Disconnect this computer first",
     "detail": "Some worms leave a background program that checks the GitHub token it stole about once a minute and runs a "
               "destructive step (reported as wiping the home folder) when GitHub stops accepting it. Taking the computer "
               "off the network first prevents that. Revoking comes later.",
     "steps": [("Turn Wi-Fi off and unplug the network cable. Keep it off until the watcher check below is done", ""),
               ("Do NOT revoke tokens, sign out of GitHub, change passwords or run `gh auth logout` on this computer yet", ""),
               ("Run a quick scan and look for token watchers: findings that say \"possible token watcher\", gh-token-monitor or kitty-monitor", "#scan"),
               ("If one was found: quarantine it with the Fix button (it is stopped first, then moved; nothing is deleted) and back up your important files", "#scan"),
               ("Use your phone or another computer for the GitHub steps that follow", "")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-1-stop", "title": "Stop: don't open or run the affected project",
     "detail": "Opening it in an editor or running npm install can start the malware.",
     "steps": [("Don't open the affected project in VS Code, Cursor or any editor", ""),
               ("Don't run npm install, npm run or any script inside it", ""),
               ("If the scan found malware running or an attacker connection, keep Wi-Fi off and use your phone for the next steps", ""),
               ("Keep the scan report — you'll need it for your team and for GitHub Support", "#reports")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-2-cut-access", "title": "Cut off the attacker's access to GitHub",
     "detail": "Do this after the computer is off the network and no token watcher is left, but before cleaning anything, "
               "or the malware is pushed straight back. Use another device if you can. If the scan found a token watcher, "
               "gh-token-monitor or kitty-monitor, quarantine it FIRST: some worms wipe files when their token is revoked.",
     "steps": [("Sign out every GitHub session", GH + "sessions"),
               ("Change your GitHub password and use a passkey or authenticator app for 2FA", GH + "security"),
               ("Delete all personal access tokens (classic and fine-grained)", GH + "tokens"),
               ("Revoke the whole authorization of every OAuth app you don't recognise, including the GitHub CLI, not only its tokens (the grant lives on GitHub and survives reinstalling your computer)", GH + "applications"),
               ("Delete all SSH keys (add new ones later)", GH + "keys"),
               ("Repeat for every GitHub account you used on this computer (for example a work account)", ""),
               ("On this computer: run `gh auth logout` and remove saved GitHub logins from your keychain", ""),
               ("Verify: open github.com in a private window and sign in fresh; `gh auth status` should say you are not logged in", ""),
               ("Verify: Authorized OAuth Apps and Authorized GitHub Apps show nothing you don't recognise (no GitHub CLI left)", GH + "applications"),
               ("Verify: the security log shows no new tokens, keys or logins after this point", GH + "security-log")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-3-scope", "title": "Find out how far it went",
     "detail": "The worm pushes into every repository you can reach, including other people's.",
     "steps": [("Open your repositories sorted by \"Last updated\" — many repos updated within minutes is the worm's signature", "https://github.com/?tab=repositories"),
               ("Read your security log for pushes, new tokens and logins you don't recognise", GH + "security-log"),
               ("Check the repositories of organizations and people you can push to", "")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-4-warn", "title": "Warn the people you code with",
     "detail": "The worm spreads through collaborators. A short message stops it reaching them.",
     "steps": [("Message every person or organization whose repositories you can push to (there's a ready-made text in the guide)", GUIDE + "if-danger-found.md")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-5-clean-machine", "title": "Clean this computer",
     "detail": "Remove what the scan found, then scan again until it's clean.",
     "steps": [("Move the malware files the scan found to the Trash / Recycle Bin and empty it", ""),
               ("Check your startup items for anything you didn't install", ""),
               ("Check ~/.zshrc, ~/.bashrc or your PowerShell profile for lines you didn't add", ""),
               ("Run a full scan again until it says no malware", "#scan"),
               ("Consider reinstalling the operating system — no scan can prove a backdoor left nothing behind", "")],
     "link": GUIDE + "if-danger-found.md"},
    {"id": "incident-6-clean-repos", "title": "Clean your GitHub repositories",
     "detail": "A normal \"remove malware\" commit leaves it in history. Rewrite every branch, then re-clone your local copies.",
     "steps": [("Follow the repository cleaning guide for every infected repository", GUIDE + "clean-github-repos.md"),
               ("Turn on rulesets that block force-pushes on your repositories", GUIDE + "hardening-checklist.md"),
               ("Delete old local copies and clone the cleaned versions again", "")],
     "link": GUIDE + "clean-github-repos.md"},
    {"id": "incident-7-secrets", "title": "Rotate your secrets",
     "detail": "Assume everything on this computer was stolen, including browser cookies.",
     "steps": [("Work through the secrets rotation checklist (cloud keys, .env files, npm/PyPI tokens, wallets)", GUIDE + "secrets-rotation-checklist.md"),
               ("Sign out of all other sessions on important sites — a new password doesn't always end them", "")],
     "link": GUIDE + "secrets-rotation-checklist.md"},
]

# ---------------------------------------------------------------------------------------------- one-off setup
# "auto" names a protection-status check that completes the task by itself.
SETUP = [
    {"id": "setup-protection", "title": "Turn on automatic protection", "auto": "protection",
     "detail": "Checks every clone, pull and push, blocks npm install scripts and stops editors from auto-running code.",
     "steps": [("Open Protection and press \"Turn on protection\"", "#protection")], "link": "#protection"},
    {"id": "setup-daily", "title": "Schedule the daily check", "auto": "routine",
     "detail": "A short read-only check every day that also notices if malware switches your protection off.",
     "steps": [("Choose a time on the Overview or in Settings", "#settings")], "link": "#settings"},
    {"id": "setup-2fa", "title": "Use a passkey or authenticator app for GitHub 2FA",
     "detail": "Stops a stolen password from being enough. Avoid SMS codes.",
     "steps": [("Open GitHub's password and authentication settings and add a passkey or authenticator app", GH + "security")],
     "link": GUIDE + "hardening-checklist.md"},
    {"id": "setup-vigilant", "title": "Turn on Vigilant mode and sign your commits",
     "detail": "Commits the worm makes without your signing key then show as \"Unverified\".",
     "steps": [("Tick \"Flag unsigned commits as unverified\"", GH + "keys"),
               ("Set up commit signing with an SSH key", "https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification")],
     "link": GUIDE + "hardening-checklist.md"},
    {"id": "setup-rulesets", "title": "Block force-pushes on your repositories",
     "detail": "The strongest single protection: even with a stolen token, the worm can't rewrite your history.",
     "steps": [("Add a ruleset to each important repository: block force pushes and deletion, require signed commits", GUIDE + "hardening-checklist.md")],
     "link": GUIDE + "hardening-checklist.md"},
    {"id": "setup-ssh-hardware", "title": "Keep SSH keys in hardware-backed storage",
     "detail": "Keys in the Secure Enclave or on a security key can't be copied off your computer by a stealer.",
     "steps": [("Use Secretive (macOS) or a FIDO2 security key, one key per GitHub account", GUIDE + "hardening-checklist.md")],
     "link": GUIDE + "hardening-checklist.md"},
]

# ---------------------------------------------------------------------------------------------- routine habits
RECURRING = [
    {"id": "weekly-security-log", "every_days": 7, "title": "Read your GitHub security log",
     "detail": "Look for pushes, new tokens and logins you don't recognise.",
     "steps": [("Open the security log and scan the last week", GH + "security-log")], "link": GUIDE + "hardening-checklist.md"},
    {"id": "weekly-access", "every_days": 7, "title": "Check who can act as you on GitHub",
     "detail": "Tokens, SSH keys and apps you didn't create are how the worm keeps access.",
     "steps": [("Personal access tokens: delete any you don't use", GH + "tokens"),
               ("SSH and GPG keys: every key should be one you recognise", GH + "keys"),
               ("Authorized apps: revoke anything you don't use", GH + "applications")],
     "link": GUIDE + "hardening-checklist.md"},
    {"id": "monthly-extensions", "every_days": 30, "title": "Review your editor extensions",
     "detail": "Malicious extensions (GlassWorm) hide in look-alike names. Keep only verified publishers.",
     "steps": [("Open the Extensions view in VS Code / Cursor and remove anything you don't use or recognise", "")],
     "link": "#learn/attacks/glassworm-malicious-extensions.md"},
    {"id": "monthly-update-kit", "every_days": 30, "title": "Update the kit",
     "detail": "New malicious packages and indicators are added as researchers publish them.",
     "steps": [("Run `git pull` in the kit's folder", ""),
               ("Open Protection and press \"Update protection\" if it's offered", "#protection")],
     "link": "#protection"},
]

# ---------------------------------------------------------------------------------------------- per finding
# First matching rule wins. "level" limits a rule to danger or warn findings ("" = both).
FINDING_RULES = [
    {"match": re.compile(r"INFECTED|DANGER in|malicious package", re.I), "level": "danger",
     "title": "Remove the infected project", "detail": "The scan found malware in this project.",
     "steps": [("Don't open it in an editor and don't run npm install in it", ""),
               ("If it's your repository: clean it on GitHub first, then clone it again", GUIDE + "clean-github-repos.md"),
               ("If it's someone else's (a download, a coding test): move the folder to the Trash and empty it", ""),
               ("Run a new scan to confirm it's gone", "#scan")]},
    {"match": re.compile(r"found:|malware (script|startup|reference)|process:|connection to|scheduled task:|Run key:|startup folder:", re.I), "level": "danger",
     "title": "Remove malware from this computer", "detail": "Malware files, a running process or an attacker connection were found.",
     "steps": [("Cut off GitHub access first (see \"Cut off the attacker's access\")", GUIDE + "if-danger-found.md"),
               ("Move the reported file or startup item to the Trash and empty it", ""),
               ("Run a new scan to confirm it's gone", "#scan")]},
    {"match": re.compile(r"pushed within one hour", re.I), "level": "",
     "title": "Check your recent GitHub pushes", "detail": "Many repositories were pushed at once — that's how the worm spreads.",
     "steps": [("Open your repositories sorted by \"Last updated\" and confirm you made these pushes", "https://github.com/?tab=repositories"),
               ("Check the security log around that time", GH + "security-log"),
               ("If it wasn't you, start the recovery checklist", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"extension", re.I), "level": "warn",
     "title": "Check a new editor extension", "detail": "A new extension was installed or updated recently.",
     "steps": [("Open the Extensions view and find it", ""), ("Make sure its publisher is verified and has a real history", ""),
               ("Uninstall it if you didn't install it yourself", "")]},
    {"match": re.compile(r"automatic tasks|Workspace Trust", re.I), "level": "warn",
     "title": "Make your editor safe to open projects in", "detail": "Any folder you open can run code with these settings.",
     "steps": [("Turn on protection (it fixes these settings)", "#protection")]},
    {"match": re.compile(r"startup item|cron|scheduled task|Run key|LaunchAgent|Apple-named", re.I), "level": "warn",
     "title": "Check a program that starts automatically", "detail": "Make sure you know what this is.",
     "steps": [("Open the item and see which program it starts", ""), ("Keep it only if you installed that app yourself", ""),
               ("If you don't recognise it, follow the recovery guide", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"\.zshrc|\.bashrc|\.bash_profile|\.profile|PROFILE|shell", re.I), "level": "warn",
     "title": "Check your shell startup file", "detail": "It was changed or runs downloaded code.",
     "steps": [("Open the file and read the reported line", ""), ("Remove anything you didn't add yourself", "")]},
    {"match": re.compile(r"hosts", re.I), "level": "warn",
     "title": "Check your hosts file", "detail": "Custom entries can redirect websites.",
     "steps": [("Make sure every custom entry is one you added", "")]},
    {"match": re.compile(r"GitHub check could not run|Couldn't check @", re.I), "level": "warn",
     "title": "Fix the GitHub check", "detail": "Your GitHub account wasn't checked.",
     "steps": [("Check your username in Settings", "#settings"), ("If you hit GitHub's hourly limit, log in with `gh auth login` or try later", "")]},
]
# Findings from hostcheck (worm persistence, AI-agent configs, extensions). The wiper rule comes first: for these, cutting
# off access - the first step everywhere else - is what triggers the damage.
FINDING_RULES[:0] = [
    {"match": re.compile(r"possible token watcher", re.I), "level": "",
     "title": "Isolate first: possible token watcher",
     "detail": "A background job here may watch a GitHub token and wipe files when it stops working. Revoking the token first "
               "could set it off, so do not revoke, rotate or sign out of anything yet.",
     "steps": [("Turn Wi-Fi off and unplug the network cable; keep it off until this is dealt with", ""),
               ("Don't revoke, rotate or log out of GitHub on this computer yet", ""),
               ("Open the file named in the finding and read what it runs. If you did not set it up, treat it as an infection", ""),
               ("Quarantine it with the Fix button (stopped first, moved, nothing deleted), then back up your important files", "#scan"),
               ("Run a new scan, then follow the recovery guide: cut off access and rotate tokens", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"git setting core\.(?:fsmonitor|sshCommand|askPass|pager|editor)\b", re.I), "level": "",
     "title": "Check a git setting that runs a program",
     "detail": "Git runs this program every time you use it. A worm can plant one to run its code.",
     "steps": [("Look at the value: `git config --global --get <key>` (the key is named in the finding)", ""),
               ("If you set it yourself and know the program, keep it", ""),
               ("Otherwise remove it: `git config --global --unset <key>`", ""),
               ("If you did not set it, treat it as an infection and follow the recovery guide", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"ERASES YOUR HOME FOLDER|gh-token-monitor|kitty-monitor", re.I), "level": "danger",
     "title": "Quarantine the wiper BEFORE you revoke any token",
     "detail": "This program watches the GitHub token it stole and erases your home folder when the token stops working. "
               "Stop and remove it first; only then cut off access and rotate tokens.",
     "steps": [("Don't revoke, rotate or log out of GitHub yet", ""),
               ("Quarantine it now with the Fix button (it is stopped first, then moved, nothing is deleted)", "#scan"),
               ("Run a new scan and make sure no gh-token-monitor or kitty-monitor is left", "#scan"),
               ("Back up your important files to an external drive", ""),
               ("Now follow the recovery guide: cut off access and rotate every token", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"shuts down or wipes this computer", re.I), "level": "danger",
     "title": "Remove the sabotage line from your shell start-up file",
     "detail": "Malware added a line that shuts the computer down (or wipes it) whenever a terminal opens.",
     "steps": [("Open the file named in the finding in a text editor (not a terminal that loads it)", ""),
               ("Delete the shutdown / rm line and save", ""),
               ("Follow the recovery guide: the malware that added it also stole tokens", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"registered as a GitHub runner|runner is installed in a hidden folder", re.I), "level": "",
     "title": "Remove the rogue GitHub Actions runner",
     "detail": "A self-hosted runner lets anyone who controls the repository it is registered to run commands on this computer.",
     "steps": [("Stop it: look for a Runner.Listener process in Activity Monitor and quit it", ""),
               ("Remove the runner from the repository on GitHub (Settings → Actions → Runners)", "https://github.com/settings/repositories"),
               ("Move the reported folder to quarantine or the Trash", ""),
               ("Follow the recovery guide", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"AI agent runs|AI-agent config|\.claude\.json|mcp\.json|claude_desktop_config", re.I), "level": "",
     "title": "Check what your AI coding assistant runs",
     "detail": "An AI assistant on this computer is set up to start a program you may not have added.",
     "steps": [("Open the config file named in the finding", ""),
               ("Remove MCP servers and hooks you didn't add yourself", ""),
               ("If one was added by malware, follow the recovery guide", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"editor extension .*(?:invisible Unicode|known malicious)|known malicious editor extension", re.I), "level": "danger",
     "title": "Uninstall the malicious editor extension",
     "detail": "A malicious extension can read your code and tokens and run commands.",
     "steps": [("Uninstall it from the Extensions view in every editor (VS Code, Cursor, Windsurf)", ""),
               ("Delete its folder if it is still there after a restart", ""),
               ("Follow the recovery guide: rotate tokens the editor could see", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"self-hosted runner|deploy key '|webhook (?:sends|to )|pending invitation for|SSH key '", re.I), "level": "",
     "title": "Remove GitHub access you didn't grant",
     "detail": "Attackers who steal a token add their own way back in: a runner, a deploy key, a webhook, a collaborator or an SSH key.",
     "steps": [("Open the repository's Settings (Actions → Runners, Deploy keys, Webhooks, Collaborators) or your SSH keys", "https://github.com/settings/keys"),
               ("Delete what you don't recognise", ""),
               ("If you found one, follow the recovery guide: a token was stolen", GUIDE + "if-danger-found.md")]},
    {"match": re.compile(r"stored in plain text in ~/", re.I), "level": "warn",
     "title": "Move a credential out of a plain file",
     "detail": "Stealers and worms copy these files first. A credential in the system keychain or a short-lived token is much harder to take.",
     "steps": [("Do what the finding suggests for this tool", ""),
               ("If this computer was ever infected, rotate this credential now - it may already be stolen", GUIDE + "secrets-rotation-checklist.md")]},
    {"match": re.compile(r"anyone with the repository has it", re.I), "level": "warn",
     "title": "Revoke the secret in your repository",
     "detail": "A key in a repository is a key for everyone who can read it, and for every copy of the repository.",
     "steps": [("Revoke or rotate the key where it was issued (GitHub, npm, AWS, OpenAI...) first", ""),
               ("Remove it from the file and add the file to .gitignore if it is an .env file", ""),
               ("If it was ever pushed, remove it from git history too", "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository")]},
    {"match": re.compile(r"can't read .* background checks", re.I), "level": "warn",
     "title": "Scan the folders the daily check couldn't open",
     "detail": "macOS keeps background jobs out of Documents, Desktop and Downloads, so projects there weren't checked.",
     "steps": [("Open the Overview and press \"Scan them now\"", "#overview"),
               ("Optional: keep your projects in a folder like ~/code and add it in Settings, so the daily check covers them on its own", "#settings")]},
    {"match": re.compile(r"your git is \d+\.\d+", re.I), "level": "warn",
     "title": "Update git",
     "detail": "Your git is older than the November 2026 security release. A malicious repository can run code on your computer while "
               "it is cloned (CVE-2026-111760): with submodules is the known route, and a plain clone is affected too.",
     "steps": [("Update git: macOS `brew install git` (or update the Xcode command line tools), Linux your package manager, Windows git-scm.com", "https://git-scm.com/downloads"),
               ("Run `git --version` in a new terminal to confirm; use the version named in the finding or newer", ""),
               ("Until then, only clone repositories you trust, with or without submodules", ""),
               ("A Mac or Linux git can already carry the fix without a new version number; if yours does, updating is still the way to be sure", "")]},
    {"match": re.compile(r"init\.templateDir", re.I), "level": "warn",
     "title": "Check your git template folder",
     "detail": "Git copies this folder into every repository you create or clone - a way to plant hooks everywhere.",
     "steps": [("Look inside the folder named in the finding, especially hooks/", ""),
               ("If you didn't set it: git config --global --unset init.templateDir", "")]},
]

FINDING_RULES.insert(0, {
    "match": re.compile(r"TAMPERED", re.I), "level": "danger",
    "title": "Find out why your protection was changed", "detail": "Something modified the kit's files or switched the git hooks off.",
    "steps": [("If you didn't change it yourself, treat this as an infection and start the recovery checklist", GUIDE + "if-danger-found.md"),
              ("Turn protection on again", "#protection"), ("Run a full scan", "#scan")]})

FINDING_RULES.insert(0, {
    "match": re.compile(r"since your baseline|against the baseline|your baseline", re.I), "level": "",
    "title": "Look at what changed since your baseline", "detail": "Something that starts by itself on this computer was added or changed after you saved your baseline.",
    "steps": [("Open What changed and read each item: it says what it is and why it matters", "#changes"),
              ("If you made the change or installed the program, accept it there so it stops being reported", "#changes"),
              ("If you did not, treat it as an infection and follow the recovery guide", GUIDE + "if-danger-found.md")]})

DEFAULT_RULES = {
    "danger": {"title": "Act on this finding", "detail": "The scan found specific evidence of malware.",
               "steps": [("Follow the recovery guide, starting with cutting off access", GUIDE + "if-danger-found.md"),
                         ("Run a new scan to confirm it's gone", "#scan")]},
    "warn": {"title": "Review this item", "detail": "Unusual, but often harmless — for example something you installed yourself.",
             "steps": [("Read the item and decide whether you recognise it", "")]},
}


def rule_for(level, text):
    for rule in FINDING_RULES:
        if rule["level"] in ("", level) and rule["match"].search(text):
            return rule
    return DEFAULT_RULES[level]
