# If DANGER is found — step by step

Don't panic, and don't skip steps. The order matters: **1) disconnect, 2) check for watchers and wipers, 3) cut off access,
4) verify, 5) clean the repositories, 6) rotate the rest.** If you clean before cutting off access, the attacker puts the
malware straight back; if you cut off access before disconnecting, a token watcher can fire.

> **Why the order matters.** Several 2026 worms install a background "token watcher" that checks the GitHub token they
> stole about once a minute. When GitHub starts refusing the token (which is what revoking it does), some of these
> worms run a destructive step, reported as wiping the home folder (SANS Internet Storm Center, 2026-08-05; SafeDep,
> 2026-06; Akamai, 2026-05; Elastic Security Labs, 2026-08). Taking the computer off the network first stops the watcher
> from ever seeing a refusal. A different worm, Shai-Hulud 2.0 (2025), instead wiped files when it could **not** find
> credentials. Not every worm does this; but you can't tell which one you have, so the safe order is always the same.
> Also revoke the whole OAuth app authorization, not just tokens: one maintainer found the stolen authorization still
> worked after a rebuild because only individual tokens had been rotated.

> **If the scan found a token watcher.** A finding that says "possible token watcher", or `gh-token-monitor` /
> `kitty-monitor` (a LaunchAgent, a systemd service, a cron job or a script in `~/.local/bin`), means: **keep the network
> off and don't revoke anything yet.** Quarantine it with Ardvane's **Fix** button (it stops it first, then moves it; nothing
> is deleted), back up your files, run a new scan to confirm it's gone, and only then continue with step 2. Ardvane never
> removes or stops anything on its own.

## 0. In the first 5 minutes: disconnect first

- [ ] **Don't open** the affected project in VS Code / Cursor / any editor. **Don't run** `npm install`, `npm run …`, or any script in it.
- [ ] **Disconnect the computer from the network now** (Wi-Fi off, unplug the cable), whatever the scan found. Do the GitHub steps below **from your phone or another computer**.
- [ ] **Don't revoke tokens, sign out of GitHub, change passwords or run `gh auth logout` on this computer yet.**
- [ ] Take a screenshot / copy of the scanner output. You'll want it for your team and for GitHub Support.

## 1. Check for token watchers, then find out how far it went

Run these (all read-only; they work offline). Look for findings that say **"possible token watcher"**, `gh-token-monitor` or `kitty-monitor`:

```bash
checkrepo <the affected folder>                 # what exactly is infected
bash ~/.checkrepo/daily-check.sh                # is anything running or installed on this machine?
python3 scanner/check-my-projects.py # any known-malicious packages in your projects?
```

Then on GitHub (web, ideally from another device):

- [ ] **Your repositories** page — sort by "Last updated". Many repos updated within minutes of each other, at a time you weren't working, is the worm's signature.
- [ ] **Settings → Security log** — look for `git.push`, `oauth_access.create`, `personal_access_token.create`, logins from IP addresses that aren't yours.
- [ ] Repos of **organizations / other people** you can push to — the worm pushes there too.

## 2. Cut off access (after step 1, before cleaning anything)

Only when no token watcher is left. From another device if possible:

- [ ] GitHub → **Settings → Sessions**: sign out every session.
- [ ] **Change your GitHub password**; turn on two-factor with a **passkey or authenticator app** (not SMS).
- [ ] **Settings → Developer settings → Personal access tokens**: delete all (classic and fine-grained).
- [ ] **Settings → Applications → Authorized OAuth Apps**: revoke the **whole authorization** of every app you don't recognise — and of the **GitHub CLI**. Deleting a token is not enough: the authorization lives on GitHub and survives a reinstall. Check **Authorized GitHub Apps** too.
- [ ] **Settings → SSH and GPG keys**: delete all keys. You'll add new ones later.
- [ ] Repeat for **every** GitHub account you used on that machine (e.g. a separate work account).
- [ ] On the machine: `gh auth logout`, and remove saved GitHub logins from your keychain / credential manager.

### Verify that it's really gone

- [ ] Open github.com in a **private window** and sign in fresh; nothing should still be signed in.
- [ ] `gh auth status` says you are **not logged in**.
- [ ] **Settings → Applications**: no GitHub CLI or other app you don't recognise, under both Authorized OAuth Apps and Authorized GitHub Apps.
- [ ] **Security log**: no new tokens, keys or logins after the time you cut access.

## 3. Warn the people you code with

The worm spreads through collaborators. Send a short message to every person or organization whose repos you can push to:

> My GitHub account was compromised by the PolinRider malware. It may have force-pushed malware into your repos
> from my account around <time>. Please don't open those repos in VS Code/Cursor or run npm install, revert/clean
> my recent commits, and check your own machine with https://github.com/Abdul-Moiz31/ardvane

If a **collaborator's** commit brought the malware to you, ask them to check their machine before they push again.

## 4. Clean this machine

- [ ] Remove the malware files the scans found (move them to the Trash / Recycle Bin, then empty it).
- [ ] Check startup items: macOS `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`; Windows Task Scheduler, Startup folder, `HKCU\...\Run`.
- [ ] Check your shell files (`~/.zshrc`, `~/.bashrc`, PowerShell `$PROFILE`) for lines you didn't add.
- [ ] Run the daily check again until it says `ALL CLEAN`.
- [ ] **Strongly consider reinstalling the operating system.** This malware family includes remote-control backdoors; no scan can prove
      nothing else was left behind. Restore only your **files** afterwards — not apps, settings or a full Time Machine / system image restore.
- [ ] ⚠️ A reinstall alone did **not** protect the author: the infection came back days later through infected repositories and a
      collaborator's merge. Do steps 2, 3, 5 and 6 as well.

## 5. Clean your repositories

Follow [`clean-github-repos.md`](clean-github-repos.md). In short: rewrite history to remove the malware from **every**
branch (a normal "remove malware" commit leaves it in history), verify, force-push, then turn on branch protection.

Also re-clone your local copies from the cleaned GitHub versions — an old local copy still has the infected history,
and a `git checkout` or `git stash pop` can bring the malware back.

## 6. Rotate secrets

Assume **everything that was on the machine** was stolen: see [`secrets-rotation-checklist.md`](secrets-rotation-checklist.md).
The stealers in this campaign also take **browser cookies**, so sign out of all other sessions on every important site —
changing a password doesn't always end existing sessions.

## 7. Harden and keep watching

- [ ] Install this kit (scanner + hooks + safe clone) and the daily routine.
- [ ] Work through [`hardening-checklist.md`](hardening-checklist.md).
- [ ] Watch the daily report and your GitHub security log for at least a month.
