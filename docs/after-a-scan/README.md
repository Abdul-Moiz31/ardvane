# After a scan — what to do

| Your situation | Read |
|---|---|
| A scan, hook or daily check said **DANGER / ACTION NEEDED / TAMPERED** | [`if-danger-found.md`](if-danger-found.md) — step by step, in order |
| Malware got pushed to your **GitHub repos** | [`clean-github-repos.md`](clean-github-repos.md) |
| You need to know **which secrets to change** | [`secrets-rotation-checklist.md`](secrets-rotation-checklist.md) |
| Everything is clean and you want to **stay** safe | [`hardening-checklist.md`](hardening-checklist.md) |

The single most important lesson from a real recovery: **cleaning the code is not enough.**
If the attacker still has a working token, or one of your collaborators' machines is still infected, the malware
comes back — sometimes the very next day. Always do the steps in this order:

1. **Disconnect first** (Wi-Fi off; don't open the project, don't run npm install; don't revoke anything yet).
2. **Check for token watchers and wipers** and quarantine them. Some worms wipe files when the stolen token stops working.
3. **Cut off access** (sign out of every session; revoke tokens, the whole OAuth app authorization including the GitHub CLI, and SSH keys), then **verify** it's gone. Warn collaborators.
4. **Clean the machine** (remove the malware; reinstall the OS if you can).
5. **Clean the repositories** (rewrite history, verify, then protect branches), and **rotate other secrets** (everything that was on the machine).
6. **Harden and monitor** (this kit + the hardening checklist).

> **Why the order matters.** Several 2026 worms install a background "token watcher" that checks the GitHub token they
> stole about once a minute. When GitHub starts refusing the token (which is what revoking it does), some of these
> worms run a destructive step, reported as wiping the home folder (SANS Internet Storm Center, 2026-08-05; SafeDep,
> 2026-06; Akamai, 2026-05; Elastic Security Labs, 2026-08). Taking the computer off the network first stops the watcher
> from ever seeing a refusal. A different worm, Shai-Hulud 2.0 (2025), instead wiped files when it could **not** find
> credentials. Not every worm does this; but you can't tell which one you have, so the safe order is always the same.
> Also revoke the whole OAuth app authorization, not just tokens: one maintainer found the stolen authorization still
> worked after a rebuild because only individual tokens had been rotated.
