# Workflow audit: the GitHub Actions weaknesses Ardvane looks for

Attackers get into repositories through their GitHub Actions workflows: a workflow that runs a pull request's code with
your secrets, an action that can be swapped for different code, a token with more rights than the job needs. Ardvane reads
the workflow files of **repositories you own or administer** and tells you what it found, why it matters and what to
change. It is read-only: it never edits a workflow, opens a pull request or changes a setting. The fix is text you copy.

It runs as part of the GitHub check of your own account (the dashboard's **GitHub** page, the **Scan** with GitHub turned
on, and the daily check). It needs your signed-in GitHub CLI (`gh auth login`); with no login there is no audit.

## What is checked

| Rule | What it means |
|---|---|
| `workflow-malware` | A known malware indicator or backdoor pattern in the workflow (**danger**). |
| `workflow-pr-code-with-secrets` | `pull_request_target` or `workflow_run` that checks out the pull request's own code: it runs with your secrets. |
| `workflow-script-injection` | `${{ github.event.* }}` text anyone can write (a pull request title, a comment) pasted into a `run:` command. |
| `workflow-pull-request-target` | A public repository uses `pull_request_target`: see [the 2 December 2026 change](#the-2-december-2026-change). |
| `workflow-unpinned-action` | A third-party action (not from `actions/` or `github/`) chosen by tag or branch, not a full 40-character commit hash. |
| `workflow-permissions-missing` | No `permissions:` block, so the job token gets the repository's default. Not reported when the repository's default token is read-only. |
| `workflow-permissions-write-all` | `permissions: write-all`. |
| `workflow-secrets-inherit` | `secrets: inherit` passes every secret to the called workflow. |
| `workflow-self-hosted-public` | A self-hosted runner in a **public** repository. |
| `workflow-id-token-untrusted` | `id-token: write` in a workflow started by `pull_request_target` or `issue_comment`. |

Everything except `workflow-malware` is a **warning**: these are weaknesses, not proof of an attack, and a few have good
reasons (for example `pull_request_target` that only adds a label). Each finding says what it allows and offers a fix.

## What is not checked

- Only `.github/workflows/*.yml` and `*.yaml` on the **default branch**, of repositories you administer (up to 100 repositories, 50 workflow files each).
- Workflows are read as text with simple structural rules, not parsed as full YAML. Unusual formatting can hide a pattern.
- Composite actions and reusable workflows in other repositories, injection through `actions/github-script` scripts, caches shared between trust levels, and repository or organization settings (fork-approval rules, Actions event policies) are not checked.
- A repository whose workflows could not be read (GitHub refused, rate limit, no answer, file too large) is listed as **Not checked** with the reason. It is never shown as clean.

## The 2 December 2026 change

Verified against GitHub's changelog entry "pull_request_target blocked by default December 2" (dated 2 November 2026,
https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2), read on 1 December 2026:

- From 2 December 2026 GitHub Actions blocks `pull_request_target` events **by default in all public repositories**, unless an applicable Actions event policy explicitly allows them. Enforcement was first scheduled for 2 November 2026.
- It applies to public repositories on GitHub Free, Team and Enterprise Cloud. Private and internal repositories are not affected, and neither is GitHub Enterprise Server.
- To keep a workflow running you allow `pull_request_target` in an applicable event policy; policies can target single workflow files, so only the workflows that need it are allowed.
- The entry does not mention `workflow_run`, so Ardvane makes no claim about it.
- The entry gives no menu path for creating a policy; Ardvane points to GitHub's guide on controlling workflow execution instead of guessing one.

Ardvane flags each `pull_request_target` workflow in a public repository so you can decide before it stops running: if it
only labels or comments and never checks out or runs pull request code, allow that one workflow in an event policy;
otherwise switch it to `pull_request`. Blocking the trigger does not make an unsafe workflow safe to allow.
