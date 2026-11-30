# Detection feed

Ardvane's scanner has indicators built in, but attackers change their code all the time and many people update their
tools rarely. This feed lets every installed Ardvane learn new ones within a day, without an upgrade.

## What can go in it

| List | Entry | Example |
|---|---|---|
| `hashes` | SHA-256 of a known malware file | `ce20d9cf…` (64 hex characters, lower case) |
| `hosts` | an attacker's domain; its subdomains count too (lower-case) | `evil-loader.example`, `abc123.vercel.app` |
| `ips` | an attacker's server (public IPv4 only) | `166.88.4.2` |
| `markers` | a string only the malware contains (12-200 characters, at most 100 in total) | an XOR key |
| `npm` | a malicious npm package | `@evil/pkg`, `bad-pkg` |
| `pypi` | a malicious PyPI package | `bad-pkg` |

The feed can only **add** detections. It can't remove any built in to the scanner, it can't run code, and it can't tell
Ardvane to move or change files.

An entry can still make a legitimate file look suspicious, which is why installed copies never move or delete anything
because of a detection-list-only finding, and why broad entries are refused (when building, and again on every
computer). One bad entry rejects the whole list, because the file is signed as a unit and a mistake means the review
went wrong.

Refused:

- **Markers** shorter than 12 characters, made of repeated characters, or equal to common code (`function`,
  `require(`, `module.exports`, `eval(`, `http://`, `https://`, `child_process`, ...). The full list is `COMMON_TOKENS`
  in `scanner/feed.py`.
- **Hosts** that are a bare public suffix (`co.uk`, `com.au`), the bare name of a shared hosting platform
  (`vercel.app`, `pages.dev`, `workers.dev`, `web.app`, `github.io`, `s3.amazonaws.com`, `cloudfront.net`,
  `trycloudflare.com`, `ngrok.io`, `blogspot.com`, `medium.com`, ...), or a big service and everything under it
  (`github.com`, `raw.githubusercontent.com`, `pastebin.com`, `discord.com`, `api.telegram.org`, ...). A specific
  subdomain of a platform (`abc123.vercel.app`) is allowed, because real campaigns are hosted there. The lists are
  `PUBLIC_SUFFIXES`, `SHARED_PLATFORMS` and `SERVICE_DOMAINS` in `scanner/feed.py`.
- **IPs** that are not public IPv4 addresses.

## Adding indicators

1. Add the entries to `indicators.json` in a pull request, with a link to the public report each one comes from.
   Prefer indicators that can't appear in normal code (see "Refused" above).
2. CI checks every entry with the same rules the app uses (`python3 .github/scripts/build_feed.py --check`).
3. When it is merged, the `feed` workflow builds the feed, signs it, checks the signature against the public key built
   into Ardvane, and publishes it as `indicators.signed` on the `feed` release. Installed copies pick it up with the
   next daily check or scan.
4. The workflow also runs every Monday, even when nothing changed, to sign a fresh copy (see below).

## Why it can be trusted

The published file is a 64-byte Ed25519 signature followed by the JSON. Ardvane uses it only if the signature matches
the public key in `scanner/feed.py`. The private key is a secret of the `feed` environment, which only workflows on
`main` can use, so a stolen GitHub token can't publish a feed.

## Freshness: old lists are not replayed or kept forever

- Each list has a `sequence` (the build time) and a signed `valid_until` (build time plus 60 days). Lists signed before
  `valid_until` existed have none and stay valid, and older Ardvane versions ignore the field, so the format is still
  schema 1.
- A list past its `valid_until` is not used: the scanner falls back to its built-in detections, and says so.
- Ardvane remembers the highest sequence it ever accepted in `~/.checkrepo/feed-floor.json` (private to you, separate from
  the cache) and refuses anything lower, even if the cache was deleted. This defends against someone on the network
  replaying an old signed file. It does **not** defend against malware already running as you, which can edit that file
  (and anything else in your home folder).
- Because of the expiry, the workflow signs a new copy every week (a scheduled run); a computer that is cut off from
  GitHub for a long time falls back to the built-in detections rather than trusting a stale list.
- `python3 scanner/feed.py status` prints one line (published date and age, "N days old: update it" after 14 days,
  "expired ... not used", or "not downloaded yet"). A failed `feed.py update` says why (no connection, could not make a
  secure connection, signature did not verify, older than the list you already have, expired) and exits 1.
- Updating honours the usual proxy variables (`HTTPS_PROXY`, `NO_PROXY`) and always verifies the server's certificate.
  A company that inspects TLS traffic can make the download fail; Ardvane then says so instead of "no connection".
