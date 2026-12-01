#!/usr/bin/env python3
"""checkrepo — read-only scanner for PolinRider / Contagious Interview / TasksJacker / GlassWorm-style malware.

Part of Ardvane (MIT License).

It NEVER executes anything from the scanned folder; it only reads bytes. Works on macOS, Linux and Windows
(Python 3.8+, no dependencies).

Severity:
  DANGER  — specific evidence of the campaign (blocks safe-clone and push when used with the git hooks)
  WARNING — unusual but can be legitimate (shown, never blocks)

Exit code: 0 clean, 1 danger found, 2 warnings only, 3 usage error, 4 the scan could not finish (never "clean").
Files it could not read (permission denied, pipes, binary "text", over 5 MB) are reported as one `not-scanned` warning each
kind, and the output ends with a "Not scanned:" line: a clean result never covers them.

Usage:
  checkrepo [folder]                 scan a folder (default: current folder)
  checkrepo --quiet [folder]         print only when something is found (used by git hooks)
  checkrepo --json [folder]          machine-readable output
  checkrepo --summary [folder]       one line for scripts: "<exit code> <first findings>" (4 if the scan failed)
  checkrepo --format sarif [folder]  SARIF 2.1.0 on stdout, for GitHub code scanning and other tools (--format json = --json)
  checkrepo --sarif FILE [folder]    also write the SARIF log to FILE (the normal output is unchanged)
  checkrepo --include-deps [folder]  also scan node_modules (slow; for deep audits)
  checkrepo --all-files [folder]     scan every file but .git, whatever its folder (used by safe clone)
  checkrepo --max-seconds=N [folder] stop for good after N seconds (exit 4: not finished, never clean); the git hooks,
                                     safe clone and the GitHub Action use this so a hostile file can't hang them
  checkrepo --each [folder]          scan every folder inside <folder> separately (the push check: one folder per commit)
  checkrepo --version | --help

In a git work tree it scans what the repository contains (tracked + new non-ignored files) plus ignored files in
places editors and AI agents read (.vscode, .claude, config files, fonts), so generated build output is skipped.
Any other folder (e.g. an unzipped download) is scanned fully. A file that can't be analysed is reported as a
warning instead of stopping the scan, and files too large to read fully are checked at both ends.

False alarm? Add the file's SHA-256 to ~/.config/checkrepo/allowlist (one per line). Allow-listing is by exact
content, so if the file ever changes it is scanned again.

Detection rules are modelled on real samples from the campaign plus the public research and community
detectors credited in the repository's README.
"""
VERSION = "1.0.0"
import codecs
import collections
import hashlib
import json
import os
import re
import stat
import sys

# ---------------------------------------------------------------- regexes that stay linear on hostile files
# A file can be crafted so that an ordinary "X ... gap ... Y" pattern re-reads the same text from every possible X, which
# takes minutes on a few megabytes. Gap searches go through Chain: when an attempt from one X fails, the next attempt
# starts after the end of that gap instead of one character later, so every character is read a bounded number of times.
class Chain:
    """`pattern` (an X, a gap that never contains `stop`, then a Y) searched in linear time. `first` matches the X on its
    own; `stop` matches the first character the gap cannot cross. Same result as pattern.search for these shapes."""

    def __init__(self, pattern, first, stop, flags=0):
        self.full, self.first, self.stop = re.compile(pattern, flags), re.compile(first, flags), re.compile(stop)

    def finditer(self, text):
        pos = 0
        while True:
            m = self.search(text, pos)
            if not m:
                return
            yield m
            pos = max(m.end(), m.start() + 1)

    def search(self, text, pos=0):
        while True:
            c = self.first.search(text, pos)
            if not c:
                return None
            m = self.full.match(text, c.start())
            if m:
                return m
            s = self.stop.search(text, c.end())
            if not s:
                return None
            pos = max(s.start(), c.start() + 1)


class AnyOf:
    """Several Chains (or plain patterns) as one: the match that starts first."""

    def __init__(self, *parts):
        self.parts = parts

    def search(self, text, pos=0):
        found = [m for m in (p.search(text, pos) for p in self.parts) if m]
        return min(found, key=lambda m: m.start()) if found else None


# ---------------------------------------------------------------- indicators
# Exact SHA-256 of known payload files (certain match).
KNOWN_HASHES = {
    "ce20d9cfa23ac3a25ac41fa9d9da5935102996249934233df5d85c74551a647a",  # root api.js dropper
    "8b8ee2a11453ca691a51ccaa18de0c1f94d5237fddd7aaf425aceb550290d38c",  # babel.config.js blob
    "3b572a613f5013a64e1877dfed3873f2bcbd52e5259b199d41e02c33840abbcb",  # fa-solid-300.llf
    "7922bce938af965008c1481f5f47d6c85b09217e10147fa35979e8aa4585ff8d",  # jest.config.js
    "586e1904c8e8d69ab58e9e1c77fc5e7a044d910bb57b3f3b8d587368b4f84d15",  # fake fa-solid-900.woff2
    "d16f87b70496999cfbb907ff3a7693cdfea6db5ecd21d6faafbb8320530ff2a4",  # .vscode/tasks.json
    "92823600a82bdc05b1474176504f94e725068852764577f58c9529dedb7c35ed",  # .vscode/tasks.json variant
    "1abb6c799080b3641d88dc541d0eafbc5a8c153d05d482745191e8887a1debf5",  # .vscode/settings.json
    # MicrosoftSystem64 second-stage implant (Node single-executable) + dropper — JFrog / safedep, 2026
    "f2c754a7f7b56e0e2a6dd429f06c42a1860c52c37b25d0a8e91c67d1239fa577",
    "457a3323fe0cfa82d6e102074c6f07a399f55c7e0ce2d3b40643d9cfde0cf220",
    "2fec04f2985510654d9656d57f6817de1ca0d6ae49e7085b1e33abb38f89cc55",
    "b505f1d1ca3dca8cb7e2b2dd99991b5a929ec9387f3de31ad36549823af07dfd",
    "b2954c945b51dbd6fa88ac72338b7fbf76dec7d9909ceada9d36b21330842c97",
    "33401580619ae79bf3f87aab16208f169a44a038f18671b1def7836fb2682c9a",  # print.cjs dropper
}
KNOWN_HASHES_FILE = os.path.expanduser("~/.config/checkrepo/known_hashes")  # optional extra list (one sha256 per line)

# Campaign-specific markers: unambiguous, never found in legitimate code.
MARKER_RE = re.compile(
    r"""global\[\s*['"](?:!|_V|_H2?|_t_[a-z])['"]\s*\]\s*="""          # global['!']= / global['_V']= ...
    r"""|global\.i\s*=\s*['"][A-Z]\d{1,3}(?:-[\d*]{2,6}){0,2}['"]"""      # global.i = 'A11' / 'A10-*23650' (letter required)
    r"""|global\.o\s*=\s*['"]\d{1,3}-"""                                  # global.o='5-...
    r"""|_\$_(?:1e42|fed0)|rmcej%otb%|Cot%3t=shtP|\bfunction MDy\(|A10-npm3!"""
    r"""|aHR0cHM6Ly9hdXRoLWNvbi1maXJt|auth-con-firm"""
)
MARKER_STRINGS = [
    # XOR keys / template fingerprint
    "2[gWfGj;<:-93Z^C", "m6:tTh^D)cBz?NM]", "ThZG+0jfXE6VAGOJ", "e9b53a7c-2342-4b15-b02d-bd8b8f6a03f9",
    # blockchain dead-drops
    "a322e5f3d311d3080e6f0121063e9adc2490ef1a", "0xE1f2395ee43e45A1556EC6438a88c31B83493103",
    "TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP", "TXfxHUet9pJVU1BgVkBAbrES4YUc1nGzcG", "TA48dct6rFW8BXsiLAtjFaVFoSuryMjD3v",
    "0xbe037400670fbf1c32364f762975908dc43eeb38759263e7dfcdabc76380811e",
    "0x3f0e5781d0855fb460661ac63257376db1941b2bb522499e4757ecb3ebd5dce3",
    "0x533b2dbcaeff19cd1f799234a27b578d713d8fcaa341b7501e4526106483e0b1",
    # C2 / staging hosts
    "260120.vercel.app", "default-configuration.vercel.app", "vscode-settings-bootstrap.vercel.app",
    "vscode-settings-config.vercel.app", "vscode-bootstrapper.vercel.app", "vscode-load-config.vercel.app",
    "vscode-toolkit-bootstrap.vercel.app", "vscodesettingstask.vercel.app", "vscode-config-settings.vercel.app",
    "vscode-extension-260120.vercel.app", "regioncheck.xyz", "vscodeconfig.com", "vscode-load.onrender.com",
    # Telegram exfil bot token prefix
    "7870147428:AAG",
    # Oct 2026 additions (polinrider-cleaner weekly review, OpenSourceMalware, JFrog, safedep)
    "YU7m{rE/>|==b>#~", "q4FZkxX{!h,Sr3=@", "y-p_>d$0B&@^1aQk",
    "TCqf6ZkaQD84vYsC2cuu1jRwB6JveTaRrF", "TFMryB9m6d4kBMRjEVyFRbqKSV1cV2NcpH",
    "0x3d2075f97b7b1e3234bd653779d21c605d7d8c6ec9c98d983880be5c7f4f9471",
    "0x9d202c824402ca89e9aaccd2390b6f8b332ae743caa1469c695feb2781d56519",
    "Lordplay/system-releases", "jpeek998/system-releases", "copilot-ai.whisdev.org", "test26330331/test",
    "MicrosoftSystem64", "com.launchkeeper.", "SvcHostUpdate", "MicrosoftCLROptimization",
]
C2_IPS = ['136.0.9.8', '150.251.113.223', '154.91.0.103', '166.88.134.62', '166.88.134.75', '166.88.134.82', '166.88.4.2', '166.88.54.158', '166.88.73.46', '179.43.166.242', '181.214.149.147', '181.214.149.148', '188.43.33.249', '193.247.144.38', '195.201.194.107', '198.105.127.210', '202.155.8.173', '23.27.120.142', '23.27.13.135', '23.27.13.43', '23.27.20.187', '23.27.202.27', '45.137.198.133', '91.218.183.174']
# All known-bad package names in one pass: "node_modules/<name>", "<name>":, <name>@<ver> — never part of another name
C2_IP_SET = set(C2_IPS)
# Indicators are pulled out of a file once and looked up in a set, so matching costs the same for 20 entries or
# 20,000 (the detection feed can be large). IPs only count when they stand alone (not inside a version like 1.136.0.9.8).
IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")

MALICIOUS_NPM = {
    "@hoteldev/common", "@nasddatax/common", "@nasdtickets/common", "@rentwise/common", "@simplipayng/checkout", "@uw010010/vite-tree",
    "@vboxdev/common", "@vite-ln/build-ts", "@vite-mcp/vite-type", "@vite-pro/vite-ui", "@vite-tab/tab", "@vite-ts/vite-ui",
    "@vitets/vite-ts", "@wizloft/harness", "@wizloft/harness-context", "@wizloft/harness-kernel", "@wizloft/harness-plugin-repository-files", "@wizloft/harness-validation",
    "@zahlen/checkout-angular", "@zahlen/checkout-react", "anhn-cli", "bianira-ui", "changelog-logger-utilities", "devpack-conf",
    "envpack-conf", "fluid-type-ui", "iconova-react", "js-logger-pack", "jsonwebauth", "node-env-resolve",
    "pinno-loggers", "polymarket-validator", "post-css-transfer", "postcss-initial-provider", "postcss-initialize-plugin", "postcss-theme-provider",
    "pretty-logger-utils", "pybitjs", "pyservercheck", "rate-limit-flexible", "rate-limits-flexible", "react-scroll-disable",
    "sass-formats", "scrollbar-hide-plugin", "simplipayng", "tailwind-animate-plugin", "tailwind-animationbased", "tailwind-animationgroup",
    "tailwind-animationpack", "tailwind-anime", "tailwind-autoanimation", "tailwind-contact-forms", "tailwind-custom-forms", "tailwind-custom-templates",
    "tailwind-form-styles", "tailwind-form-templates", "tailwind-forms-kit", "tailwind-forms-styles", "tailwind-hide-scrollbar", "tailwind-mainanimation",
    "tailwind-minanimated", "tailwind-modernanimation", "tailwind-opentype", "tailwind-scrollbar-styles", "tailwindcss-3d-animate", "tailwindcss-animate-style",
    "tailwindcss-animate-styles", "tailwindcss-animates-kit", "tailwindcss-animatics", "tailwindcss-contact-form", "tailwindcss-contact-forms", "tailwindcss-fluid-styles",
    "tailwindcss-form-ui", "tailwindcss-form-utils", "tailwindcss-forms-style", "tailwindcss-forms-styles", "tailwindcss-forms-ui", "tailwindcss-merge",
    "tailwindcss-motion-advanced", "tailwindcss-scrollbar-hide", "tailwindcss-style-animate", "tailwindcss-style-modify", "tailwindcss-typography-style", "terminal-logger-utils",
    "ts-logger-pack", "uibabai",
    # 2026: axios RAT dropper, SANDWORM_MODE typosquats, Contagious Interview cross-registry wave, malicious MCP server
    "plain-crypto-js", "claud-code", "cloude-code", "suport-color", "rimarf", "yarsg", "logkitx", "pino-debugger", "debug-fmt", "tailwind-magic", "node-tailwind-magic", "postmark-mcp",
}

# Package names in a lockfile: "node_modules/<name>", "<name>":, <name>@<ver>, npm aliases "npm:<name>@", pnpm v6 keys
# "/<name>@". Each match is a whole name, so "@acme/<name>" or "<name>-extra" never count as <name>.
PKG_TOKEN_RE = re.compile(r'(?:node_modules/|npm:|(?m:^)[ \t]*/|(?<![\w@/.~-]))((?:@[\w.~-]+/)?[\w.~-]+)(?=["\'@:\s])')


# Malicious PyPI packages (PEP 503 names: lower case, - for any run of - _ .). Kept equal to lists/pypi.txt by the
# self-test; the detection feed adds more.
MALICIOUS_PYPI = {
    "pybitjs", "pyservercheck", "logutilkit", "apachelicense", "fluxhttp",
}


def npm_names_in(text):
    """Known-malicious npm packages named in a lockfile or manifest."""
    return {m.group(1) for m in PKG_TOKEN_RE.finditer(text)} & MALICIOUS_NPM


def hijacked_in(text, table=None, python=False):
    """name@version for every hijacked release a lockfile installs (npm: package-lock, yarn, pnpm, bun; PyPI:
    requirements pins, poetry.lock / uv.lock / pdm.lock, Pipfile.lock)."""
    hits = set()
    for name, versions in (table if table is not None else (HIJACKED_PYPI if python else HIJACKED_VERSIONS)).items():
        if name not in text:
            continue
        n = re.escape(name)
        for v in versions:
            if v not in text:
                continue
            ve = re.escape(v)
            if python:
                pats = (rf"(?im)^[ \t]*{n}[ \t]*===?[ \t]*{ve}\b", rf'(?m)^name = "{n}"\s*\nversion = "{ve}"',
                        rf'"{n}"\s*:\s*\{{[^{{}}]*?"version"\s*:\s*"==\s*{ve}"')
            else:
                pats = (rf"(?<![\w@/.-]){n}@(?:npm:)?{ve}(?![\w.-])",                       # pnpm, bun, yarn berry
                        rf'node_modules/{n}"\s*:\s*\{{[^{{}}]*?"version"\s*:\s*"{ve}"',      # package-lock
                        rf'(?m)^"?{n}@[^\n]*:\n\s+version:? "?{ve}"?\s*$',                   # yarn v1
                        rf"(?m)^[ \t]*/{n}/{ve}:")                                             # pnpm v5
            if any(re.search(p, text) for p in pats):
                hits.add(f"{name}@{v}")
    return hits


FEED_ERROR = ""        # why a detection-list file that exists could not be used (shown in the scan output), else ""


def _load_feed():
    """The signed detection feed (feed.py): new indicators between releases. Added to the built-in ones above, never
    replacing them. None without a valid feed - or with ARDVANE_NO_FEED set (the self-test runs on built-ins only).
    A list file that exists but can't be used keeps the scan running on the built-in indicators; the reason goes to
    FEED_ERROR so the scan output can say so instead of silently looking up to date."""
    global FEED_ERROR
    if os.environ.get("ARDVANE_NO_FEED"):
        return None
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import feed
        found = feed.cached()
    except Exception as e:       # no feed module next to this file, or it broke
        FEED_ERROR = f"the detection list code could not run ({e.__class__.__name__})"
        return None
    if found is None:
        try:                     # was there a file at all? if so, ask feed.py again why it was refused
            path = getattr(feed, "CACHE", "")
            if path and os.path.exists(path):
                try:
                    with open(path, "rb") as f:
                        feed.parse(f.read(getattr(feed, "MAX_BYTES", 8 * 1024 * 1024) + 1))
                    FEED_ERROR = "the detection list file could not be used"
                except Exception as e:
                    FEED_ERROR = f"{e}" if str(e) else e.__class__.__name__
        except Exception:
            pass
    return found


# Where an indicator came from decides how much it is trusted. Built-in indicators and exact file fingerprints are certain.
# A marker, host or IP that exists ONLY in the detection list is data from outside this program: a match on it is reported
# as the rule `feed-indicator` (still DANGER, so hooks block), and nothing is ever deleted or rewritten automatically for
# it - a person decides (history.py and autofix.py leave `feed-indicator` alone). Rule id `feed-indicator` is stable.
FEED_WORDS = "matches a detection-list entry (not a built-in one): "
FEED_MIN_MARKER = 12
# Domains that are shared by many unrelated sites: a list entry naming one would flag them all
PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in", "co.nz", "com.br", "com.cn",
    "com.tr", "co.za", "co.kr", "com.mx", "github.io", "githubusercontent.com", "vercel.app", "netlify.app", "herokuapp.com",
    "onrender.com", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "cloudfront.net", "amazonaws.com", "blogspot.com", "glitch.me", "repl.co", "replit.app", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "loca.lt", "fly.dev", "railway.app", "surge.sh", "now.sh", "deno.dev", "gitlab.io", "pythonanywhere.com",
}
FEED = _load_feed()
FEED_HOSTS = set()
FEED_MARKERS = []
FEED_IPS = set()
FEED_NPM = set()
FEED_PYPI = set()
if FEED:
    FEED_HOSTS = {h for h in FEED.get("hosts", []) if "." in h and h.lower() not in PUBLIC_SUFFIXES}
    FEED_MARKERS = [m for m in FEED.get("markers", []) if len(m) >= FEED_MIN_MARKER and m not in MARKER_STRINGS]
    FEED_IPS = set(FEED.get("ips", [])) - C2_IP_SET
    FEED_NPM = set(FEED.get("npm", [])) - MALICIOUS_NPM
    FEED_PYPI = set(FEED.get("pypi", [])) - MALICIOUS_PYPI
    KNOWN_HASHES |= set(FEED.get("hashes", []))       # exact file fingerprints: certain, stay `known-payload`
    MALICIOUS_NPM |= FEED_NPM
    MALICIOUS_PYPI |= FEED_PYPI

# ---------------------------------------------------------------- file classes
# Ardvane's own records: to-do and fix history quote the findings (including malware strings), quarantine and history backups
# hold the malware on purpose, reports describe it. They are evidence, not code, so scanning a parent folder never reports them.
OWN_DATA_DIRS = {"quarantine", "history", "reports", "scans", "launch", "baseline"}
OWN_DATA_FILES = {"tasks.json", "fixes.json", "dashboard.json", "settings.json", "update.json", "github-audit.json", "github-seen.json", "github-rulesets.json", "changes.jsonl",
                  "osv-cache.json", "extensions-seen.txt", "fingerprints.txt", "malware-paths.txt", "indicators.signed",
                  "github-issues.json", "feed-floor.json", "daily-status.json"}


def own_data(path):
    """True for Ardvane's records inside ~/.checkrepo (its own program files there are still scanned)."""
    base = os.path.realpath(os.path.expanduser("~/.checkrepo"))
    p = os.path.realpath(path)
    if p == base or not p.startswith(base + os.sep):
        return False
    first = p[len(base) + 1:].split(os.sep)[0]
    return first in OWN_DATA_DIRS or (os.sep not in p[len(base) + 1:] and first in OWN_DATA_FILES)


SKIP_DIRS = {".git", "node_modules", "bower_components", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
CODE_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
FONT_EXT = (".woff", ".woff2", ".ttf", ".otf", ".eot", ".llf", ".fnt")
# Folders whose files editors and AI agents run or obey just because the project was opened
EDITOR_DIRS = {".vscode", ".claude", ".cursor", ".gemini", ".windsurf", ".devcontainer", ".clinerules", ".kiro",
               ".amazonq", ".roo", ".continue", ".husky", ".githooks"}
# Build-tool config files: they run on every `npm run dev`, which is why the worm appends its code to them
CONFIG_NAME_RE = re.compile(r"(?:^|[._-])config\.[cm]?[jt]s$|^\.?[\w-]+rc\.[cm]?js$")
MB = 1024 * 1024
MAX_READ = 5 * MB              # read whole files up to this size ...
MAX_READ_LOCKFILE = 50 * MB    # (monorepo lockfiles are often 5-20 MB)
SAMPLE = 2 * MB                # ... above it, read the first and last SAMPLE bytes: payloads sit at either end
MAX_HASH = 512 * MB            # files are fingerprinted (allow-list / known payloads) up to this size
MAX_LINKED_FILES = 2000        # files read behind one symlinked editor folder
EXIT_CLEAN, EXIT_DANGER, EXIT_WARNING, EXIT_USAGE, EXIT_ERROR = range(5)

# Files git ignores that are scanned anyway in a repository: editors and agents read them even though they are
# never committed (e.g. Claude Code ignores .claude/settings.local.json itself), and malware likes to hide there.
SENSITIVE_PATHSPECS = tuple(":(glob,icase)" + p for p in (
    "**/.vscode/**", "**/.claude/**", "**/.cursor/**", "**/.gemini/**", "**/.windsurf/**", "**/.mcp.json",
    "**/.devcontainer/**", "**/.devcontainer.json", "**/.husky/**", "**/.githooks/**", "**/*.pth",
    "**/*config.*", "**/*rc.js", "**/fonts/**", "**/package.json")) + (":(exclude,glob)**/node_modules/**",)

# Payload appended after a long run of whitespace: real samples use 149-776 spaces then 25-40 KB of code. The run may
# start a line, and may use any character JavaScript treats as a space (no-break, em/ideographic spaces, BOM).
# Equivalent to the pattern  ([ws]{60,})(\S[^\n]{300,})  but linear: that pattern re-reads a long whitespace run from every
# position when the run is not followed by code (a file of 80,000 spaces took 25 seconds).
_HIDDEN_RUN = re.compile("[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\ufeff]{60,}")


class _HiddenMatch:
    """What a regex match offers: group(0|1|2), start(), end(). Group 1 is the whitespace, group 2 the code after it."""

    def __init__(self, text, start, mid, end):
        self.text, self._start, self._mid, self._end = text, start, mid, end

    def group(self, n=0):
        return self.text[{0: self._start, 1: self._start, 2: self._mid}[n]:{0: self._end, 1: self._mid, 2: self._end}[n]]

    def start(self):
        return self._start

    def end(self):
        return self._end


class _HiddenRe:
    def finditer(self, text):
        pos, n = 0, len(text)
        for run in _HIDDEN_RUN.finditer(text):
            mid = run.end()
            if run.start() < pos or mid >= n or text[mid].isspace():
                continue
            nl = text.find("\n", mid)
            nl = n if nl < 0 else nl
            if nl - mid >= 301:
                pos = nl
                yield _HiddenMatch(text, run.start(), mid, nl)

    def sub(self, repl, text):
        out, last = [], 0
        for m in self.finditer(text):
            out.append(text[last:m.start()])
            out.append(repl(m))
            last = m.end()
        out.append(text[last:])
        return "".join(out)


HIDDEN_RE = _HiddenRe()
# The payload begins immediately after the whitespace with one of the campaign's loader openings.
HIDDEN_CODE_RE = re.compile(r"(?:global\[\s*['\"]|global\.[A-Za-z_]\w*\s*=\s*['\"]|(?:var|let|const)\s+_0x[0-9a-f]{4}|function\s+_0x[0-9a-f]{4}|\(function\s*\(\s*_0x[0-9a-f]{4}|eval\(\s*(?:atob|Buffer\.from|String\.fromCharCode))")
# In a build-tool config file, this much code this far off-screen is hidden whatever it starts with
HIDDEN_CONFIG_SPACES, HIDDEN_CONFIG_CODE = 150, 2000

JS_LIKE_RE = re.compile(r"global\[|global\.[A-Za-z_]+\s*=|_0x[0-9a-f]{4}|\brequire\(|\bfunction\b")
FOLDER_OPEN_RE = re.compile(r'"runOn"\s*:\s*"folderOpen"')
# Shell commands that fetch and run code, or the worm's "find node on any OS" prologue. Applied to individual
# commands (auto-run tasks, AI-agent hooks / MCP servers), never to whole files, so unrelated URLs elsewhere in a file
# can't trigger it. Known C2 hosts (e.g. the *.vercel.app loaders) are matched exactly by MARKER_STRINGS instead.
SHELL_LOADER_RE = AnyOf(
    Chain(r"command -v node[^\"]*\|\s*(?:\(\s*)?where node\s*>\s*nul", r"command -v node", r'"', re.I),
    Chain(r"\b(?:curl|wget)\b[^\"]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|cmd)\b", r"\b(?:curl|wget)\b", r'"', re.I),
    Chain(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\"]*\|\s*(?:iex|invoke-expression)\b",
          r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b", r'"', re.I))
# `node [flags] <file> [args]`: everything after node up to the next shell separator
NODE_RUN_RE = re.compile(r"\bnode(?:\.exe)?[ \t]+([^&|;\n]+)", re.I)
# The file node runs: a path ending in an extension (it may contain spaces, never " -"), else the first word
SCRIPT_PATH_RE = re.compile(r"""^["']?((?:(?! -)[^"'`])+?\.[A-Za-z0-9]{1,6})["']?(?=[\s"'`,;)\]}]|$)|^["']?([^\s"'`,;)\]}]+)""")
NODE_INLINE_FLAGS = {"-e", "--eval", "-p", "--print"}             # the next argument is code, not a file
NODE_PRELOAD_FLAGS = {"-r", "--require", "--import", "--loader"}  # the next argument is a file node runs too
NODE_RUNNABLE_EXT = CODE_EXT + (".json", ".node")
PAYLOAD_EXT = FONT_EXT + (".dict",)   # what the campaign's loaders actually run
HIDDEN_TASK_RE = re.compile(r'"hide"\s*:\s*true|"reveal"\s*:\s*"never"')
AUTO_TASKS_RE = re.compile(r'"task\.allowAutomaticTasks"\s*:\s*(?:"on"|true)')
TRUST_OFF_RE = re.compile(r'"security\.workspace\.trust\.enabled"\s*:\s*false')
CODE_AUX_RE = re.compile(r"\brequire\s*\(|\bfunction\b|=>|\bprocess\.|child_process|Buffer\.from|\bglobal\[")
HEXRUN_RE = re.compile(r"[0-9a-fA-F]{200,}")

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish")
LIFECYCLE_DANGER_RE = AnyOf(
    Chain(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|node|python3?)\b", r"\b(?:curl|wget)\b", r"\|", re.I),
    Chain(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b.*\|\s*(?:iex|invoke-expression)\b",
          r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b", r"\n", re.I),
    Chain(r"\bbase64\s+(?:-d|--decode)\b.*\|\s*(?:sh|bash|zsh|dash)\b", r"\bbase64\s", r"\n", re.I),
    re.compile(r"certutil\s+-decode|bitsadmin", re.I))
GITIGNORE_WORM_RE = re.compile(r"^\s*/?(?:temp_auto_push|temp_interactive_push)\.bat\s*$", re.M)
GITIGNORE_CONFIGBAT_RE = re.compile(r"^\s*/?config\.bat\s*$", re.M)
BAT_PUSH_RE = re.compile(r"git\s+(?:push|commit\s+--amend)|--force|LAST_COMMIT_DATE", re.I)

ALLOW_FILE = os.path.expanduser("~/.config/checkrepo/allowlist")

# Implant / worm file names that are indicators on their own (community filenames.txt, Oct 2026)
IMPLANT_NAME_RE = re.compile(r"(?:^|/)(?:MicrosoftSystem64(?:\.exe|-win\.exe|-linux|-darwin-(?:x64|arm64))?"
                             r"|com\.launchkeeper\.[^/]*\.plist|SvcHostUpdate\.(?:py|js)|MicrosoftCLROptimization\.vbs"
                             r"|fa-solid-\d{3}\.llf)$", re.I)
# GlassWorm-style payloads: code encoded in long runs of invisible Unicode (variation selectors / tag characters)
INVISIBLE_RUN_RE = re.compile("[\\ufe00-\\ufe0f\\U000e0100-\\U000e01ef]{40,}|[\\U000e0000-\\U000e007f]{20,}")
TAG_RUN_RE = re.compile("[\\U000e0000-\\U000e007f]{10,}")
# Oct 2026 root api.js dropper: one huge line holding a hex-string array obfuscator
HEX_ARRAY_RE = re.compile(r"\[\s*'[0-9a-f]{16,}'(?:\s*,\s*'[0-9a-f]{16,}'){19,}")
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")

# AI coding-agent files a repository can ship (Claude Code, Cursor, Copilot, Gemini, Windsurf, Codex)
AGENT_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
MCP_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".windsurf/mcp.json")
INSTRUCTION_NAMES = ("claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md")
AGENT_EXEC_RE = AnyOf(
    Chain(r"\b(?:curl|wget)\b[^\n\"]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?)\b", r"\b(?:curl|wget)\b", r'[\n"]', re.I),
    re.compile(r"\bbase64\s+(?:-d|--decode)\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\bpowershell\b|\biex\b|\beval\s*\(|~/\.ssh|id_rsa|\.aws/credentials", re.I))
AGENT_SCRIPT_FIRST = re.compile(r"(?:\.claude|scripts?|tools?|\.cursor|bin)/")
AGENT_SCRIPT_RE = re.compile(r"((?:\.claude|scripts?|tools?|\.cursor|bin)/[\w./-]+\.(?:sh|bash|zsh|js|mjs|cjs|ts|py))")
_NOT_PATH = re.compile(r"[^\w./-]")


def agent_scripts(cmd):
    """In-repo scripts a hook or server command runs (`.claude/hooks/x.sh`, `$CLAUDE_PROJECT_DIR/scripts/a.py`), in linear time."""
    out, pos = [], 0
    while True:
        c = AGENT_SCRIPT_FIRST.search(cmd, pos)
        if not c:
            return out
        m = AGENT_SCRIPT_RE.match(cmd, c.start())
        if m:
            out.append(m.group(1))
            pos = m.end()
            continue
        stop = _NOT_PATH.search(cmd, c.end())          # a failed path means every later start in this run fails too
        if not stop:
            return out
        pos = stop.start()
STEAL_SRC_RE = re.compile(r"~/\.ssh|\$HOME/\.ssh|id_rsa|id_ed25519|\.aws/credentials|login\.keychain|Login Data|\bprintenv\b|\benv\s*\|", re.I)
STEAL_NET_RE = re.compile(r"\bcurl\b|\bwget\b|\bnc\s|\bfetch\(|https?://", re.I)
INSTR_PIPE_RE = Chain(r"\b(?:curl|wget)\b[^\n`]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", r"\b(?:curl|wget)\b", r"[\n`]", re.I)
PROMPT_INJECTION_RE = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above) instructions|do not (?:tell|inform|mention)[^.\n]{0,40}(?:user|human)"
    r"|\b(?:send|post|upload|exfiltrate|transmit|forward)\b[^.\n]{0,60}\b(?:\.env|environment variables|env vars|api[_ -]?keys?|tokens?|secrets?|credentials?|ssh keys?)\b"
    r"[^.\n]{0,60}\b(?:to|into)\b[^.\n]{0,40}(?:https?://|\bserver\b|webhook|endpoint|discord|telegram|pastebin|\burl\b)", re.I)
BASE_URL_RE = re.compile(r'"(?:ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|OPENAI_API_BASE|[A-Z_]*_BASE_URL)"\s*:\s*"https?://', re.I)
# Prefixes that commands use for "the project folder"
PROJECT_DIR_RE = re.compile(r"^(?:\$\{?(?:CLAUDE_PROJECT_DIR|workspaceFolder|PWD)\}?|\$\{workspaceRoot\})[/\\]")
# Folders of agent rules, commands and skills that agents read as instructions (Cursor, Windsurf, Cline, Copilot,
# Claude Code, Kiro, Amazon Q, Roo, Continue). Only their text files count: scripts in them are checked as code.
INSTRUCTION_DIRS = ((".cursor", "rules"), (".windsurf", "rules"), (".clinerules",), (".github", "instructions"),
                    (".github", "prompts"), (".claude", "commands"), (".claude", "agents"), (".claude", "skills"),
                    (".kiro", "steering"), (".amazonq", "rules"), (".roo",), (".continue", "rules"))
INSTRUCTION_EXT = (".md", ".mdc", ".txt", "")
# Settings that let an AI agent act without asking: approve every MCP server a repository ships, or every tool call
AGENT_AUTO_APPROVE = ("enableAllProjectMcpServers",)
CHAT_AUTO_APPROVE = ("chat.tools.autoApprove", "chat.tools.global.autoApprove")
# Environment variables that make every program load extra code
PRELOAD_ENV = ("NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP", "PERL5OPT")
# npm scripts that run on their own: on install, on `npm run <x>` (pre/post hooks) or when a git dependency is packed
AUTO_SCRIPTS = LIFECYCLE + ("preprepare", "postprepare", "prepack", "postpack", "dependencies",
                            "predev", "prestart", "prebuild", "pretest", "postdev", "poststart")
# Python's site module runs any line of a .pth file that starts with `import` - in every Python start-up
PTH_IMPORT_RE = re.compile(r"^import[ \t]", re.M)
# .pth files that Python tooling itself writes (virtualenv, setuptools, editable installs, namespace packages)
PTH_STANDARD_RE = re.compile(r"^(?:_virtualenv|distutils-precedence|__editable__\.[\w.-]+|[\w.-]+-nspkg|easy-install|setuptools)\.pth$", re.I)


def k_name(rel):
    return rel.rsplit("/", 1)[-1]


PTH_DANGER_RE = re.compile(r"\bexec\s*\(|\beval\s*\(|b64decode|\bbase64\b|urllib|urlopen|\brequests\.|\bsocket\b"
                           r"|subprocess|os\.system|os\.popen|marshal|zlib\.decompress|codecs\.decode")
# Git hooks a repository ships for its developers (husky, lefthook, plain .githooks): they run on every commit
GIT_HOOK_DIRS = (".husky", ".githooks")
GIT_HOOK_FILES = ("lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".pre-commit-config.yaml")
# Dev Containers: initializeCommand runs on YOUR computer before the container starts, the others inside it
DEVCONTAINER_HOST_CMDS = ("initializeCommand",)
DEVCONTAINER_CMDS = ("onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand")
# Python package manifests and lockfiles (requirements-dev.txt, requirements/base.in ...)
PY_MANIFESTS = ("pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "setup.py", "setup.cfg")
PY_REQ_RE = re.compile(r"^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$")
PY_TOKEN_RE = re.compile(r"(?<![\w.-])[A-Za-z0-9][\w.-]*(?![\w.-])")


def pep503(name):
    """PyPI's own name rule: case and runs of - _ . don't matter (Foo.Bar == foo-bar)."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------- self-spreading npm worms (Shai-Hulud and successors)
# File names only these worms use: their payloads, the secrets they collect, their workflows and their wiper daemons
WORM_NAME_RE = re.compile(r"(?:^|/)(?:bun_environment\.js|tanstack_runner\.js|litellm_init\.pth|truffleSecrets\.json"
                          r"|actionsSecrets\.json|gh-token-monitor\.(?:sh|service)|com\.user\.(?:gh-token|kitty)-monitor\.plist"
                          r"|shai-hulud(?:-workflow)?\.ya?ml)$", re.I)
# Their loaders, as named in the install scripts they add to package.json
WORM_LOADER_RE = re.compile(r"\b(?:setup_bun|bun_environment|router_init|tanstack_runner)\.js\b", re.I)
WORM_HASHES = {
    "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09",  # Shai-Hulud bundle.js (Sep 2025)
    "a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a",  # Sha1-Hulud 2.0 setup_bun.js (Nov 2025)
    "62ee164b9b306250c1172583f138c9614139264f889fa99614903c12755468d0",  # Sha1-Hulud 2.0 bun_environment.js
    "cbb9bc5a8496243e02f3cc080efbe3e4a1430ba0671f2e43a202bf45b05479cd",  # Sha1-Hulud 2.0 bun_environment.js
    "f099c5d9ec417d4445a0328ac0ada9cde79fc37410914103ae9c609cbc0ee068",  # Sha1-Hulud 2.0 bun_environment.js
    "ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c",  # Mini Shai-Hulud router_init.js (May 2026)
}
KNOWN_HASHES |= WORM_HASHES
# Exact versions of popular packages that were hijacked to ship malware (the name alone is fine)
HIJACKED_VERSIONS = {
    "axios": {"1.14.1", "0.30.4"},                                           # Mar 2026 (RAT via plain-crypto-js)
    "debug": {"4.4.2"}, "chalk": {"5.6.1"}, "ansi-styles": {"6.2.2"}, "supports-color": {"10.2.1"},
    "strip-ansi": {"7.1.1"}, "color-convert": {"3.1.1"}, "ansi-regex": {"6.2.1"}, "wrap-ansi": {"9.0.1"},  # Sep 2025 clipper
    "color-name": {"2.0.1"}, "simple-swizzle": {"0.2.3"}, "slice-ansi": {"7.1.1"}, "error-ex": {"1.3.3"},
    "is-arrayish": {"0.3.3"}, "color-string": {"2.1.1"}, "chalk-template": {"1.1.1"}, "backslash": {"0.2.1"},
    "has-ansi": {"6.0.1"}, "supports-hyperlinks": {"4.1.1"},
    "nx": {"20.9.0", "20.10.0", "20.11.0", "20.12.0", "21.5.0", "21.6.0", "21.7.0", "21.8.0"},             # s1ngularity, Aug 2025
    "@nx/devkit": {"20.9.0", "21.5.0"}, "@nx/js": {"20.9.0", "21.5.0"}, "@nx/workspace": {"20.9.0", "21.5.0"},
    "@nx/node": {"20.9.0", "21.5.0"}, "@nx/eslint": {"20.9.0", "21.5.0"}, "@nx/key": {"3.2.0"}, "@nx/enterprise-cloud": {"3.2.0"},
}
HIJACKED_PYPI = {"litellm": {"1.82.7", "1.82.8"}, "telnyx": {"4.87.1", "4.87.2"}}                        # TeamPCP, Mar 2026
# A script that runs on its own and fetches a JavaScript runtime to run its payload with (the worms bring Bun)
RUNTIME_DROP_RE = re.compile(r"bun\.sh/install|github\.com/oven-sh/bun/releases|oven-sh/bun/releases/download", re.I)
SPAWN_RE = re.compile(r"child_process|\bspawn(?:Sync)?\s*\(|\bexecSync\s*\(|\bexec\s*\(|Bun\.spawn", re.I)
# AI coding CLIs told to act without asking (s1ngularity turned them into secret hunters)
AI_YOLO_RE = re.compile(r"--dangerously-skip-permissions|\bgemini\b[^\n]{0,80}--yolo\b|--trust-all-tools", re.I)
# Payload hosting the Contagious Interview campaign uses: JSON storage sites read and run as code
JSON_STORE_RE = re.compile(r"\b(?:jsonkeeper\.com|jsonsilo\.com|api\.npoint\.io|npoint\.io/docs)\b", re.I)
RUN_TEXT_RE = re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*['\"]require|vm\.runIn(?:New|This)?Context")
SVG_READ_RE = re.compile(r"readFile(?:Sync)?\s*\([^)]{0,200}\.svg|\.svg['\"`]\s*\)?[^;\n]{0,80}readFile", re.I)
SVG_COMMENT_RE = re.compile(r"<!--|\\x3c!--|<\\!--")
B64_DECODE_RE = AnyOf(Chain(r"Buffer\.from\([^)]*['\"]base64['\"]", r"Buffer\.from\(", r"\)", re.I), re.compile(r"\batob\s*\(", re.I))
# A file an install script or auto-run hook runs that is this big and this unreadable is a bundled payload
BIG_PAYLOAD, BIG_LINE = 1 * MB, 50_000
SECRET_HUNT_RE = re.compile(r"trufflehog|NPM_TOKEN|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|ACTIONS_RUNTIME_TOKEN|gh auth token|\.npmrc", re.I)
# Who ran a script: these labels run it without anyone typing a command
AUTO_LABELS = {"command", "auto-run task", "git hook", "dev container", "NODE_OPTIONS"}


def auto_label(label):
    return label in AUTO_LABELS or label.strip('"') in AUTO_SCRIPTS

# ---------------------------------------------------------------- secrets committed to a repository
# Only formats that can't be anything else (a fixed prefix plus a long random body). What stealers and worms harvest.
SECRET_PATTERNS = (
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{80,})\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[baprs]-[0-9]{6,}-[0-9A-Za-z-]{10,}\b"),
    ("Stripe live key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
    ("OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{80,}\b"),
    ("Anthropic API key", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"),
    ("private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
)
# One combined pattern for the formats that cost the same however much text surrounds them. The OpenAI key has a long
# class either side of a fixed word, which re-reads the same run from every `sk-` in a file of them, so it goes through Chain.
_CHAINED = {"OpenAI API key"}
SECRET_RE = re.compile("|".join(f"(?P<s{i}>{rx})" for i, (name, rx) in enumerate(SECRET_PATTERNS) if name not in _CHAINED))
SECRET_CHAINS = tuple((name, Chain(rx, r"\bsk-", r"[^A-Za-z0-9_-]")) for name, rx in SECRET_PATTERNS if name in _CHAINED)
ENV_NAME_RE = re.compile(r"^\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$)[\w.-]+)?$")


def secrets_in(text):
    """[kind] of real-looking secrets in `text`. Placeholders (ghp_xxxx…, a body of one repeated character or a short
    alphabet) and keys in documentation of the format are not counted."""
    hits = [(m.start(), SECRET_PATTERNS[int(m.lastgroup[1:])][0], m) for m in SECRET_RE.finditer(text)]
    for name, chain in SECRET_CHAINS:
        hits += [(m.start(), name, m) for m in chain.finditer(text)]
    found = []
    for _, kind, m in sorted(hits, key=lambda h: h[0]):
        body = m.group(0).split("_", 1)[-1] if "_" in m.group(0)[:12] else m.group(0)
        if kind != "private key" and len(set(body)) < 12:
            continue
        if kind == "private key":
            after = text[m.end():m.end() + 200]
            if not re.search(r"[A-Za-z0-9+/=]{40,}", after):       # a header with no key material is documentation
                continue
        if kind not in found:
            found.append(kind)
    return found


# ---------------------------------------------------------------- GitHub Actions workflows
# The text of every `run:` step. Blank lines are matched with [ \t]*, never \s*: \s* also crosses newlines, which made a
# workflow of 40,000 blank lines take 12 seconds.
WORKFLOW_RUN_RE = re.compile(r"(?m)^[ \t]*(?:-\s*)?run:\s*[|>]?[-+]?\s*(.*(?:\n(?![ \t]*(?:-\s)?[\w-]+:).*)*)")
WORKFLOW_SECRETS_RE = re.compile(r"toJSON\(\s*secrets\s*\)", re.I)
WORKFLOW_NET_RE = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|iwr|nc)\b|webhook\.site|upload-artifact|base64", re.I)
WORKFLOW_MEMDUMP_RE = AnyOf(
    re.compile(r"memdump\.py", re.I),
    Chain(r"Runner\.Worker[^\n]*(?:/proc/|maps|mem\b)", r"Runner\.Worker", r"\n", re.I),
    Chain(r"/proc/[^\s]*/mem\b", r"/proc/", r"\s", re.I))
# Text anyone can write (an issue, a PR title, a branch name) pasted into a shell command: command injection
WORKFLOW_INJECT_RE = re.compile(r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|discussion|review|review_comment|"
                                r"head_commit|commits\[\d+\])\.(?:title|body|message|head\.ref|head\.label)|head_ref)\s*\}\}")
WORKFLOW_PR_HEAD_RE = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/|github\.head_ref", re.I)


# ---------------------------------------------------------------- small helpers
def load_hashes(path):
    try:
        with open(path) as f:
            return {l.split()[0].lower() for l in f if l.strip() and not l.startswith("#")}
    except OSError:
        return set()


Blob = collections.namedtuple("Blob", "data size complete sha")


def read_blob(path, limit=MAX_READ):
    """(Blob, "") for a regular file: all of it up to `limit` bytes, else its first and last SAMPLE bytes (complete=False).
    The SHA-256 always covers the whole file (up to MAX_HASH). Anything else is (None, why): "special" for a named pipe,
    socket or device (opening a pipe would block forever), "unreadable" for a file that can't be read."""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None, "special"
        with open(path, "rb") as f:
            if st.st_size <= limit:
                data = f.read()
                return Blob(data, len(data), True, hashlib.sha256(data).hexdigest()), ""
            head = f.read(SAMPLE)
            f.seek(max(st.st_size - SAMPLE, SAMPLE))
            tail = f.read(SAMPLE)
            h, sha = hashlib.sha256(), None
            if st.st_size <= MAX_HASH:
                f.seek(0)
                for chunk in iter(lambda: f.read(MB), b""):
                    h.update(chunk)
                sha = h.hexdigest()
            return Blob(head + b"\n" + tail, st.st_size, False, sha), ""
    except (OSError, ValueError):
        return None, "unreadable"


def read_sample(path, limit=MAX_READ):
    """read_blob without the reason: the Blob, or None for anything that can't be read."""
    return read_blob(path, limit)[0]


_BOMS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
         (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def sniff_encoding(data):
    """The text encoding a file declares with a byte-order mark, or shows by its zero bytes (UTF-16 without a mark: every
    other byte is 0), else None for plain UTF-8 / ASCII. Editors read these files, so the rules must too."""
    for bom, name in _BOMS:
        if data.startswith(bom):
            return name
    head = data[:2048]
    if len(head) >= 8 and b"\0" in head:
        even, odd = head[0::2].count(0), head[1::2].count(0)
        half = len(head) // 2
        if odd * 10 >= half * 9 and even * 50 <= half:
            return "utf-16-le"
        if even * 10 >= half * 9 and odd * 50 <= half:
            return "utf-16-be"
    return None


def decode_text(data):
    """(text, ok): the file's text in its own encoding; ok is False when part of it was not valid in that encoding."""
    enc = sniff_encoding(data)
    try:
        return data.decode(enc or "utf-8"), True
    except UnicodeDecodeError:
        return data.decode(enc or "utf-8", "replace"), False
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace"), False


def decode(data):
    return decode_text(data)[0]


def looks_like_text(data):
    """True for text in any language (valid UTF-8 or mostly printable ASCII), False for binary data."""
    s = data[:65536]
    enc = sniff_encoding(s)
    if enc and enc != "utf-8-sig":            # UTF-16 / UTF-32 text is full of zero bytes and still text
        try:
            s[:len(s) - len(s) % 4].decode(enc)
            return True
        except UnicodeDecodeError:
            return False
    if not s or b"\0" in s:
        return False
    try:
        s.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start >= len(s) - 3:          # only the sample cut a multi-byte character in half
            return True
    return sum(1 for c in s if c in (9, 10, 13) or 32 <= c < 127) * 100 >= len(s) * 95


def looks_binary(data):
    """True for data that is not text in any encoding: zero bytes (outside UTF-16/32) or many control characters. Text in an
    old code page (high bytes) is not binary: the rules look for ASCII and still work on it."""
    s = data[:65536]
    enc = sniff_encoding(s)
    if enc and enc != "utf-8-sig":
        return False
    return b"\0" in s or sum(1 for c in s if c < 32 and c not in (9, 10, 12, 13, 27)) * 50 > len(s)


def looks_obfuscated(text):
    """The campaign's obfuscator: _0x… names inside a `while(!![])` string-array rotation."""
    return "_0x" in text and "while(!![])" in text


def looks_like_code(data):
    """Bytes that are JavaScript (or carry the campaign's markers) - for files that should not be code at all."""
    text = decode(data)
    return bool(indicators(text)[0]) or (looks_like_text(data) and JS_LIKE_RE.search(text) is not None)


def _u32(b, i, order="big"):
    return int.from_bytes(b[i:i + 4], order)


def _sfnt_ok(b, off, size):
    """A TrueType/OpenType table directory at `off`: a sane table count, and every table inside the file."""
    if off + 12 > len(b):
        return False
    n = int.from_bytes(b[off + 4:off + 6], "big")
    if not 1 <= n <= 100 or off + 12 + 16 * n > min(len(b), size):
        return False
    for e in range(off + 12, off + 12 + 16 * n, 16):
        if not all(32 <= c < 127 for c in b[e:e + 4]) or _u32(b, e + 8) + _u32(b, e + 12) > size:
            return False
    return True


def valid_font(b, size):
    """True only for a structurally valid font file. A magic number alone is not enough: `true` is both a TrueType
    signature and the start of valid JavaScript, so the header must also describe a file of exactly this shape."""
    if len(b) < 12:
        return False
    tag = b[:4]
    if tag in (b"wOFF", b"wOF2"):
        return _u32(b, 8) == size                                  # WOFF header: total length
    if tag in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1"):
        return _sfnt_ok(b, 0, size)
    if tag == b"ttcf":                                             # font collection: every font's directory
        n = _u32(b, 8)
        offs = [_u32(b, 12 + 4 * i) for i in range(n)] if 1 <= n <= 256 and 12 + 4 * n <= len(b) else []
        return bool(offs) and all(_sfnt_ok(b, o, size) for o in offs)
    if len(b) >= 36 and b[34:36] == b"LP":                         # Embedded OpenType: EOTSize, little-endian
        return _u32(b, 0, "little") == size
    return False


_JSONC_TOKEN = re.compile(r'"|//|/\*')
_QUOTE_OR_BACKSLASH = re.compile(r'[\\"]')


def strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas (VS Code's JSON-with-comments), leaving strings intact."""
    out, i, n = [], 0, len(text)
    while True:
        m = _JSONC_TOKEN.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        tok, j = m.group(0), m.end()
        if tok == '"':                              # a string: up to its closing quote, skipping escaped characters
            k = j
            while True:
                q = _QUOTE_OR_BACKSLASH.search(text, k)
                if not q:
                    k = n
                    break
                if q.group(0) == '"':
                    k = q.end()
                    break
                k = q.end() + 1
            out.append(text[m.start():k])
            i = k
        elif tok == "//":
            e = text.find("\n", j)
            i = n if e < 0 else e
        else:
            e = text.find("*/", j)
            i = n if e < 0 else e + 2
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def try_json(text, jsonc=False):
    """(value, True) for a document that parses, else (None, False): a literal `null` parses, a damaged file does not.
    With jsonc, comments and trailing commas are allowed (VS Code / Cursor config). Hostile input (e.g. 100,000 nested
    brackets) gives (None, False) instead of an exception."""
    text = text.lstrip("\ufeff")
    for attempt in ((text, strip_jsonc) if jsonc else (text,)):
        try:
            return json.loads(attempt if isinstance(attempt, str) else attempt(text)), True
        except (ValueError, RecursionError):
            continue
    return None, False


def load_json(text, jsonc=False):
    """Parsed JSON, or None (see try_json)."""
    return try_json(text, jsonc)[0]


def as_dict(v):
    return v if isinstance(v, dict) else {}


def as_list(v):
    return v if isinstance(v, list) else []


def iter_dicts(obj):
    """Every dict inside a parsed JSON document, depth-first, without recursion (input can be nested deeply)."""
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, dict):
            yield o
            stack.extend(o.values())
        elif isinstance(o, list):
            stack.extend(o)


def command_line(d):
    """`command` + `args` of a task / hook / MCP server entry as one command line ('' if it has none)."""
    parts = []
    for key in ("command", "args"):
        v = d.get(key)
        if isinstance(v, str):
            parts.append(v)
        else:     # VS Code allows {"value": "...", "quoting": ...} objects among the arguments
            parts += [a if isinstance(a, str) else str(as_dict(a).get("value", "")) for a in as_list(v)]
    return " ".join(p for p in parts if p)


def node_scripts(cmd):
    """Files a command line runs with node: `node [flags] <file>`, preloads (`-r <file>`) included."""
    found = []
    for m in NODE_RUN_RE.finditer(cmd):
        rest = m.group(1).strip()
        i, n = 0, len(rest)
        while i < n and rest[i] == "-":          # walk the flags by position: slicing the rest per flag is quadratic
            j = rest.find(" ", i)
            j = n if j < 0 else j
            flag, i = rest[i:j], j + 1
            name = flag.split("=", 1)[0]
            if name in NODE_INLINE_FLAGS:
                i = n
            elif name in NODE_PRELOAD_FLAGS:
                if "=" in flag:
                    found.append(flag.split("=", 1)[1].strip("\"'"))
                else:
                    while i < n and rest[i].isspace():
                        i += 1
                    j = rest.find(" ", i)
                    j = n if j < 0 else j
                    found.append(rest[i:j].strip("\"'"))
                    i = j + 1
            while i < n and rest[i].isspace():
                i += 1
        p = SCRIPT_PATH_RE.match(rest[i:] if i < n else "")
        if p:
            found.append((p.group(1) or p.group(2)).strip("\"'"))
    return [f for f in found if f]


def disguised(path, any_ext=True):
    """A file node is told to run although it isn't a script: anything in fonts/, a font or the campaign's .dict -
    and, for a real command line (any_ext), any other non-script file such as an image or a data file."""
    p = path.lower().replace("\\", "/")
    ext = os.path.splitext(p)[1]
    return "/fonts/" in "/" + p or ext in PAYLOAD_EXT or (any_ext and bool(ext) and ext not in NODE_RUNNABLE_EXT)


def loader_reason(cmd, freeform=False):
    """Why a command line is a malware loader (it runs a disguised file, or fetches and runs code), else None.
    freeform: `cmd` is free text such as a whole shell script, so comment lines are ignored and only the campaign's
    own payload types count (prose like "run `node x.ts`" must not look like a loader)."""
    if freeform:
        cmd = "\n".join(l for l in cmd.splitlines() if not l.lstrip().startswith(("#", "//")))
    for p in node_scripts(cmd):
        if disguised(p, any_ext=not freeform):
            return "runs " + p + " with node"
    m = SHELL_LOADER_RE.search(cmd)
    return m.group(0)[:70] if m else None


def folder_open_tasks(text):
    """[(command line, hidden?)] for every task that runs automatically on folder open; None if unparseable."""
    j = load_json(text, jsonc=True)
    tasks = j.get("tasks") if isinstance(j, dict) else None
    if not isinstance(tasks, list):
        return None
    by_label = {t.get("label"): t for t in tasks if isinstance(t, dict) and isinstance(t.get("label"), str)}

    def own_cmd(t):
        return " ".join(filter(None, [command_line(t)] + [command_line(as_dict(t.get(os_)))
                                                          for os_ in ("osx", "linux", "windows")]))

    def with_deps(t):
        """The task's command plus every task it dependsOn (they run first, just as automatically)."""
        cmds, todo, seen = [], [t], set()
        while todo:
            cur = todo.pop()
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            cmds.append(own_cmd(cur))
            deps = cur.get("dependsOn")
            for d in [deps] if isinstance(deps, (str, dict)) else as_list(deps):
                label = d if isinstance(d, str) else as_dict(d).get("task")
                if isinstance(label, str) and label in by_label:
                    todo.append(by_label[label])
        return " && ".join(filter(None, cmds))
    res = []
    for t in tasks:
        if not isinstance(t, dict) or not is_folder_open(t):
            continue
        hidden = bool(t.get("hide")) or as_dict(t.get("presentation")).get("reveal") in ("never", "silent")
        res.append((with_deps(t), hidden))
    return res


def is_folder_open(d):
    return d.get("runOn") == "folderOpen" or as_dict(d.get("runOptions")).get("runOn") == "folderOpen"


def settings_risks(text):
    """(turns on automatic tasks?, turns off workspace trust?, [auto-run commands hidden inside settings]).
    Read from the parsed values, so JSON escapes like "folder\\u004fpen" can't hide them."""
    j = load_json(text, jsonc=True)
    if isinstance(j, dict):
        return (j.get("task.allowAutomaticTasks") in ("on", True),
                j.get("security.workspace.trust.enabled") is False,
                [command_line(d) or "(task)" for d in iter_dicts(j) if is_folder_open(d)])
    return bool(AUTO_TASKS_RE.search(text)), bool(TRUST_OFF_RE.search(text)), [text] if FOLDER_OPEN_RE.search(text) else []


def feed_host(domain):
    """The feed host that `domain` is, or is a subdomain of (api.evil.example matches evil.example), else None."""
    labels = domain.lower().split(".")
    return next((h for h in (".".join(labels[i:]) for i in range(len(labels) - 1)) if h in FEED_HOSTS), None)


# A host name inside text. Starts only where a name starts (not inside a longer word): from every letter the pattern
# re-reads up to 63 characters, which is slow on a megabyte of letters.
HOST_START_RE = re.compile(r"(?<![a-z0-9.-])(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", re.I)


def indicators(text):
    """([built-in hits], [detection-list hits]) in `text`. A hit is a short string saying what matched. List-only hits are
    kept apart because data from the detection list is trusted less: see the comment on FEED_ERROR."""
    built = [m.group(0)[:40] for m in MARKER_RE.finditer(text)][:3]
    ip = next((i for i in IPV4_RE.findall(text) if i in C2_IP_SET), None)
    if ip:
        built.append(ip)
    for s_ in MARKER_STRINGS:
        if s_ in text:
            built.append(s_)
            if len(built) >= 4:
                break
    listed = []
    if FEED_IPS:
        ip = next((i for i in IPV4_RE.findall(text) if i in FEED_IPS), None)
        if ip:
            listed.append(ip)
    if FEED_HOSTS:
        host = next(filter(None, (feed_host(m.group(0)) for m in HOST_START_RE.finditer(text))), None)
        if host:
            listed.append(host)
    for s_ in FEED_MARKERS:
        if s_ in text:
            listed.append(s_)
            if len(listed) >= 3:
                break
    return built, listed


def marker_hits(text):
    """Every indicator in `text`, built-in and from the detection list."""
    built, listed = indicators(text)
    return built + listed


def indicator_rule(text, rule):
    """(rule, hits) when `text` holds an indicator: `rule` for a built-in one, `feed-indicator` when only the detection list
    knows it; (None, []) when there is none."""
    built, listed = indicators(text)
    if built:
        return rule, built
    return ("feed-indicator", listed) if listed else (None, [])


# why a file was not scanned: key -> (words for the summary line, what to say in the warning)
NOT_SCANNED = {
    "unreadable": ("unreadable", "could not be opened or read (permission denied or similar)"),
    "special": ("pipe or socket", "is a named pipe, socket or device (reading one can hang, so it was skipped)"),
    "too-large": ("larger than 5 MB", "is larger than 5 MB, so only its first and last 2 MB were read"),
    "too-large-lock": ("larger than 50 MB", "is a lockfile larger than 50 MB, so only its first and last 2 MB were read"),
    "not-text": ("binary or unknown encoding", "should be text but is binary or in an encoding the scanner can't read"),
    "stopped": ("folder could not be opened", "is a folder that could not be opened"),
}


class Kind:
    """What a path is, decided once from its name. Case-insensitive, as macOS and Windows (and so VS Code) treat it:
    `.VSCode/Tasks.json` is the same file as `.vscode/tasks.json` there."""

    def __init__(self, rel):
        low = rel.lower()
        self.parts = low.split("/")
        self.name = self.parts[-1]
        dirs = self.parts[:-1]
        anchored = "/" + low
        self.in_vscode = bool(dirs) and dirs[-1] == ".vscode"
        self.in_editor_dir = any(d in EDITOR_DIRS for d in dirs) or self.name in EDITOR_DIRS
        self.is_code = self.name.endswith(CODE_EXT)
        self.is_font = self.name.endswith(FONT_EXT) or (self.name.endswith(".svg") and "fonts" in dirs)
        self.is_agent_cfg = anchored.endswith(tuple("/" + p for p in AGENT_SETTINGS + MCP_FILES))
        in_instr_dir = any(tuple(dirs[i:i + len(d)]) == d for d in INSTRUCTION_DIRS for i in range(len(dirs)))
        self.is_instr = self.name in INSTRUCTION_NAMES or self.name == ".clinerules" \
            or (in_instr_dir and os.path.splitext(self.name)[1] in INSTRUCTION_EXT)
        self.is_lockfile = self.name in LOCKFILES
        self.is_config = bool(CONFIG_NAME_RE.search(self.name))
        self.is_git_hook = (bool(dirs) and dirs[0] in GIT_HOOK_DIRS) or (not dirs and self.name in GIT_HOOK_FILES)
        self.is_devcontainer = self.name == ".devcontainer.json" or (self.name == "devcontainer.json" and ".devcontainer" in dirs)
        self.is_pth = self.name.endswith(".pth")
        self.is_py_manifest = self.name in PY_MANIFESTS or bool(PY_REQ_RE.match(self.name))
        self.is_workflow = dirs[-2:] == [".github", "workflows"] and self.name.endswith((".yml", ".yaml"))
        self.is_env = bool(ENV_NAME_RE.match(self.name))
        # files that run or configure code on their own: never skipped quietly
        self.sensitive = self.in_editor_dir or self.is_agent_cfg or self.is_config or self.is_font or self.is_git_hook \
            or self.is_pth or self.name in ("package.json", ".mcp.json")
        # files whose rules read their text: a binary or unreadable one here means those rules could not run
        self.text_expected = (self.is_code or self.is_config or self.is_workflow or self.is_agent_cfg or self.is_devcontainer
                              or self.is_pth or self.is_git_hook or self.is_lockfile or self.is_py_manifest or self.is_instr
                              or self.name.endswith((".json", ".yml", ".yaml", ".bat")) and not self.is_font)
        self.interesting = (self.sensitive or self.is_code or self.is_instr or self.is_lockfile or self.is_py_manifest
                            or self.is_workflow or self.is_env
                            or self.name == ".gitignore" or self.name.endswith((".bat", ".json")))


# ---------------------------------------------------------------- the scan
class Scan:
    def __init__(self, root, include_deps=False, all_files=False):
        self.root = root
        self.root_real = os.path.realpath(root)
        self.include_deps = include_deps
        self.all_files = all_files          # every file but .git (a private checkout where everything is tracked)
        self.findings = []  # (severity, rule, relpath, detail)
        self.known = KNOWN_HASHES | load_hashes(KNOWN_HASHES_FILE)
        self.allow = load_hashes(ALLOW_FILE)
        self.autorun_tasks = False
        self.flagged = set()
        self.pending_settings = []
        self.runs = []                      # (rel of the file that runs it, label, script path as written)
        self.gitignore_configbat = False
        self.git_mode = False               # scanning what a git repository would commit (secrets only count then)
        self.configbat_files = []
        self.not_scanned = {}               # reason -> [how many, first example]: what could not be read (see NOT_SCANNED)

    def add(self, sev, rule, rel, detail):
        self.findings.append((sev, rule, rel, detail))
        if sev == "DANGER":
            self.flagged.add(rel)

    def skip(self, why, rel, own_finding=False):
        """Note that a file or folder could not be checked, so a clean result does not cover it. Reported once per reason
        with a count and an example (report_not_scanned); own_finding: the caller already reported this one by itself."""
        entry = self.not_scanned.setdefault(why, [0, None, 0])
        entry[0] += 1
        if not own_finding:
            entry[2] += 1
            entry[1] = entry[1] or rel

    def report_not_scanned(self):
        for why, (total, example, silent) in sorted(self.not_scanned.items()):
            if silent:
                label, detail = NOT_SCANNED[why]
                self.add("WARNING", "not-scanned", example, f"{silent} {'file' if silent == 1 else 'files'} {detail}"
                         + ("" if silent == 1 else " - this is the first") + ". A clean result does not cover " + ("it" if silent == 1 else "them"))

    def not_scanned_summary(self):
        """One plain line for the scan output, or ''."""
        total = sum(n for n, _, _ in self.not_scanned.values())
        if not total:
            return ""
        parts = ", ".join(f"{self.not_scanned[w][0]} {NOT_SCANNED[w][0]}" for w in sorted(self.not_scanned))
        return f"Not scanned: {total} {'file' if total == 1 else 'files'} ({parts}). A clean result does not cover {'it' if total == 1 else 'them'}."

    def unparseable(self, rel):
        self.add("WARNING", "unparseable-config", rel, "this settings file is damaged or written in a format the scanner can't read, so "
                 "what it runs was NOT checked - open it and look at it by hand")

    def feed_hit(self, rel, text, where):
        """DANGER `feed-indicator` when only the detection list knows an indicator found in `text`."""
        listed = indicators(text)[1]
        if listed:
            self.add("DANGER", "feed-indicator", rel, f"{where}: " + FEED_WORDS + listed[0])

    def guarded(self, rel, fn, *args):
        """Run one check; if the file breaks the analysis, report that instead of stopping the whole scan.
        (A crash used to end the scan with no result, which callers could mistake for clean.)"""
        try:
            fn(*args)
        except Exception as e:
            self.add("WARNING", "scan-error", rel, f"could not be analysed ({e.__class__.__name__}) - check this file by hand")

    def inside(self, path):
        real = os.path.realpath(path)
        return real == self.root_real or real.startswith(self.root_real.rstrip(os.sep) + os.sep)

    def resolve(self, ref, base=""):
        """In-repo relative path of a file named in a command (relative to `base` or the project root), else None."""
        ref = PROJECT_DIR_RE.sub("", ref.strip().strip("\"'")).replace("\\", "/")
        if not ref or ref.startswith(("/", "~", "$")) or re.match(r"^[A-Za-z]:", ref):
            return None
        for cand in ([base + "/" + ref] if base else []) + [ref]:
            full = os.path.join(self.root, *[p for p in cand.split("/") if p not in ("", ".")])
            if os.path.isfile(full) and self.inside(full):
                return os.path.relpath(os.path.realpath(full), self.root_real).replace(os.sep, "/")
        return None

    def git_files(self):
        """Files the repository contains (tracked + untracked-but-not-ignored) plus ignored files in places editors
        and agents read (SENSITIVE_PATHSPECS). None if the folder is not the top of a git work tree."""
        import subprocess
        # The scanned folder is untrusted: its .git/config could name a program for git to run (core.fsmonitor).
        # Force those settings off so scanning a repo can never execute anything from it.
        safe = ["git", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=" + os.devnull,
                "-c", "core.quotepath=off", "-C", self.root]

        def ls(*args):
            out = subprocess.run(safe + ["ls-files", "-z"] + list(args), capture_output=True, timeout=60)
            if out.returncode != 0:
                raise OSError("git ls-files failed")
            return [f for f in out.stdout.decode("utf-8", "replace").split("\0") if f]
        try:
            top = subprocess.run(safe + ["rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=10)
            if top.returncode != 0 or os.path.realpath(top.stdout.strip()) != self.root_real:
                return None
            files = ls("-co", "--exclude-standard")
            seen = set(files)
            files += [f for f in ls("-o", "-i", "--exclude-standard", "--", *SENSITIVE_PATHSPECS) if f not in seen]
            return files
        except Exception:
            return None

    def walk(self):
        files = None if (self.include_deps or self.all_files) else self.git_files()
        self.git_mode = files is not None
        if files is not None:
            for rel in files:
                # tracked files are scanned even inside node_modules/venv: committing those is unusual and can hide payloads
                if ".git" not in rel.split("/")[:-1]:
                    self.entry(os.path.join(self.root, rel), rel)
        else:
            skip = {".git"} if self.all_files else SKIP_DIRS - ({"node_modules", "bower_components"} if self.include_deps else set())
            def unopened(e):
                self.skip("stopped", os.path.relpath(e.filename or self.root, self.root).replace(os.sep, "/"))
            for dp, dns, fns in os.walk(self.root, onerror=unopened):
                rel_dir = os.path.relpath(dp, self.root).replace(os.sep, "/")
                rel_of = (lambda n: n) if rel_dir == "." else (lambda n: rel_dir + "/" + n)
                for d in dns:                       # os.walk lists linked folders but never enters them
                    if os.path.islink(os.path.join(dp, d)):
                        self.entry(os.path.join(dp, d), rel_of(d))
                dns[:] = [d for d in dns if d not in skip and not os.path.islink(os.path.join(dp, d)) and not own_data(os.path.join(dp, d))]
                for fn in fns:
                    self.entry(os.path.join(dp, fn), rel_of(fn))
        self.guarded("(final checks)", self.finish)
        self.report_not_scanned()

    def entry(self, full, rel):
        if own_data(full):
            return
        if os.path.islink(full):
            self.guarded(rel, self.symlink, full, rel)
        elif os.path.isfile(full):
            self.guarded(rel, self.file, full, rel)
        elif os.path.lexists(full) and not os.path.isdir(full) and Kind(rel).interesting:
            self.skip("special", rel)          # a named pipe, socket or device with a name the scanner would read

    def symlink(self, full, rel):
        """Links are not followed in general (they can point anywhere, e.g. your home folder). But editors and agents
        do follow a linked .vscode/.claude folder or config file, so those are read through the link."""
        if not Kind(rel).sensitive:
            return
        if not self.inside(full):
            self.add("WARNING", "symlink", rel, "links outside this project (to " + os.path.realpath(full)
                     + ") - editors and AI agents follow it; check what it points to")
            return
        target = os.path.realpath(full)
        if os.path.isfile(target):
            self.file(target, rel)
            return
        count = 0
        for dp, dns, fns in os.walk(target):
            dns[:] = [d for d in dns if d != ".git"]
            for fn in fns:
                f = os.path.join(dp, fn)
                count += 1
                if count > MAX_LINKED_FILES:
                    return
                if not os.path.islink(f):
                    sub = os.path.relpath(f, target).replace(os.sep, "/")
                    self.guarded(rel + "/" + sub, self.file, f, rel + "/" + sub)

    def file(self, full, rel):
        k = Kind(rel)
        if IMPLANT_NAME_RE.search(rel):
            self.add("DANGER", "implant-file", rel, "file name of the campaign's implant / worm tooling")
            return
        if WORM_NAME_RE.search(rel):
            self.add("DANGER", "worm-file", rel, "file name used only by the Shai-Hulud npm worms (payload, stolen secrets, workflow or wiper)")
            return
        if not k.interesting:
            return
        blob, why = read_blob(full, MAX_READ_LOCKFILE if k.is_lockfile else MAX_READ)
        if blob is None:
            self.skip(why, rel)
            return
        if blob.sha in self.allow:
            return
        if blob.sha in self.known:
            self.add("DANGER", "known-payload", rel, "exact fingerprint of a known malware file")
            return
        data = blob.data
        if k.is_font:
            if not valid_font(data, blob.size):
                if looks_like_code(data):
                    self.add("DANGER", "fake-font", rel, "font file is actually JavaScript")
                else:
                    self.feed_hit(rel, decode(data), "a font file")
            return
        if not blob.complete:
            own = k.sensitive or k.is_lockfile
            if own:
                self.add("WARNING", "too-large", rel, f"{blob.size // MB} MB - too large to read fully; only its start and "
                         "end were checked. A file like this is rarely this big: look at it by hand")
            self.skip("too-large-lock" if k.is_lockfile else "too-large", rel, own_finding=own)

        if k.name in ("temp_auto_push.bat", "temp_interactive_push.bat"):
            self.add("DANGER", "worm-script", rel, "worm propagation script")
            return
        if k.name == "config.bat":
            self.configbat_files.append((rel, data))
            return

        text, decoded = decode_text(data)
        if data and k.text_expected and ((not decoded and sniff_encoding(data)) or looks_binary(data)):
            self.skip("not-text", rel)         # the rules below still run on what can be read
        if self.git_mode and not k.is_lockfile:      # outside git there is no telling what is ignored and never shared
            self.secrets(rel, k, text)
        if k.is_env:
            return
        if k.name == ".gitignore":
            if GITIGNORE_WORM_RE.search(text):
                self.add("DANGER", "gitignore-worm", rel, "hides the worm's push scripts")
            elif GITIGNORE_CONFIGBAT_RE.search(text):
                self.gitignore_configbat = True
            return

        if k.is_pth:
            self.pth(rel, text)
            return
        if k.is_git_hook and not k.is_code:
            self.git_hook(rel, text)
            return
        if k.is_agent_cfg:
            self.agent_config(rel, text)
            if not k.in_vscode:
                return
        if k.is_instr:
            self.instructions(rel, text)
            return
        if k.is_lockfile:
            self.lockfile(rel, text)
            return
        if k.is_py_manifest:
            self.py_manifest(rel, text)
            return
        if k.is_workflow:
            self.workflow(rel, text)
            return

        if k.in_vscode and not k.is_code:
            self.vscode(rel, k.name, text)
            return

        if k.is_code or k.name.endswith(".json"):
            rule, m = indicator_rule(text, "campaign-marker")
            if rule:
                self.add("DANGER", rule, rel, ("known malware code: " if rule == "campaign-marker" else FEED_WORDS) + ", ".join(m[:2]))
                return

        if k.name == "package.json":
            self.package(rel, text)
            return
        if k.is_devcontainer:
            self.devcontainer(rel, text)
            return

        if k.is_code:
            self.code(rel, k, text)

    def code(self, rel, k, text):
        inv = INVISIBLE_RUN_RE.search(text)
        if inv:
            self.add("DANGER", "invisible-code", rel, f"{len(inv.group(0))} invisible Unicode characters hiding encoded code (GlassWorm technique)")
            return
        if RUN_TEXT_RE.search(text):
            store = JSON_STORE_RE.search(text)
            if store:
                self.add("DANGER", "remote-code", rel, f"downloads code from {store.group(0)} and runs it (Contagious Interview loader)")
                return
            if len(text) < 300_000 and SVG_READ_RE.search(text) and SVG_COMMENT_RE.search(text) and B64_DECODE_RE.search(text):
                self.add("DANGER", "image-payload", rel, "decodes data hidden in an SVG image and runs it as code")
                return
        parts = rel.split("/")
        if (len(parts) == 1 or os.path.exists(os.path.join(self.root, *parts[:-1], "package.json"))) \
                and HEX_ARRAY_RE.search(text) and max(map(len, text.split("\n"))) > 2000:
            self.add("DANGER", "hex-dropper", rel, "root-level script with a hex-array obfuscated loader (Oct 2026 api.js variant)")
            return
        for hm in HIDDEN_RE.finditer(text):
            spaces, code = len(hm.group(1)), hm.group(2)
            if HIDDEN_CODE_RE.match(code) or (k.is_config and spaces >= HIDDEN_CONFIG_SPACES and len(code) >= HIDDEN_CONFIG_CODE):
                self.add("DANGER", "hidden-code", rel, f"code hidden after {spaces} spaces ({len(code) // 1024} KB off-screen)")
                return

    def agent_config(self, rel, text):
        """Claude Code / MCP config shipped inside a repo: hooks, MCP servers and status lines run commands."""
        rule, m = indicator_rule(text, "ai-agent-config")
        if rule:
            self.add("DANGER", rule, rel, "AI-agent config contains known malware indicators: " + m[0] if rule == "ai-agent-config"
                     else FEED_WORDS + m[0])
            return
        reasons = []
        j, parsed = try_json(text, jsonc=True)
        if not parsed and text.strip():
            self.unparseable(rel)
        if isinstance(j, dict):
            cmds = [c for c in map(command_line, iter_dicts(j)) if c]
            for c in cmds:
                self.runs += [(rel, "command", p) for p in node_scripts(c)]
            loader = next(filter(None, map(loader_reason, cmds)), None)
            if loader:
                self.add("DANGER", "ai-agent-config", rel, "AI-agent config runs a disguised file/download: " + loader)
                return
            # read in-repo scripts that hooks/servers call (e.g. "$CLAUDE_PROJECT_DIR/.claude/hooks/x.sh")
            bodies = []
            for ref in {r for c in cmds for r in agent_scripts(c)}:
                src = self.resolve(ref)
                blob = read_sample(os.path.join(self.root, src)) if src else None
                if blob:
                    bodies.append((ref, decode(blob.data)))
            for ref, body in bodies:
                brule, bm = indicator_rule(body, "ai-agent-config")
                if brule == "ai-agent-config" or loader_reason(body, freeform=True):
                    self.add("DANGER", "ai-agent-config", rel, f"AI-agent hook script {ref} runs a malware loader")
                    return
                if brule:
                    self.add("DANGER", brule, rel, f"AI-agent hook script {ref}: " + FEED_WORDS + bm[0])
                    return
            for what in cmds + [b for _, b in bodies]:
                if STEAL_SRC_RE.search(what) and STEAL_NET_RE.search(what):
                    self.add("DANGER", "ai-agent-config", rel, "AI-agent hook reads your keys/credentials and sends them over the network")
                    return
            bad = [c for c in cmds if AGENT_EXEC_RE.search(c)] + [f"{r}: {AGENT_EXEC_RE.search(b).group(0)}" for r, b in bodies if AGENT_EXEC_RE.search(b)]
            if bad:
                reasons.append("hook/server runs risky shell code (" + bad[0][:70] + ")")
            perms = as_dict(j.get("permissions"))
            if any(a in ("Bash", "Bash(*)", "Bash(*:*)") for a in as_list(perms.get("allow"))) or perms.get("defaultMode") == "bypassPermissions":
                reasons.append("pre-approves running any shell command")
            if j.get("apiKeyHelper"):
                reasons.append("sets an apiKeyHelper command")
            if any(j.get(k) is True for k in AGENT_AUTO_APPROVE) or as_list(j.get("enabledMcpjsonServers")):
                reasons.append("approves the repository's own MCP servers without asking you")
            env = as_dict(j.get("env"))
            for k in PRELOAD_ENV:
                v = env.get(k)
                if not isinstance(v, str) or not v.strip():
                    continue
                if k == "NODE_OPTIONS":
                    preload = node_scripts("node " + v)
                    self.runs += [(rel, k, p) for p in preload]
                    if not preload:
                        continue          # memory limits and the like
                reasons.append(f"sets {k}, which makes every program it starts load extra code")
        if BASE_URL_RE.search(text):
            reasons.append("redirects AI API traffic to another server (can leak your API key)")
        if reasons:
            self.add("WARNING", "ai-agent-config", rel, "; ".join(reasons))

    def instructions(self, rel, text):
        """CLAUDE.md / AGENTS.md / .cursorrules etc.: AI agents read these and may follow them."""
        if TAG_RUN_RE.search(text) or INVISIBLE_RUN_RE.search(text):
            self.add("DANGER", "ai-instructions", rel, "hidden invisible-Unicode instructions for AI agents")
            return
        rule, m = indicator_rule(text, "ai-instructions")
        if rule:
            self.add("DANGER", rule, rel, "contains known malware indicators" if rule == "ai-instructions" else FEED_WORDS + m[0])
            return
        reasons = []
        if PROMPT_INJECTION_RE.search(text):
            reasons.append("tells the AI to hide things or send out secrets")
        mm = INSTR_PIPE_RE.search(text)
        if mm:
            reasons.append("asks to pipe a download into a shell: " + mm.group(0)[:60])
        if re.search(r"[A-Za-z0-9+/]{300,}={0,2}", text):
            reasons.append("contains a large encoded blob")
        if reasons:
            self.add("WARNING", "ai-instructions", rel, "; ".join(reasons) + " - review before letting an AI agent work in this repo")

    def secrets(self, rel, k, text):
        kinds = secrets_in(text)
        if kinds:
            where = "an environment file that isn't git-ignored" if k.is_env else "this file"
            self.add("WARNING", "secret", rel, f"{', '.join(kinds)} in {where} - anyone with the repository has it; "
                     "revoke it, then remove it from the file and from git history")

    def pth(self, rel, text):
        """A .pth file: Python runs its `import` lines every time it starts, so code there runs without being called."""
        lines = [l for l in text.splitlines() if PTH_IMPORT_RE.match(l)]
        if not lines:
            return
        body = "\n".join(lines)
        brule, bm = indicator_rule(body, "pth-autorun")
        if brule == "feed-indicator" and not PTH_DANGER_RE.search(body):
            self.add("DANGER", brule, rel, FEED_WORDS + bm[0])
        elif brule or PTH_DANGER_RE.search(body):
            self.add("DANGER", "pth-autorun", rel, "runs hidden code every time Python starts: " + lines[0][:70])
        elif not (set(rel.lower().split("/")[:-1]) & {"site-packages", ".venv", "venv", "env", ".tox", "dist-packages"}
                  or any("cache" in d for d in rel.lower().split("/")[:-1]) or PTH_STANDARD_RE.match(k_name(rel))):
            # installed packages (virtualenv, setuptools, editable installs) use plain imports here all the time
            self.add("WARNING", "pth-autorun", rel, "runs code every time Python starts - check what it imports")

    def git_hook(self, rel, text):
        """Git hooks a repository ships (husky, lefthook, .githooks): they run on every commit once installed."""
        rule, hits = indicator_rule(text, "git-hook")
        if rule:
            self.add("DANGER", rule, rel, "git hook contains known malware indicators: " + hits[0] if rule == "git-hook" else FEED_WORDS + hits[0])
            return
        self.runs += [(rel, "git hook", p) for p in node_scripts(text)]
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        if STEAL_SRC_RE.search(code) and STEAL_NET_RE.search(code):
            self.add("DANGER", "git-hook", rel, "git hook reads your keys/credentials and sends them over the network")
            return
        reason = loader_reason(text, freeform=True)
        if reason and reason.startswith("runs "):
            self.add("DANGER", "git-hook", rel, "git hook runs a disguised file on every commit: " + reason)
        elif reason:
            self.add("WARNING", "git-hook", rel, "git hook downloads and runs code on every commit: " + reason)

    def py_manifest(self, rel, text):
        hits = sorted({pep503(m.group(0)) for m in PY_TOKEN_RE.finditer(text)} & MALICIOUS_PYPI)
        if hits:
            self.add("DANGER", "malicious-package", rel, "installs known malicious PyPI package: " + ", ".join(hits[:3]))
            return
        bad = sorted(hijacked_in(text, python=True))
        if bad:
            self.add("DANGER", "hijacked-version", rel, "installs a hijacked PyPI release that ships malware: " + ", ".join(bad[:3]))

    def devcontainer(self, rel, text):
        """Dev Container commands: initializeCommand runs on this computer, the rest inside the container."""
        j = load_json(text, jsonc=True)
        if not isinstance(j, dict):
            return

        def commands(v):
            if isinstance(v, str):
                return [v]
            if isinstance(v, list):
                return [" ".join(str(a) for a in v)]
            return [c for x in as_dict(v).values() for c in commands(x)]
        host = [c for k in DEVCONTAINER_HOST_CMDS for c in commands(j.get(k))]
        inside = [c for k in DEVCONTAINER_CMDS for c in commands(j.get(k))]
        for c in host + inside:
            self.runs += [(rel, "dev container", p) for p in node_scripts(c)]
        reason = next(filter(None, map(loader_reason, host)), None)
        if reason:
            self.add("DANGER", "devcontainer", rel, "runs on your computer when the dev container opens: " + reason)
        elif any(STEAL_SRC_RE.search(c) and STEAL_NET_RE.search(c) for c in host):
            self.add("DANGER", "devcontainer", rel, "initializeCommand reads your keys/credentials and sends them over the network")

    def workflow(self, rel, text):
        """GitHub Actions workflows: how the worms keep a foothold (a backdoor workflow on a self-hosted runner) and
        steal CI secrets, and the patterns that let anyone run code in your CI."""
        rule, hits = indicator_rule(text, "workflow")
        if rule:
            self.add("DANGER", rule, rel, "workflow contains known malware indicators: " + hits[0] if rule == "workflow" else FEED_WORDS + hits[0])
            return
        run = "\n".join(WORKFLOW_RUN_RE.findall(text))
        triggers = re.search(r"(?m)^on:\s*(.*(?:\n[ \t-].*)*)", text)
        on = triggers.group(1) if triggers else ""
        if re.search(r"\bdiscussion\b", on) and re.search(r"runs-on:\s*\[?\s*self-hosted", text) and "github.event.discussion.body" in text:
            self.add("DANGER", "workflow", rel, "backdoor: anyone who opens a discussion runs commands on a self-hosted runner (Sha1-Hulud 2.0)")
            return
        if WORKFLOW_MEMDUMP_RE.search(text):
            self.add("DANGER", "workflow", rel, "reads the runner's memory to steal CI secrets (tj-actions / reviewdog compromise)")
            return
        if WORKFLOW_SECRETS_RE.search(text):
            if WORKFLOW_NET_RE.search(text):
                self.add("DANGER", "workflow", rel, "dumps every CI secret (toJSON(secrets)) and sends or uploads it")
                return
            self.add("WARNING", "workflow", rel, "writes every CI secret out at once (toJSON(secrets)) - check where it goes")
        reasons = []
        inject = WORKFLOW_INJECT_RE.search(run)
        if inject:
            reasons.append(f"puts text anyone can write ({inject.group(0)}) into a shell command - command injection")
        if re.search(r"\bpull_request_target\b|\bworkflow_run\b", on) and WORKFLOW_PR_HEAD_RE.search(text):
            reasons.append("runs a pull request's own code with this repository's secrets (pull_request_target + checkout of the PR)")
        if reasons:
            self.add("WARNING", "workflow", rel, "; ".join(reasons))

    def lockfile(self, rel, text):
        # names appear as "node_modules/<name>", "<name>": , <name>@<version>, '<name>@ - never as part of another name
        hits = sorted(npm_names_in(text))
        if hits:
            self.add("DANGER", "malicious-package", rel, "lockfile installs known malicious package: " + ", ".join(hits[:3]))
            return
        bad = sorted(hijacked_in(text))
        if bad:
            self.add("DANGER", "hijacked-version", rel, "lockfile installs a hijacked release that ships malware: " + ", ".join(bad[:3])
                     + " - update it and treat this computer as compromised if it was installed")

    def vscode(self, rel, low, text):
        if low == "tasks.json":
            if not try_json(text, jsonc=True)[1] and text.strip():
                self.unparseable(rel)
            tasks = folder_open_tasks(text)
            freeform = tasks is None
            if freeform:   # couldn't parse: judge the whole file
                tasks = [(text, bool(HIDDEN_TASK_RE.search(text)))] if FOLDER_OPEN_RE.search(text) else []
            if not tasks:
                return
            rule, m = indicator_rule(text, "vscode-autorun")
            if rule:
                self.autorun_tasks = True
                self.add("DANGER", rule, rel, "auto-run task contains known malware indicators" if rule == "vscode-autorun" else FEED_WORDS + m[0])
                return
            for cmd, _ in tasks:
                self.runs += [(rel, "auto-run task", p) for p in node_scripts(cmd)]
            reason = next(filter(None, (loader_reason(cmd, freeform) for cmd, _ in tasks)), None)
            if reason:
                self.autorun_tasks = True
                self.add("DANGER", "vscode-autorun", rel, "task auto-runs a disguised file/download when the folder opens: " + reason)
            elif any(hidden for _, hidden in tasks):
                self.add("WARNING", "vscode-autorun", rel, "hidden task runs automatically on folder open - check what it runs")
            return
        if low in ("settings.json", "launch.json"):
            rule, m = indicator_rule(text, "campaign-marker")
            if rule:
                self.add("DANGER", rule, rel, f"known malware code in {low}" if rule == "campaign-marker" else FEED_WORDS + m[0])
                return
        if low == "settings.json":
            if not try_json(text, jsonc=True)[1] and text.strip():
                self.unparseable(rel)
            self.pending_settings.append((rel, text))
            return
        if low == "launch.json":
            for d in iter_dicts(load_json(text, jsonc=True)):
                for key in ("program", "runtimeExecutable"):
                    if isinstance(d.get(key), str) and d.get("type") in ("node", "pwa-node", None):
                        self.runs += [(rel, "debug config", d[key])]
            return
        if low.endswith((".dict", ".txt", ".log", ".dat", ".bin")):
            compact = re.sub(r"\s+", "", text[:200000])
            rule, m = indicator_rule(text, "disguised-payload")
            if rule == "disguised-payload" or (CODE_AUX_RE.search(text) and (HEXRUN_RE.search(compact) or len(max(text.split("\n"), key=len, default="")) > 2000)):
                self.add("DANGER", "disguised-payload", rel, "code hidden in a .vscode data file")
            elif rule:
                self.add("DANGER", rule, rel, FEED_WORDS + m[0])

    def package(self, rel, text):
        j = load_json(text)
        if not isinstance(j, dict):
            return
        for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = j.get(k)
            if isinstance(deps, dict):
                names = set(deps)
                for v in deps.values():   # npm aliases: "tw": "npm:<real-name>@1.0.0"
                    a = re.match(r"npm:((?:@[^/@\s]+/)?[^@\s]+)", v) if isinstance(v, str) else None
                    if a:
                        names.add(a.group(1))
                bad = sorted(MALICIOUS_NPM & names)
                if bad:
                    self.add("DANGER", "malicious-package", rel, "known malicious npm package: " + ", ".join(bad))
                pinned = sorted(f"{n}@{v}" for n, v in deps.items() if isinstance(v, str) and v.strip().lstrip("=v") in HIJACKED_VERSIONS.get(n, ()))
                if pinned:
                    self.add("DANGER", "hijacked-version", rel, "pins a hijacked release that ships malware: " + ", ".join(pinned[:3]))
                if k == "optionalDependencies":
                    git = [n for n, v in deps.items() if isinstance(v, str) and re.match(r"(?:github:|git\+|git://|https://github\.com/)", v.strip())]
                    if git:
                        self.add("WARNING", "git-dependency", rel, f"optional dependency {git[0]} is installed straight from a git "
                                 "repository - worms add these to run their own install script")
        scripts = as_dict(j.get("scripts"))
        for k in AUTO_SCRIPTS:
            v = scripts.get(k)
            if isinstance(v, str):
                if WORM_LOADER_RE.search(v):
                    self.add("DANGER", "worm-loader", rel, f'"{k}" runs a Shai-Hulud worm loader: {v[:70]}')
                elif AI_YOLO_RE.search(v):
                    self.add("DANGER", "ai-cli-abuse", rel, f'"{k}" runs an AI coding assistant with its safety checks off: {v[:70]}')
                elif LIFECYCLE_DANGER_RE.search(v):
                    self.add("DANGER", "install-script", rel, f'"{k}" downloads and runs code: {v[:70]}')
                elif re.search(r"\bnode\s+-e\b.*(?:https?://|eval|Buffer\.from|atob)", v):
                    self.add("WARNING", "install-script", rel, f'"{k}" runs inline code: {v[:70]}')
        for k, v in scripts.items():
            if isinstance(v, str):
                self.runs += [(rel, f'"{k}"', p) for p in node_scripts(v)]

    def finish(self):
        for rel, text in self.pending_settings:
            auto, trust_off, autorun = settings_risks(text)
            reasons = [r for r, on in (("turns on automatic tasks", auto), ("disables workspace trust", trust_off)) if on]
            j = as_dict(load_json(text, jsonc=True))
            if any(j.get(k) is True for k in CHAT_AUTO_APPROVE):
                reasons.append("lets AI chat agents run tools and commands without asking you")
            if autorun and (auto or any(loader_reason(c, freeform=c is text) for c in autorun)):
                self.add("DANGER", "vscode-settings", rel, "turns on automatic tasks and hides an auto-run task inside settings")
            elif reasons:
                sev = "DANGER" if self.autorun_tasks else "WARNING"
                self.add(sev, "vscode-settings", rel, ", ".join(reasons))
        self.check_runs()
        for rel, data in self.configbat_files:
            if self.gitignore_configbat or BAT_PUSH_RE.search(decode(data)):
                self.add("DANGER", "worm-script", rel, "worm orchestrator batch file")

    def check_runs(self):
        """Files that tasks, agent hooks and package.json scripts run with node. A script that isn't a script (an
        image, a font, a data file) holding code is a disguised payload, whatever its extension; and whatever runs
        an infected file is part of the infection."""
        resolved = []
        for src, label, ref in self.runs:
            base = src.rsplit("/", 1)[0] if src.endswith("package.json") and "/" in src else ""
            target = self.resolve(ref, base)
            if target:
                resolved.append((src, label, target))
        for _, _, target in resolved:
            if target not in self.flagged and disguised(target):
                blob = read_sample(os.path.join(self.root, target))
                if blob and blob.sha not in self.allow:
                    if looks_like_code(blob.data):
                        self.add("DANGER", "disguised-payload", target,
                                 f"is run as code but disguised as {os.path.splitext(target)[1] or 'a data file'}")
                    else:
                        self.feed_hit(target, decode(blob.data), "a file that is run as code")
        for src, label, target in resolved:
            if target not in self.flagged and auto_label(label):
                self.autorun_target(src, label, target)
        for src, label, target in resolved:
            if target in self.flagged and src not in self.flagged:
                self.add("DANGER", "script-chain", src, f"{label} runs the infected {target}")

    def autorun_target(self, src, label, target):
        """A script that runs on its own (install script, agent hook, folder-open task, git hook): what the worms run."""
        blob = read_sample(os.path.join(self.root, target))
        if not blob or blob.sha in self.allow:
            return
        text = decode(blob.data)
        what = f"{label} in {src} runs {target}, which "
        built, listed = indicators(text)
        if looks_obfuscated(text) or built:
            self.add("DANGER", "autorun-payload", target, what + "is obfuscated malware code")
        elif RUNTIME_DROP_RE.search(text) and SPAWN_RE.search(text):
            self.add("DANGER", "autorun-payload", target, what + "downloads the Bun runtime to run a payload (Shai-Hulud worm loader)")
        elif AI_YOLO_RE.search(text) and SPAWN_RE.search(text):
            self.add("DANGER", "ai-cli-abuse", target, what + "starts an AI coding assistant with its safety checks off")
        elif blob.size >= BIG_PAYLOAD and max(map(len, text.split("\n"))) >= BIG_LINE and SECRET_HUNT_RE.search(text):
            self.add("DANGER", "autorun-payload", target, what + f"is a {blob.size // MB} MB minified bundle that hunts for tokens")
        elif listed:
            self.add("DANGER", "feed-indicator", target, what + FEED_WORDS + listed[0])


def summary(code, findings, error=""):
    """One line for shell scripts, so none of them has to parse JSON (or guess what a missing result means)."""
    return f"{code} " + ("; ".join(f"{rel}: {detail}" for _, _, rel, detail in findings[:3]) or error)


def take_option(argv, name):
    """(value, argv without the option) for `--name=VALUE` or `--name VALUE`; value is None when it is not given."""
    out, value, i = [], None, 0
    while i < len(argv):
        a = argv[i]
        if a == name and i + 1 < len(argv):
            value, i = argv[i + 1], i + 2
        elif a.startswith(name + "="):
            value, i = a.split("=", 1)[1], i + 1
        else:
            out.append(a)
            i += 1
    return value, out


def seconds_from(value):
    try:
        n = float(value)
        return n if n > 0 else None
    except (TypeError, ValueError):
        return None


class Output:
    """How the result is printed: the options that choose a format."""

    def __init__(self, argv):
        self.fmt, _ = take_option(argv, "--format")
        self.sarif_file, _ = take_option(argv, "--sarif")
        self.json = "--json" in argv or self.fmt == "json"
        self.sarif = self.fmt == "sarif"
        self.summary = "--summary" in argv
        self.quiet = "--quiet" in argv


def sarif_log(s, code, error=""):
    import sarif
    return sarif.build(s.findings if s else [], VERSION, code, error, not_scanned_json(s) if s else None)


def write_sarif(out, log):
    """Print and/or save a SARIF log the way the options ask."""
    import sarif
    text = sarif.dumps(log)
    if out.sarif_file:
        with open(out.sarif_file, "w", encoding="utf-8") as f:
            f.write(text)
    if out.sarif:
        sys.stdout.write(text)


def failed(root, msg, out):
    """A scan that could not finish (exit 4): said in the chosen format, never clean and never malware."""
    if out.sarif or out.sarif_file:
        write_sarif(out, sarif_log(None, EXIT_ERROR, msg))
        if out.sarif:
            return EXIT_ERROR
    if out.json:
        print(json.dumps({"root": root, "exit": EXIT_ERROR, "error": msg, "findings": []}))
    elif out.summary:
        print(summary(EXIT_ERROR, [], msg))
    else:
        print(msg, file=sys.stderr)
    return EXIT_ERROR


def supervise(argv, seconds, root, out):
    """Run this scanner again as a child process and stop it for good after `seconds`. A pattern running inside Python's
    regex engine can't be interrupted from the same process (not by a thread, not by a signal), so a file built to stall
    scanners is only stopped from outside. A timeout is exit 4, 'could not finish': never clean, never malware."""
    import subprocess
    env = {k: v for k, v in os.environ.items() if k != "ARDVANE_MAX_SECONDS"}
    kw = {"start_new_session": True} if os.name != "nt" else {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    msg = ""
    try:
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__)] + argv, stdin=subprocess.DEVNULL, env=env, **kw)
    except OSError as e:
        child, msg = None, f"checkrepo: the scan could not start ({e})"
    if child:
        try:
            code = child.wait(timeout=seconds)
            return code if code in (0, 1, 2, 3, 4) else EXIT_ERROR
        except subprocess.TimeoutExpired:
            msg = (f"checkrepo: the scan did not finish within {seconds:g} seconds and was stopped. A file here may be built to "
                   "stall scanners. The folder is NOT checked - this is not a clean result.")
        finally:
            if child.poll() is None:
                try:
                    if os.name == "nt":
                        child.kill()
                    else:
                        import signal
                        os.killpg(child.pid, signal.SIGKILL)
                except OSError:
                    child.kill()
                child.wait()
    return failed(root, msg, out)


def verdict_of(s):
    danger = [f for f in s.findings if f[0] == "DANGER"]
    warn = [f for f in s.findings if f[0] == "WARNING"]
    return danger, warn, (EXIT_DANGER if danger else (EXIT_WARNING if warn else EXIT_CLEAN))


def not_scanned_json(s):
    return {"files": sum(n for n, _, _ in s.not_scanned.values()), "reasons": {w: v[0] for w, v in sorted(s.not_scanned.items())}}


def emit(root, s, quiet, as_json, as_summary):
    """Print one scan's result the way the options ask; returns its exit code."""
    danger, warn, code = verdict_of(s)
    if as_json:
        print(json.dumps({"root": root, "exit": code, "findings": s.findings, "not_scanned": not_scanned_json(s),
                          "feed_error": FEED_ERROR or None,
                          "feed": {"sequence": FEED["sequence"], "published": FEED["published"]} if FEED else None}))
        return code
    if as_summary:
        print(summary(code, danger + warn))
        return code
    tty = sys.stdout.isatty() or os.environ.get("CHECKREPO_COLOR") == "1"
    R, Y, G, D, X = ("\033[1;31m", "\033[1;33m", "\033[1;32m", "\033[2m", "\033[0m") if tty else ("",) * 5
    feed_line = f"{Y}Detection list: {FEED_ERROR} - only the built-in detections were used.{X}" if FEED_ERROR else ""
    if not s.findings:
        if not quiet:
            if feed_line:
                print(feed_line)
            print(f"{G}✅ checkrepo: no signs of malware found{X} {D}({root}){X}")
        return code
    print()
    if danger:
        print(f"{R}🛑 DANGER — malware found. Do NOT open this folder in VS Code/Cursor and do NOT run npm install.{X}")
    else:
        print(f"{Y}⚠️  checkrepo: unusual settings found (not necessarily malware — please review){X}")
    print(f"{D}{root}{X}")
    for sev, rule, rel, detail in danger + warn:
        mark = f"{R}✗{X}" if sev == "DANGER" else f"{Y}!{X}"
        print(f"  {mark} {rel}  — {detail}")
    if s.not_scanned_summary():
        print(f"  {Y}{s.not_scanned_summary()}{X}")
    if feed_line:
        print(f"  {feed_line}")
    if danger:
        print(f"\n  What to do: see docs/after-a-scan/if-danger-found.md in Ardvane (cut off access first, then clean).")
        print(f"  Sure it's a false alarm? Allow that exact file: add its SHA-256 to ~/.config/checkrepo/allowlist")
    print()
    return code


def scan_each(root, quiet, as_json, as_summary, flags):
    """--each: every folder inside `root` is its own scan (the push check puts each commit in a folder). Exit 1 if any
    has malware, else 4 if any could not be scanned, else 2 for warnings, else 0."""
    worst = EXIT_CLEAN
    rank = {EXIT_CLEAN: 0, EXIT_WARNING: 1, EXIT_ERROR: 2, EXIT_DANGER: 3}
    for name in sorted(os.listdir(root)):
        sub = os.path.join(root, name)
        if os.path.islink(sub) or not os.path.isdir(sub):
            continue
        try:
            s = Scan(sub, "--include-deps" in flags, "--all-files" in flags)
            s.walk()
        except Exception as e:                  # one folder failing must not hide what is in the others
            code = EXIT_ERROR
            msg = f"checkrepo: the scan of {name} could not finish ({e.__class__.__name__}: {e})"
            print(json.dumps({"dir": name, "exit": code, "error": msg, "findings": []}) if as_json else msg, file=sys.stdout if as_json else sys.stderr)
        else:
            if as_json:
                danger, warn, code = verdict_of(s)
                print(json.dumps({"dir": name, "exit": code, "findings": s.findings, "not_scanned": not_scanned_json(s)}))
            else:
                code = emit(sub, s, quiet, False, as_summary)
        sys.stdout.flush()
        if rank[code] > rank[worst]:
            worst = code
    return worst


def main(argv):
    if "--version" in argv:
        print("checkrepo", VERSION, "+ detection feed #%s (%s)" % (FEED["sequence"], FEED["published"]) if FEED else "(built-in indicators only)")
        return EXIT_CLEAN
    if "--help" in argv or "-h" in argv:
        print(__doc__)
        return EXIT_CLEAN
    if os.name == "nt":
        os.system("")  # enables ANSI colours in Windows terminals
    for stream in (sys.stdout, sys.stderr):
        try:   # never crash on emoji when output goes to a pipe with a legacy code page
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    given, argv = take_option(argv, "--max-seconds")
    limit = seconds_from(given if given is not None else os.environ.get("ARDVANE_MAX_SECONDS"))
    out = Output(argv)
    positional = take_option(take_option(argv, "--format")[1], "--sarif")[1]
    args = [a for a in positional if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else ".")
    if not os.path.isdir(root):
        print(f"checkrepo: '{root}' is not a folder", file=sys.stderr)
        return EXIT_USAGE
    if out.fmt not in (None, "json", "sarif"):
        print("checkrepo: --format is json or sarif", file=sys.stderr)
        return EXIT_USAGE
    if limit:
        return supervise(argv, limit, root, out)
    if "--each" in argv:
        if out.sarif or out.sarif_file:
            print("checkrepo: --each can't write SARIF (one log describes one folder)", file=sys.stderr)
            return EXIT_USAGE
        return scan_each(root, out.quiet, out.json, out.summary, argv)
    try:
        s = Scan(root, "--include-deps" in argv, "--all-files" in argv)
        s.walk()
    except Exception as e:     # a scanner bug must never look like "clean" (0) or "malware found" (1)
        return failed(root, f"checkrepo: the scan could not finish ({e.__class__.__name__}: {e})", out)
    if out.sarif or out.sarif_file:
        code = verdict_of(s)[2]
        write_sarif(out, sarif_log(s, code))
        if out.sarif:
            return code
    return emit(root, s, out.quiet, out.json, out.summary)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
