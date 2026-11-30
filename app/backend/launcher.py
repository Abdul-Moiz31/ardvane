"""The app icon that opens the dashboard: ~/Applications on macOS, the Start menu on Windows, the menu on Linux.

The icon is created on this computer (not downloaded), so it carries no quarantine flag and needs no code signing.
"""
import os
import plistlib
import shlex
import shutil

from .config import APP_DIR, APP_ID, APP_NAME, HOME, INSTALLED, IS_MAC, IS_WIN, KIT, UI, VERSION
from .system import python_exe, run

ENTRY = os.path.join(APP_DIR, "dashboard.py")


def installed_command():
    """Path of the `ardvane` command when Ardvane was installed with pipx / Homebrew (a stable path across upgrades)."""
    return shutil.which("ardvane") if INSTALLED else None


def path():
    if IS_MAC:
        return os.path.join(HOME, "Applications", APP_NAME + ".app")
    if IS_WIN:
        return os.path.join(os.environ.get("APPDATA", HOME), "Microsoft", "Windows", "Start Menu", "Programs", APP_NAME + ".lnk")
    return os.path.join(HOME, ".local", "share", "applications", APP_ID + ".desktop")


def installed():
    return os.path.exists(path())


def _mac():
    bundle = path()
    macos, resources = os.path.join(bundle, "Contents", "MacOS"), os.path.join(bundle, "Contents", "Resources")
    os.makedirs(macos, exist_ok=True)
    os.makedirs(resources, exist_ok=True)
    # An app whose program is a script has no chip type, so on Apple Silicon macOS may start it under Rosetta (Intel),
    # and everything it starts inherits that: git then fails to load Apple's arm64-only command line tools ("xcrun:
    # need 'x86_64'"). Info.plist below asks for native execution, and the script re-starts itself natively too.
    native = ('if [ "$(uname -m)" = x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then\n'
              '  exec /usr/bin/arch -arm64 /bin/sh "$0" "$@"\n'
              'fi\n')
    command = installed_command()
    if command:      # installed: the `ardvane` command finds its own Python
        script = f"#!/bin/sh\n# Opens the {APP_NAME} dashboard\n{native}{shlex.quote(command)} >/dev/null 2>&1 &\n"
    else:            # a clone: try the Python that created the icon first, then the usual places
        candidates = " ".join(shlex.quote(c) for c in [python_exe(), "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"])
        script = (f"#!/bin/sh\n# Opens the {APP_NAME} dashboard\n{native}"
                  f"for p in {candidates}; do\n"
                  f"  if [ -x \"$p\" ]; then ARDVANE_KIT={shlex.quote(KIT)} \"$p\" {shlex.quote(ENTRY)} >/dev/null 2>&1 & exit 0; fi\n"
                  "done\n"
                  "osascript -e 'display alert \"Python 3 was not found\" message \"Install it with: brew install python\"'\n")
    exe = os.path.join(macos, APP_ID)
    with open(exe, "w", encoding="utf-8") as f:
        f.write(script)
    os.chmod(exe, 0o755)
    icon_ok = run(["sips", "-s", "format", "icns", os.path.join(UI, "icon.png"), "--out",
                   os.path.join(resources, "AppIcon.icns")], timeout=60)[0] == 0
    info = {"CFBundleName": APP_NAME, "CFBundleDisplayName": APP_NAME, "CFBundleIdentifier": "dev.ardvane.dashboard",
            "CFBundleExecutable": APP_ID, "CFBundlePackageType": "APPL", "CFBundleShortVersionString": VERSION,
            "LSUIElement": True, "LSMinimumSystemVersion": "10.13",
            "LSRequiresNativeExecution": True, "LSArchitecturePriority": ["arm64", "x86_64"]}   # never under Rosetta
    if icon_ok:
        info["CFBundleIconFile"] = "AppIcon"
    with open(os.path.join(bundle, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump(info, f)
    _daily_helper(bundle)
    run(["codesign", "--force", "--sign", "-", bundle], timeout=60)      # a stable identity for macOS privacy settings
    run(["touch", bundle], timeout=10)          # make Finder pick up the icon
    return 0, f"Added {APP_NAME} to your Applications folder. Open it from Launchpad, or press ⌘ Space and type {APP_NAME}."


DAILY_HELPER = "Ardvane Daily Check.app"


def daily_helper_path():
    return os.path.join(path(), "Contents", "Helpers", DAILY_HELPER)


def _daily_helper(bundle):
    """A small app that runs the daily check, so macOS can ask once whether *it* may read Documents, Desktop and
    Downloads. It has to be a compiled program: a shell script is attributed to /bin/sh, which macOS never asks about
    (it just denies). osacompile, part of macOS, makes one; it runs the check and waits for it, without a Dock icon."""
    helper = os.path.join(bundle, "Contents", "Helpers", DAILY_HELPER)
    shutil.rmtree(helper, ignore_errors=True)
    os.makedirs(os.path.dirname(helper), exist_ok=True)
    # Output is appended to ~/.checkrepo/launchd.log (private to this user; emptied first when over 1 MB), so a failed run
    # leaves a trace. The paths are quoted for the shell with AppleScript's "quoted form of". The applet always exits 0:
    # a finding is reported by the check itself, and a non-zero exit would only pop up an error dialog.
    script = "\n".join([
        'set d to (POSIX path of (path to home folder)) & ".checkrepo"',
        'set lg to quoted form of (d & "/launchd.log")',
        'set sc to quoted form of (d & "/daily-check.sh")',
        'do shell script "umask 077; mkdir -p " & quoted form of d & "; "'
        ' & "if [ -f " & lg & " ] && [ \\"$(wc -c < " & lg & ")\\" -gt 1048576 ]; then : > " & lg & "; fi; "'
        ' & "/bin/bash " & sc & " >> " & lg & " 2>&1; chmod 600 " & lg & " 2>/dev/null; exit 0"',
    ])
    if run(["osacompile", "-o", helper, "-e", script], timeout=60)[0] != 0:
        return False
    info_path = os.path.join(helper, "Contents", "Info.plist")
    with open(info_path, "rb") as f:
        info = plistlib.load(f)
    info.update({"CFBundleIdentifier": "dev.ardvane.daily-check", "CFBundleName": "Ardvane Daily Check",
                 "CFBundleDisplayName": "Ardvane Daily Check", "LSUIElement": True})
    with open(info_path, "wb") as f:
        plistlib.dump(info, f)
    if os.path.isfile(os.path.join(resources_of(bundle), "AppIcon.icns")):
        shutil.copy2(os.path.join(resources_of(bundle), "AppIcon.icns"), os.path.join(helper, "Contents", "Resources", "applet.icns"))
    run(["codesign", "--force", "--sign", "-", helper], timeout=60)
    return True


def resources_of(bundle):
    return os.path.join(bundle, "Contents", "Resources")


def _windows():
    py = python_exe()
    pyw = os.path.join(os.path.dirname(py), "pythonw.exe")             # no console window
    ps = ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:LNK); $s.TargetPath = $env:EXE; "
          "$s.Arguments = $env:ARGS; $s.WorkingDirectory = $env:KITDIR; "
          "if (Test-Path $env:ICO) { $s.IconLocation = $env:ICO }; $s.Description = $env:DESC; $s.Save()")
    args = "-m ardvane" if INSTALLED else '"' + ENTRY + '"'          # installed: run the package with the same Python
    env = dict(os.environ, LNK=path(), EXE=pyw if os.path.isfile(pyw) else py, ARGS=args, KITDIR=KIT,
               ICO=os.path.join(UI, "icon.ico"), DESC=f"Open the {APP_NAME} dashboard")
    code, out = run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=60, env=env)
    return (0, f"Added {APP_NAME} to your Start menu.") if code == 0 else (code, out)


def _linux():
    quote = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    os.makedirs(os.path.dirname(path()), exist_ok=True)
    with open(path(), "w", encoding="utf-8") as f:
        f.write(f"[Desktop Entry]\nType=Application\nName={APP_NAME}\nComment=Malware protection dashboard\n"
                f"Exec={' '.join(quote(c) for c in ([installed_command()] if installed_command() else [python_exe(), ENTRY]))}\nIcon={os.path.join(UI, 'icon.png')}\nTerminal=false\n"
                "Categories=Utility;Security;\n")
    return 0, f"Added {APP_NAME} to your applications menu."


def install():
    return _mac() if IS_MAC else _windows() if IS_WIN else _linux()


def remove():
    target = path()
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    elif os.path.exists(target):
        os.remove(target)
    return 0, f"Removed the {APP_NAME} icon."
