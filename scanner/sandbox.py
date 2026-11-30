#!/usr/bin/env python3
"""sandbox — open a coding test or an unknown repository inside a throwaway container, not on your computer.

Part of Ardvane (MIT License). Python 3.8+, no dependencies. Needs Docker or Podman.

  sandbox.py TARGET [--image IMAGE] [--no-network] [--no-start] [--force] [--dry-run]

TARGET is owner/name (or a github.com link), or a folder on this computer.

What happens:
  1. The repository is scanned first, read-only: a GitHub repository on every branch without cloning it, a folder with
     the usual folder scan. If malware is found, nothing is opened (--force overrides, for people who study malware).
  2. A container starts with no folder of yours mounted, no environment variables of yours, no Docker socket, all Linux
     capabilities dropped (except the two that let it take ownership of a copied folder), no new privileges, and limited memory, CPU and processes.
  3. The code goes in: a GitHub repository is cloned INSIDE the container (hooks off, shallow, no submodules); a folder
     is copied in. You get a shell in it. Run the test there.
  4. When you leave the shell, the container and everything in it is deleted.

If Docker (or Podman) is installed but not running, it is started for you and waited for (--no-start to not do that).
If neither is installed, it says where to get one. The first run downloads the image once (about 1.6 GB for the default, pinned to an exact version).

--no-network cuts the container off from the network (folders only: a clone needs it). Without it, `npm install` works.

What this protects: your files, keys, browser, ~/.ssh and the rest of your computer from anything the code runs.
What it does not: a determined exploit of the container runtime itself (rare, and why you should keep it updated), and
anything you copy out of the container yourself, or secrets you type into it. Don't log in to anything in there.
Exit code: 0 done, 1 refused because malware was found, 3 not possible (no runtime, bad input).
"""
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kitlib import log_change, safe_output  # noqa: E402
import github_check as gc  # noqa: E402

# git, Node, Python and a compiler: what take-home tests usually need. Pinned by digest (the multi-architecture index of the
# official image, checked 26 Nov 2026): the tag moves, the digest does not, so nobody can swap what runs in your sandbox. The
# price is that it stays as it was until Ardvane's next release moves the pin (the tag is kept in front of it for reading).
DEFAULT_IMAGE = "node:22-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e"
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,80}(?::[A-Za-z0-9._-]{1,60})?(?:@sha256:[a-f0-9]{64})?$")
LIMITS = ["--memory", "4g", "--cpus", "2", "--pids-limit", "512"]
# CHOWN and DAC_READ_SEARCH only, to take ownership of a copied folder: copied files keep your user id, and a folder that is
# private to you (mode 700) can't even be listed by the container's root without the second one. Nothing of yours is inside.
LOCKDOWN = ["--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH", "--security-opt", "no-new-privileges", "--init"]
WORKDIR = "/work"
CLONE = 'git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules -- "$1" repo'


def runtime():
    """('docker' | 'podman' | None, ready?, message). Ready means the engine answers, not just that the program exists."""
    for exe in ("docker", "podman"):
        path = shutil.which(exe)
        if not path:
            continue
        try:
            r = subprocess.run([path, "info"], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return exe, False, f"{exe} is installed but did not answer"
        if r.returncode == 0:
            return exe, True, ""
        return exe, False, f"{exe} is installed but not running: start it (Docker Desktop, OrbStack or Colima), then try again"
    return None, False, INSTALL_HELP


INSTALL_LINKS = [("Docker Desktop", "https://www.docker.com/products/docker-desktop/"), ("Podman", "https://podman.io/docs/installation")]
INSTALL_HELP = ("needs Docker or Podman, and found neither. Install one (" + " or ".join(f"{n}: {u}" for n, u in INSTALL_LINKS) +
                "), then run this again: Ardvane starts it for you from then on")


def start_command(exe, system=None, exists=os.path.exists):
    """The command that starts the container engine on this computer, or None when it can't be started from here.
    macOS: Docker Desktop or OrbStack (whichever is installed), Colima, or the Podman machine. Windows: Docker Desktop.
    Linux: engines are services started with systemctl, which needs admin rights: not done for you."""
    system = system or sys.platform
    if exe == "podman":
        return ["podman", "machine", "start"] if system in ("darwin", "win32") else None
    if system == "darwin":
        for app in ("Docker", "OrbStack"):
            if exists(f"/Applications/{app}.app") or exists(os.path.expanduser(f"~/Applications/{app}.app")):
                return ["open", "-a", app]
        return ["colima", "start"] if shutil.which("colima") else None
    if system == "win32":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("LOCALAPPDATA", "")):
            path = os.path.join(base, "Docker", "Docker", "Docker Desktop.exe") if base else ""
            if path and exists(path):
                return [path]
    return None


def start_engine(exe, wait=240, emit=print):
    """Start the engine and wait until it answers. Returns (ready, message)."""
    cmd = start_command(exe)
    if not cmd:
        return False, (f"{exe} is installed but not running, and Ardvane can't start it on this computer: start it yourself "
                       "(on Linux: sudo systemctl start docker), then run this again")
    emit(f"{exe} is not running. Starting it ({cmd[0] if cmd[0] != 'open' else cmd[-1]})… this can take a minute.")
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return False, f"could not start {exe}: {e}"
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(3)
        exe2, ready, _ = runtime()
        if ready:
            emit(f"{exe2} is ready.")
            return True, ""
    return False, f"{exe} did not become ready within {wait // 60} minutes: open it yourself, wait for it to say it is running, then try again"


def image_present(exe, image, runner=subprocess.run):
    """Is the image already on this computer? A name@digest is also present when the same name's tag was pulled before and
    carries that digest (the engine only records the digest form the first time it runs it)."""
    def inspect(*args):
        return runner([exe, "image", "inspect", *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    try:
        if inspect(image).returncode == 0:
            return True
        if "@" in image:
            tag, digest = image.split("@", 1)
            r = inspect(tag, "--format", "{{json .RepoDigests}}")
            return r.returncode == 0 and digest in (r.stdout or "")
        return False
    except (OSError, subprocess.SubprocessError):
        return True                 # can't tell: say nothing rather than something wrong


LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def endpoint_is_local(endpoint):
    """Does this Docker / Podman address point at this computer? Sockets, named pipes and loopback addresses do (a Podman
    machine or Colima VM listens on one); a tcp:// or ssh:// address of another computer does not."""
    e = str(endpoint).strip()
    if not e or e.startswith(("unix://", "npipe://", "fd://", "/")):
        return True
    m = re.match(r"^(?:tcp|ssh|http|https)://(?:[^@/]*@)?(\[[^\]]+\]|[^:/]+)", e)
    return bool(m) and m.group(1).strip("[]").lower() in LOCAL_HOSTS


def engine_endpoint(exe, env=None, runner=subprocess.run):
    """The address the engine's command line talks to ('' when it can't be told): DOCKER_HOST / CONTAINER_HOST, else Docker's current context."""
    env = os.environ if env is None else env
    host = env.get("DOCKER_HOST" if exe == "docker" else "CONTAINER_HOST", "")
    if host or exe != "docker":
        return host
    try:
        r = runner([exe, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture_output=True, text=True, timeout=20,
                   stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


MIN_FREE_GB_PULL, MIN_FREE_GB = 4, 1          # the image unpacks to more than its 1.6 GB download; the code and installs need room too


def disk_problem(exe, pulling, usage=shutil.disk_usage, system=None):
    """A sentence when there isn't room for the sandbox, else ''. Linux: the engine's own folder; elsewhere the engine keeps its
    disk inside a virtual machine, so the user's home disk is the closest thing to look at."""
    path = os.path.expanduser("~")
    if (system or sys.platform).startswith("linux"):
        try:
            r = subprocess.run([exe, "info", "--format", "{{.DockerRootDir}}" if exe == "docker" else "{{.Store.GraphRoot}}"],
                               capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            root = r.stdout.strip()
            path = root if r.returncode == 0 and os.path.isdir(root) else path
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        free = usage(path).free / 1e9
    except OSError:
        return ""
    need = MIN_FREE_GB_PULL if pulling else MIN_FREE_GB
    if free < need:
        return (f"only {free:.1f} GB is free and the sandbox needs about {need} GB" +
                (" (it downloads its image the first time)" if pulling else "") + ": free some space, then run this again")
    return ""


def parse_target(text):
    """('github', 'owner/name') or ('folder', absolute path). Raises ValueError with a message for the user."""
    raw = str(text).strip()
    if not raw:
        raise ValueError("say what to open: owner/name, a github.com link, or a folder")
    expanded = os.path.abspath(os.path.expanduser(raw))
    looks_local = raw in (".", "..") or raw.startswith(("/", "~", "./", "../", ".\\", "..\\")) or re.match(r"^[A-Za-z]:[\\/]", raw)
    if looks_local:
        if not os.path.isdir(expanded):
            raise ValueError(f"'{raw}' is not a folder that exists")
        return "folder", expanded
    try:
        return "github", gc.parse_repo(raw)
    except ValueError:
        if os.path.isdir(expanded):
            return "folder", expanded
        raise ValueError(f"'{raw}' is neither a GitHub repository (owner/name or its github.com link) nor a folder that exists")


def container_name():
    return "ardvane-sandbox-" + secrets.token_hex(4)


def commands(exe, kind, target, name, image=DEFAULT_IMAGE, network=True):
    """Every command the sandbox runs, as lists, in order: [(what, argv)]. The target is only ever passed as an
    argument (never joined into a shell string), and nothing of the host is mounted or passed through."""
    if not IMAGE_RE.fullmatch(image):
        raise ValueError(f"'{image}' is not a valid image name")
    run = [exe, "run", "-d", "--rm", "--name", name, *LOCKDOWN, *LIMITS, "-w", WORKDIR,
           "--network", "bridge" if network else "none", image, "sleep", "infinity"]
    steps = [("start the container", run)]
    if kind == "github":
        steps.append(("clone it inside the container", [exe, "exec", "-w", WORKDIR, name, "bash", "-c", CLONE, "_",
                                                         f"https://github.com/{target}.git"]))
    else:
        steps.append(("copy the folder in", [exe, "cp", target + os.sep + ".", f"{name}:{WORKDIR}/repo"]))
        steps.append(("take ownership of the copy", [exe, "exec", name, "chown", "-R", "0:0", f"{WORKDIR}/repo"]))   # copied files keep your user id: the container's root couldn't write to them
    steps.append(("open a shell", [exe, "exec", "-it", "-w", f"{WORKDIR}/repo", name, "bash"]))
    steps.append(("delete the container", [exe, "rm", "-f", name]))
    return steps


def precheck(kind, target):
    """Scan before opening. Returns (ok, message): not ok when malware is found."""
    if kind == "github":
        code = subprocess.call([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "github_check.py"),
                                "--repo", target, "--rescan"])
        label = f"GitHub repository {target}"
    else:
        code = subprocess.call([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "checkrepo.py"), target])
        label = f"folder {target}"
    if code == 1:
        return False, f"{label} contains malware: not opened"
    if code == 3:
        return False, f"{label} could not be checked: not opened (use --force to open it anyway)"
    return True, ""


def open_sandbox(target, image=DEFAULT_IMAGE, network=True, force=False, dry_run=False, start=True):
    """Run the whole flow. Returns an exit code."""
    kind, spec = parse_target(target)
    if kind == "github" and not network:
        raise ValueError("--no-network works for folders only: cloning needs the network")
    exe, ready, why = runtime()
    name = container_name()
    steps = commands(exe or "docker", kind, spec, name, image, network)
    if dry_run:
        for what, argv in steps:
            print(f"{what}: " + " ".join(argv))
        return 0
    if not ready and exe and start:
        ready, why = start_engine(exe)
    if not ready:
        print(f"sandbox: {why}", file=sys.stderr)
        return 3
    endpoint = engine_endpoint(exe)
    if not endpoint_is_local(endpoint):
        where = re.sub(r"^[a-z]+://(?:[^@/]*@)?", "", endpoint)
        if kind == "folder":
            print(f"sandbox: {exe} is set up to use another computer ({where}), so copying your folder in would send it there: not opened. "
                  f"Use the {exe} on this computer (docker context use default, or unset DOCKER_HOST) and run this again", file=sys.stderr)
            return 3
        print(f"Note: {exe} is set up to use another computer ({where}). The repository is cloned there, not here.")
    pulling = not image_present(exe, image)
    problem = disk_problem(exe, pulling)
    if problem:
        print(f"sandbox: {problem}", file=sys.stderr)
        return 3
    ok, message = precheck(kind, spec)
    if not ok and not force:
        print(f"sandbox: {message}", file=sys.stderr)
        return 1
    if image == DEFAULT_IMAGE and pulling:
        print("First run on this computer: downloading the sandbox image (about 1.6 GB). This happens once.")
    log_change("Sandbox: opened", spec, f"{image.split('@')[0]}, {'network on' if network else 'no network'}")
    print(f"Opening {spec} in a throwaway container ({image}). Nothing of your computer is shared with it.")
    code = 0
    try:
        for what, argv in steps[:-1]:
            quiet = what in ("start the container", "copy the folder in", "take ownership of the copy")
            r = subprocess.call(argv, stdout=subprocess.DEVNULL if quiet else None)
            if r != 0 and what != "open a shell":      # leaving the shell with a non-zero code is not a failure
                print(f"sandbox: could not {what}", file=sys.stderr)
                code = 3
                break
        if code == 0:
            print("\nLeft the sandbox. Deleting the container and everything in it.")
    except KeyboardInterrupt:
        code = 130
    finally:
        subprocess.call(steps[-1][1], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return code


def main(argv):
    safe_output()
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 3
    image, args, flags, it = DEFAULT_IMAGE, [], set(), iter(argv)
    for a in it:
        if a == "--image":
            image = next(it, "")
        elif a.startswith("--"):
            flags.add(a)
        else:
            args.append(a)
    if len(args) != 1:
        print("sandbox: give exactly one repository (owner/name) or folder", file=sys.stderr)
        return 3
    try:
        return open_sandbox(args[0], image, "--no-network" not in flags, "--force" in flags, "--dry-run" in flags, "--no-start" not in flags)
    except ValueError as e:
        print(f"sandbox: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
