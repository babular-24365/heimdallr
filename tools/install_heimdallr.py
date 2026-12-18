"""First installation on a Ragnar Pi. Existing versions use the update cards."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIG = Path("/etc/ragnar/heimdallr.json")
STATUS = Path("/var/lib/heimdallr/status.json")
PATCH = "heimdallr-nodes.patch"


def run(*args, check=True, live=False):
    result = subprocess.run([str(x) for x in args], text=True,
                            stdout=None if live else subprocess.PIPE,
                            stderr=None if live else subprocess.PIPE)
    if check and result.returncode:
        raise RuntimeError((result.stderr or "").strip() or "Failed: " + " ".join(map(str, args)))
    return result


def locate():
    wd = run("systemctl", "show", "-p", "WorkingDirectory", "--value", "ragnar.service").stdout.strip()
    cfg = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    if not isinstance(cfg, dict):
        raise RuntimeError("Check the existing Bridge config. Expected a JSON object.")
    folder = Path(wd or "/home/ragnar/Ragnar").resolve()
    if cfg.get("ragnar_dir") and Path(cfg["ragnar_dir"]).resolve() != folder:
        raise RuntimeError("Bridge config and ragnar.service disagree about the Ragnar folder. Check both first.")
    if not (folder / ".git").exists() or not (folder / "webapp_modern.py").is_file():
        raise RuntimeError("Cannot locate a Ragnar checkout in the service working directory. See manual installation.")
    if folder.stat().st_uid != os.getuid() or ROOT.stat().st_uid != os.getuid():
        raise RuntimeError("Run as the owner of both Git checkouts.")
    return folder


def check_active(unit):
    for _ in range(15):
        if not run("systemctl", "is-active", "--quiet", unit, check=False).returncode:
            time.sleep(2)
            if not run("systemctl", "is-active", "--quiet", unit, check=False).returncode:
                return
        time.sleep(1)
    raise RuntimeError(unit + " did not stay active.")


def install(folder, home):
    patch = ROOT / "ragnar" / PATCH
    saved = home / PATCH
    release = json.loads((ROOT / "release.json").read_text())
    git = ("git", "-C", folder)
    if run("git", "-C", ROOT, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() != "main":
        raise RuntimeError("Use a main checkout for one-click updates.")
    if run("git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no").stdout.strip():
        raise RuntimeError("Preserve local changes and use a clean Heimdallr checkout.")
    if (folder / "heimdallr_view.py").exists():
        if saved.is_file() and not run(*git, "apply", "-R", "--check", saved, check=False).returncode:
            print("Already installed. Use Heimdallr Nodes > Settings > Updates. No files changed.")
            return
        raise RuntimeError("Existing patch detected. Recover its matching saved copy before upgrading.")
    if saved.is_symlink() or (saved.exists() and saved.read_bytes() != patch.read_bytes()):
        raise RuntimeError("The saved patch differs. Keep it for recovery and follow the manual upgrade guide.")
    if run(*git, "merge-base", "--is-ancestor", release["ragnar_min"], "HEAD", check=False).returncode:
        raise RuntimeError("Cannot verify the minimum Ragnar revision. Check for an older or shallow checkout.")
    run(*git, "apply", "--check", patch)
    print("Ragnar compatibility verified. Installing the Bridge.", flush=True)
    run("sudo", "bash", ROOT / "bridge" / "install.sh", "--first-install", live=True)
    check_active("heimdallr-bridge")
    check_active("heimdallr-update.path")
    if not saved.exists():
        with saved.open("xb") as stream:
            stream.write(patch.read_bytes())
    if saved.read_bytes() != patch.read_bytes():
        raise RuntimeError("Patch copy changed during installation. Ragnar was left alone.")
    run(*git, "apply", saved)
    try:
        run("sudo", "systemctl", "restart", "ragnar", live=True)
        check_active("ragnar")
        check_active("heimdallr-bridge")
    except (OSError, RuntimeError, KeyboardInterrupt):
        print("Startup failed. Removing only the patch just applied. The Bridge and saved copy remain.", flush=True)
        run(*git, "apply", "-R", "--check", saved)
        run(*git, "apply", "-R", saved)
        run("sudo", "systemctl", "restart", "ragnar", live=True)
        check_active("ragnar")
        raise
    print("Installed Bridge {bridge} and Ragnar patch {patch}.".format(**release))
    try:
        status = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        status = {}
    if (isinstance(status, dict) and status.get("state") == "connected"
            and type(status.get("last_heard")) in (int, float) and 0 <= time.time()-status["last_heard"] < 90):
        print("Sensor reporting. Firmware", status.get("fw_version") or "unknown")
    else:
        print("Waiting for sensor reports. Connect the XIAO with a USB data cable.")
    print("Open Ragnar Mesh > Heimdallr Nodes > Monitoring and select your networks.")


def main():
    if sys.version_info < (3, 7):
        raise RuntimeError("Python 3.7 or newer is required.")
    if not hasattr(os, "getuid") or os.getuid() == 0:
        raise RuntimeError("Run bash install.sh as the Ragnar checkout owner without sudo.")
    for command in ("git", "sudo", "systemctl", "bash"):
        if not shutil.which(command):
            raise RuntimeError("Missing required command: " + command)
    install(locate(), Path.home())


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError, KeyboardInterrupt) as error:
        sys.exit("Installation stopped. " + (str(error) or "Interrupted."))
