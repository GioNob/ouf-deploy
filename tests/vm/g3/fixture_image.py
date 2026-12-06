"""APT BusyBox rootfs shared by the disposable G3 Engine fixtures."""
from pathlib import Path
import shutil
import subprocess


def busybox_rootfs(root):
    root.mkdir(mode=0o755)
    shutil.copyfile(shutil.which("busybox"), root / "busybox")
    (root / "busybox").chmod(0o755)
    (root / "www").mkdir(mode=0o755)
    page = root / "www/index.html"
    page.write_text("ready\n")
    page.chmod(0o644)


def import_image(root, image, docker):
    entries = sorted(path.name for path in Path(root).iterdir())
    archive = subprocess.check_output(["tar", "-C", root, "-cf", "-", *entries], timeout=10)
    subprocess.run([*docker, "info"], stdout=subprocess.DEVNULL, check=True, timeout=15)
    try:
        subprocess.run([*docker, "import", "-", image], input=archive, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, check=True, timeout=30)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        if exc.stderr:
            exc.add_note(f"docker import stderr:\n{exc.stderr.decode(errors='replace').rstrip()}")
        raise
