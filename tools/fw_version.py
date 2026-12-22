"""Keeps the firmware version label (esp_app_desc_t.version) equal to `git describe` (lesson 22).

Ported from SimStation tools/fw_version.py. ESP-IDF fixes the app version at CMake configure
time, and PlatformIO re-runs CMake only when a CMakeLists.txt or sdkconfig changes, so the
label went stale. This pre-script writes `git describe --always --tags` (plus "-dirty" for
uncommitted tracked edits other than the per-target dependencies.lock) to
.pio/fw_version.txt (inside the ignored build tree, so no .gitignore change is needed; the
root CMakeLists.txt reads it into PROJECT_VER) and, when the value changed, touches the root
CMakeLists.txt so PlatformIO reconfigures.
"""
import os
import subprocess


def update(project_dir):
    def git(*args):
        return subprocess.run(["git", *args], cwd=project_dir, capture_output=True, text=True,
                              check=True).stdout.strip()

    try:
        ver = git("describe", "--always", "--tags")
        # "-dirty" only for tracked edits; dependencies.lock is rewritten by every build for
        # its target (esp32c3 / esp32s3), so it must not mark a clean commit as dirty.
        if git("status", "--porcelain", "--untracked-files=no", "--", ".", ":(exclude)dependencies.lock"):
            ver += "-dirty"
    except (OSError, subprocess.CalledProcessError):
        ver = "unknown"
    ver = ver[:31]   # esp_app_desc_t.version is char[32]
    pio_dir = os.path.join(project_dir, ".pio")
    os.makedirs(pio_dir, exist_ok=True)
    path = os.path.join(pio_dir, "fw_version.txt")
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            old = f.read().strip()
    if old != ver:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(ver + "\n")
        os.utime(os.path.join(project_dir, "CMakeLists.txt"))  # force a CMake reconfigure
        print("firmware version: %s (was %s)" % (ver, old))


try:
    Import("env")  # noqa: F821  (PlatformIO pre-script)
    update(env.subst("$PROJECT_DIR"))  # noqa: F821
except NameError:
    update(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
