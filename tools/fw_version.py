"""Keeps the firmware version label (esp_app_desc_t.version) equal to `git describe` (lesson 22).

Ported from SimStation tools/fw_version.py. ESP-IDF fixes the app version at CMake configure
time, and PlatformIO re-runs CMake only when a CMakeLists.txt or sdkconfig changes, so the
label went stale. This pre-script writes `git describe --always --tags --dirty` to
.pio/fw_version.txt (inside the ignored build tree, so no .gitignore change is needed; the
root CMakeLists.txt reads it into PROJECT_VER) and, when the value changed, touches the root
CMakeLists.txt so PlatformIO reconfigures. Only tracked changes make the label "-dirty".
"""
import os
import subprocess


def update(project_dir):
    try:
        ver = subprocess.run(["git", "describe", "--always", "--tags", "--dirty"], cwd=project_dir,
                             capture_output=True, text=True, check=True).stdout.strip()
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
