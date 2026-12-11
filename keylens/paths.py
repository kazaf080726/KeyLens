"""Runtime paths for source runs and PyInstaller bundles.

* ``resource_root`` is read-only bundled content (``sys._MEIPASS`` when frozen).
* ``data_root`` is writable: the executable's folder when possible, otherwise a
  per-user location.  Reference folders beside the executable override bundled
  samples; a missing side-by-side folder falls back to the bundled copy.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

APP_DIR_NAME = "KeyLens"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def source_root() -> Path:
    return Path(__file__).resolve().parent.parent


def resource_root() -> Path:
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return source_root()


def executable_dir() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return source_root()


def _writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".keylens-write-", dir=str(directory))
        os.close(fd)
        Path(name).unlink(missing_ok=True)
        return True
    except OSError:
        return False


def data_root() -> Path:
    override = os.environ.get("KEYLENS_DATA_DIR", "").strip()
    if override:
        path = Path(override).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path
    if not is_frozen():
        return source_root()
    local = executable_dir()
    if _writable(local):
        return local
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    fallback = Path(base) / APP_DIR_NAME
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def resource_path(*parts: str) -> Path:
    return resource_root().joinpath(*parts)


def data_path(*parts: str) -> Path:
    return data_root().joinpath(*parts)


def ensure_data_dirs() -> None:
    for name in ("输出", "日志", "重命名输出", "缓存"):
        data_path(name).mkdir(parents=True, exist_ok=True)
