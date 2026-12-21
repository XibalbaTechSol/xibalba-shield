"""Portable, atomic file helpers for Shield Mesh state.

The mesh control plane, client, bundle cache, descriptor compiler and policy
overlay are plain Python and run on Linux, macOS and Windows. What differs is the
filesystem contract, and that is all this module hides:

- POSIX modes (0600 files, 0700 directories) exist only on POSIX. Windows has no
  mode bits -- ``os.chmod`` only toggles the read-only flag -- so hardening is
  best-effort there and never fails a write. Linux keeps exactly the modes it had.
- ``os.replace`` is atomic on a POSIX filesystem and on Windows within one volume
  (``MoveFileEx`` with ``MOVEFILE_REPLACE_EXISTING``). Windows can raise a sharing
  violation while another handle has the target open, so the replace is retried
  briefly instead of surfacing a spurious failure.
- Paths are :class:`pathlib.Path` throughout; nothing assumes ``/`` or joins paths
  with a string separator.

The temp file is always created in the target's own directory, so the final
replace never crosses a filesystem boundary.
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

_IS_WINDOWS = os.name == "nt"
#: A Windows replace can lose a race with a reader holding the target open.
_REPLACE_ATTEMPTS = 5 if _IS_WINDOWS else 1
_REPLACE_DELAY_SECONDS = 0.05


def best_effort_chmod(path: Path | str, mode: int) -> bool:
    """Apply ``mode`` when the platform honours it; never raise.

    Returns ``True`` when the mode was applied. Windows (no mode bits) and
    filesystems that reject chmod (some SMB/FAT mounts) return ``False``: the
    caller treats permissions there as advisory rather than failing the write.
    """
    if _IS_WINDOWS:
        return False
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError):
        return False
    return True


def ensure_private_dir(path: Path | str) -> Path:
    """Create ``path`` and harden it to 0700 where the platform supports modes."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    best_effort_chmod(path, 0o700)
    return path


def _replace_atomically(source: Path, target: Path) -> None:
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt + 1 >= _REPLACE_ATTEMPTS:
                raise
            time.sleep(_REPLACE_DELAY_SECONDS)


def atomic_write(path: Path | str, data: bytes) -> None:
    """Write ``data`` to ``path`` via an fsync'd temp file and atomic replace.

    ``os.replace`` swaps the directory entry, so a symlinked target is replaced,
    never written through. On POSIX the file ends up 0600 in a 0700 directory; on
    Windows the ACL inherited from the directory applies and the mode call is a
    no-op.
    """
    path = Path(path)
    ensure_private_dir(path.parent)
    handle_fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(handle_fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        best_effort_chmod(tmp_path, 0o600)
        _replace_atomically(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def atomic_write_text(path: Path | str, text: str, *, encoding: str = "utf-8") -> None:
    atomic_write(path, text.encode(encoding))


__all__ = ["atomic_write", "atomic_write_text", "best_effort_chmod", "ensure_private_dir"]
