"""Publish a complete, verified restore with a single exclusive directory rename.

Linux needs libc, kernel and filesystem support for renameat2(RENAME_NOREPLACE).
macOS needs renamex_np(RENAME_EXCL). Windows os.rename already refuses existing
destinations. Other platforms, unsupported filesystems and cross-device moves
fail closed. Ordinary POSIX rename can overwrite an empty directory.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import errno
import os
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

_AT_FDCWD = -100  # Linux <fcntl.h>
_RENAME_NOREPLACE = 1  # Linux <linux/fs.h>
_RENAME_EXCL = 0x00000004  # Darwin <stdio.h>
_PROC_FD = Path("/proc/self/fd")
_PREFIX = ".lm-restore-"


@contextmanager
def restore_workspace(parent: Path) -> Iterator[Path]:
    """Keep staging and cleanup attached to the original destination parent.

    Linux procfs can address an open directory even after a rename. Keep the
    returned path intact until publication. Elsewhere the operator must keep
    the destination parent stable for the entire restore.
    """
    from layered_memory.backup import BackupError

    with ExitStack() as stack:
        try:
            original = parent.stat()
            root = parent
            if sys.platform == "linux":
                flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0)
                fd = os.open(parent, flags)
                # ExitStack removes the private workspace before closing fd.
                stack.callback(os.close, fd)
                if not os.path.samestat(original, os.fstat(fd)):
                    raise BackupError("Restore parent changed before staging")
                pinned = _PROC_FD / str(fd)
                try:
                    linked = pinned.stat()
                except (FileNotFoundError, NotADirectoryError, PermissionError):
                    pass  # No usable procfs. Retain normal TemporaryDirectory semantics.
                else:
                    if not os.path.samestat(original, linked):
                        raise BackupError("Unexpected restore directory descriptor")
                    root = pinned
            workspace = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=_PREFIX, dir=root)))
            if (not os.path.samestat(original, workspace.parent.stat())
                    or not os.path.samestat(original, parent.stat())):
                raise BackupError("Restore parent changed during staging")
        except BackupError:
            raise
        except (OSError, ValueError):
            raise BackupError("Cannot prepare a private restore workspace") from None
        yield workspace


def _rename_exclusive(stage: Path, target: Path) -> None:
    if sys.platform == "win32":
        os.rename(stage, target)
        return
    if sys.platform not in ("linux", "darwin"):
        raise NotImplementedError

    import ctypes

    source, destination = os.fsencode(stage), os.fsencode(target)
    # c_char_p would silently truncate the path at the first embedded NUL.
    if b"\0" in source or b"\0" in destination:
        raise ValueError
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "linux":
        rename = libc.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(_AT_FDCWD, source, _AT_FDCWD, destination, _RENAME_NOREPLACE)
    else:
        rename = libc.renamex_np
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(source, destination, _RENAME_EXCL)
    if result != 0:
        raise OSError(ctypes.get_errno(), "Exclusive directory rename failed")


def publish_restored_directory(stage: Path, target: Path) -> None:
    """Move a private staged directory into an unused name on the same filesystem.

    The caller owns verification and cleanup of the private staging area. The
    destination is never removed, even if another publisher wins the race.
    """
    from layered_memory.backup import BackupError
    from layered_memory.backup_files import reject_link

    try:
        if stage == target or stage.name in ("", "..") or target.name in ("", ".."):
            raise ValueError
        info = stage.lstat()
        reject_link(info)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError
        pinned = stage.parent.parent
        if (sys.platform == "linux" and stage.parent.name.startswith(_PREFIX)
                and pinned.parent == _PROC_FD and pinned.name.isdecimal()):
            # Match aliases by directory identity. Use the same open parent
            # for both names so a last-moment path swap cannot redirect output.
            if not os.path.samestat(pinned.stat(), target.parent.stat()):
                raise BackupError("Restore parent changed before publication")
            target = pinned / target.name
        _rename_exclusive(stage, target)
    except BackupError:
        raise
    except (ImportError, AttributeError, NotImplementedError):
        raise BackupError("Exclusive restore publication is unavailable on this platform") from None
    except (ValueError, TypeError):
        raise BackupError("Invalid restore staging directory or target") from None
    except OSError as exc:
        if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
            raise BackupError("Restore target already exists") from None
        if exc.errno == errno.EXDEV:
            raise BackupError("Restore staging and target must be on the same filesystem") from None
        raise BackupError("Atomic, no-overwrite restore failed or is unsupported by the filesystem") from None
