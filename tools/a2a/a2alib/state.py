"""Private on-disk state: 0700 directories and atomic 0600 files (create-exclusive temp, then rename)."""

import itertools
import json
import os
import stat
from pathlib import Path

DIR_MODE = 0o700
OPEN_TO_OTHERS = 0o077  # group and other permission bits; setgid or sticky bits alone do not open a directory
FILE_MODE = 0o600
TEMP_SUFFIX = ".part"
_COUNTER = itertools.count()


class StateError(Exception):
    """A state file could not be read or written."""


def private_dir(path):
    """Create `path` (and parents) as 0700 if missing; refuse a symlink, a non-directory, a directory another user
    owns and a directory open to group or others (a mode wider than 0700). Parents are not checked."""
    path = Path(path)
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise StateError("state error: %s is not a private directory" % path)
    if info.st_uid != os.geteuid():
        raise StateError("state error: %s is owned by uid %d, not by this user (uid %d)"
                         % (path, info.st_uid, os.geteuid()))
    if stat.S_IMODE(info.st_mode) & OPEN_TO_OTHERS:
        raise StateError("state error: %s has mode %04o, wider than 0700" % (path, stat.S_IMODE(info.st_mode)))
    return path


def temp_name(directory, stem):
    """A fresh name in `directory` that no other writer in this or another process uses."""
    return Path(directory) / (".%s.%d.%d%s" % (stem, os.getpid(), next(_COUNTER), TEMP_SUFFIX))


def write_private(path, data):
    """Atomically replace `path` with `data` (bytes), mode 0600, never following a planted temp file."""
    path = Path(path)
    private_dir(path.parent)
    temp = temp_name(path.parent, path.name)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), FILE_MODE)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def write_json(path, value):
    """write_private() of a JSON document."""
    write_private(path, json.dumps(value, sort_keys=True).encode("utf-8"))


def read_json(path, default):
    """The JSON document at `path`, `default` when it does not exist; a corrupt file is an error, never reset."""
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read().decode("utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StateError("state error: cannot read %s: %s" % (path, type(exc).__name__)) from None


def append_line(path, line):
    """Append one line to a private log file (created 0600)."""
    path = Path(path)
    private_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), FILE_MODE)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(line.rstrip("\n") + "\n")
