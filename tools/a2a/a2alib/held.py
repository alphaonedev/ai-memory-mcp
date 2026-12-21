"""Held copies: a private, bounded store of handled messages under <state_dir>/held.

The deliverer deletes (archives) each inbox row once it is handled, so a row leaves the listing and never starves
newer rows. A cut notice points at `inbox_read.py --id <id>`; that pointer must still answer after the delete, so
the deliverer holds a copy of each message BEFORE it deletes the row, and inbox_read falls back to it.

One 0600 file per message, named by the SHA-256 of its id (an id is never part of a path). index.json lists the
files oldest first; past HELD_MAX_FILES the oldest are removed, and files the index does not name are swept. A
corrupt copy or index is an error, never a message.
"""

import dataclasses
import hashlib
import json
import os
import stat

from . import memory, state

HELD_DIR = "held"
INDEX_FILE = "index.json"
FILE_SUFFIX = ".json"
HELD_MAX_FILES = 200
FIELDS = {"id": (str,), "sender": (str, type(None)), "attested": (bool,), "title": (str,), "content": (str,),
          "priority": (int,), "created_at": (str,)}


def file_name(row_id):
    """The file that holds the copy of `row_id`."""
    return hashlib.sha256(row_id.encode("utf-8", "surrogatepass")).hexdigest() + FILE_SUFFIX


def _read_index(directory):
    path = directory / INDEX_FILE
    index = state.read_json(path, [])
    if not isinstance(index, list) or not all(isinstance(n, str) and _is_copy_name(n) for n in index):
        raise state.StateError("state error: %s is not a list of held copies" % path)
    return index


def _is_copy_name(name):
    digest = name[:-len(FILE_SUFFIX)]
    return name.endswith(FILE_SUFFIX) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


def hold(state_dir, message):
    """Keep a copy of `message` (replacing an older copy of the same id), then prune to HELD_MAX_FILES.

    Any failure is a StateError, so the caller never deletes a row it could not hold."""
    directory = state.Path(state_dir) / HELD_DIR
    try:
        _hold(state.private_dir(directory), message)
    except OSError as exc:
        raise state.StateError("state error: cannot hold copies in %s: %s" % (directory, type(exc).__name__)) \
            from None


def _hold(directory, message):
    index = _read_index(directory)
    name = file_name(message.id)
    state.write_json(directory / name, dataclasses.asdict(message))
    index = [n for n in index if n != name] + [name]
    index = index[-HELD_MAX_FILES:]
    state.write_json(directory / INDEX_FILE, index)
    kept = set(index)
    for entry in os.listdir(directory):
        if _is_copy_name(entry) and entry not in kept:
            (directory / entry).unlink(missing_ok=True)


def is_held(state_dir, row_id):
    """True when a copy of `row_id` is held (a regular file, never followed through a link)."""
    try:
        return stat.S_ISREG(os.lstat(state.Path(state_dir) / HELD_DIR / file_name(row_id)).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def find(state_dir, row_id):
    """The held Message for `row_id`, or None when no copy is held."""
    path = state.Path(state_dir) / HELD_DIR / file_name(row_id)
    value = state.read_json(path, None)
    if value is None:
        return None
    if not _is_message(value, row_id):
        raise state.StateError("state error: held copy %s is not a message" % path)
    return memory.Message(**value)


def _is_message(value, row_id):
    """Exactly the Message fields, each of its exact type, for this id, and never attested (fail closed)."""
    if not isinstance(value, dict) or set(value) != set(FIELDS):
        return False
    for key, kinds in FIELDS.items():
        if type(value[key]) not in kinds:
            return False
    return value["id"] == row_id and value["attested"] is False
