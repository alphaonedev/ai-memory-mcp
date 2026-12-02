#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Purge the top-level entries of a marked self-hosted runner TMPDIR (#7748).

CI jobs leave per-test scratch (sqlite databases with -wal/-shm sidecars,
ef-posture-audit-* trees, cargo test TMPDIR trees) under the runner's TMPDIR
(``_tmp``) and a failed, killed or cancelled job never reaches its own cleanup.
#7188 prunes ``<work-root>/_temp`` after a job; this closes the gap for the
TMPDIR itself. One job runs per runner at a time, so anything in the marked
TMPDIR at job start or job end is a leftover.

Opt-in: the node operator writes the marker file (``--marker``, default
``.ai-memory-ci-purgeable``) at the top level of a runner's TMPDIR once. A
TMPDIR without the marker is NEVER touched. The tool also refuses (one
``::notice::`` line via ``workflow_annotation.py``, exit 0, never a red job)
when TMPDIR is unset or empty, does not exist, is not canonical (a symlink
anywhere in the path, a trailing-slash symlink, ``..`` through a link), has
fewer than 3 path components, or is, or lies under, ``/``, ``/tmp``,
``/private/tmp``, ``/var/tmp`` or ``/var/folders``, or is the home directory or
any ancestor of it. The path rules run on the canonical (realpath) path only,
and the forbidden-tree and home checks compare ``(st_dev, st_ino)`` identities
of the path's ancestors (so a case variant on a case-insensitive filesystem is
caught) next to a plain string comparison.

When permitted it opens the TMPDIR once with ``O_NOFOLLOW | O_DIRECTORY``,
iterates ONLY the top-level entries through that descriptor, skips the marker
and entries younger than ``--older-than-minutes`` (default 0: none are skipped;
the age is the top-level entry's own lstat mtime, nested files are never
consulted), unlinks non-directory entries via ``dir_fd`` (never following
symlinks), and removes directory entries via ``safe_remove.check_and_remove``
(``O_NOFOLLOW`` descriptor-based traversal, same-device only, bounded depth and
entry count, never ``shutil.rmtree``). The TMPDIR itself and the marker are
never removed. ``--apply`` removes; the default is a dry run that lists. The
summary line reports removed / failed / skipped counts and ``bytes`` (the sum
of the lstat sizes of the regular files freed; directories and symlinks count
0). Every workflow annotation and log line goes through ``workflow_annotation``
(#9365) so crafted names or paths can never inject a workflow command line.

Exit codes: 0 always for a permitted, refused, unlistable or partly failed run
(cleanup must never red a job; a failed removal is reported and counted), 2 for
malformed arguments or missing sibling modules. Python 3.12+, standard library only.
"""
import argparse
import os
import stat
import sys
import time


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "clean_job_tmpdir"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "log_line")
WA_EXIT_LOAD_REFUSED = 2
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=clean_job_tmpdir refused::clean_job_tmpdir: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


def _load_safe_remove():
    """Load the O_NOFOLLOW descriptor-based directory remover next to this file."""
    import importlib.util
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "safe_remove.py"))
    loaded = sys.modules.get("safe_remove")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        return loaded
    spec = importlib.util.spec_from_file_location("safe_remove", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["safe_remove"] = module
    spec.loader.exec_module(module)
    return module


safe_remove = _load_safe_remove()

DEFAULT_MARKER = ".ai-memory-ci-purgeable"
# Trees (the path itself or anything under it) that are never a runner TMPDIR.
FORBIDDEN_TREES = ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders")
MIN_COMPONENTS = 3


def _under(path, tree):
    return path == tree or path.startswith(tree.rstrip(os.sep) + os.sep)


def _ancestors(path):
    """``path`` and every ancestor up to ``/``."""
    out = []
    current = path
    while True:
        out.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            return out
        current = parent


def _ident(path, follow):
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def refusal_reason(path, home, forbidden=FORBIDDEN_TREES, marker=DEFAULT_MARKER):
    """Return why ``path`` must not be purged, or None when it may be.

    ``path`` is the canonical path (main passes the realpath). ``forbidden`` is a
    parameter so tests exercise the rule without touching real system
    directories; ``marker=None`` skips the filesystem checks (path rules only).
    """
    path = os.path.abspath(path)
    if len([p for p in path.split(os.sep) if p]) < MIN_COMPONENTS:
        return "fewer than %d path components: %s" % (MIN_COMPONENTS, path)
    for tree in forbidden:
        if _under(path, tree):
            return "forbidden system path: %s" % path
    root = _ident("/", True)
    forbidden_ids = set(i for i in (_ident(t, True) for t in forbidden) if i and i != root)
    for anc in _ancestors(path):
        if _ident(anc, False) in forbidden_ids:
            return "forbidden system path: %s" % path
    home_ids = set(i for i in (_ident(h, True) for h in _ancestors(os.path.abspath(home))) if i) if home else set()
    if _ident(path, False) in home_ids:
        return "home directory or an ancestor of it: %s" % path
    if home and _under(os.path.abspath(home), path):
        return "home directory or an ancestor of it: %s" % path
    if marker is None:
        return None
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return "does not exist: %s" % path
    if stat.S_ISLNK(mode):
        return "symlinked tmpdir: %s" % path
    if not stat.S_ISDIR(mode):
        return "not a directory: %s" % path
    try:
        marker_mode = os.lstat(os.path.join(path, marker)).st_mode
    except OSError:
        return "no %s marker at the top level of %s" % (marker, path)
    if not stat.S_ISREG(marker_mode):
        return "marker %s is not a regular file" % marker
    return None


def _tree_bytes_fd(dir_fd, dev, depth=0):
    """Sum regular-file sizes inside ``dir_fd`` without following symlinks or crossing devices."""
    if depth > safe_remove.MAX_TREE_DEPTH:
        return 0
    total = 0
    try:
        names = list(safe_remove.iter_names(dir_fd))
    except OSError:
        return 0
    for name in names:
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            total += st.st_size
        elif stat.S_ISDIR(st.st_mode) and st.st_dev == dev:
            try:
                child_fd = os.open(name, safe_remove.DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                if os.fstat(child_fd).st_dev == dev:
                    total += _tree_bytes_fd(child_fd, dev, depth + 1)
            finally:
                os.close(child_fd)
    return total


def _entry_bytes_fd(parent_fd, name, st, dev):
    if stat.S_ISDIR(st.st_mode):
        if st.st_dev != dev:
            return 0
        try:
            child_fd = os.open(name, safe_remove.DIR_OPEN_FLAGS, dir_fd=parent_fd)
        except OSError:
            return 0
        try:
            if os.fstat(child_fd).st_dev != dev:
                return 0
            return _tree_bytes_fd(child_fd, dev, 0)
        finally:
            os.close(child_fd)
    return st.st_size if stat.S_ISREG(st.st_mode) else 0


def purge(tmpdir, older_than_minutes, apply, marker, now=None):
    """Purge the top-level entries of ``tmpdir`` via dir_fd + O_NOFOLLOW; return the counts dict."""
    now = time.time() if now is None else now
    cutoff = now - older_than_minutes * 60
    counts = {"removed": 0, "failed": 0, "skipped": 0, "bytes": 0}
    try:
        parent_fd = os.open(tmpdir, safe_remove.DIR_OPEN_FLAGS)
    except OSError as exc:
        print(wa.annotation("notice", "clean_job_tmpdir: cannot list %s: %s" % (tmpdir, exc)))
        return counts
    try:
        parent_dev = os.fstat(parent_fd).st_dev
        try:
            names = list(safe_remove.iter_names(parent_fd))
        except OSError as exc:
            print(wa.annotation("notice", "clean_job_tmpdir: cannot list %s: %s" % (tmpdir, exc)))
            return counts
        for name in names:
            if name == marker:
                continue
            try:
                st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError:
                counts["failed"] += 1
                continue
            if older_than_minutes > 0 and st.st_mtime > cutoff:
                counts["skipped"] += 1
                continue
            size = _entry_bytes_fd(parent_fd, name, st, parent_dev)
            if not apply:
                print(wa.log_line("would remove %s" % name))
                counts["removed"] += 1
                counts["bytes"] += size
                continue
            if stat.S_ISDIR(st.st_mode):
                result = safe_remove.check_and_remove(
                    parent_fd, name, tag=None, dry_run=False, expected_dev=parent_dev
                )
                if result.status in (safe_remove.Status.REMOVED, safe_remove.Status.ABSENT):
                    counts["removed"] += 1
                    counts["bytes"] += size
                else:
                    counts["failed"] += 1
                    print(wa.log_line("failed %s: %s" % (name, result.reason or result.status.value)),
                          file=sys.stderr)
            else:
                try:
                    os.unlink(name, dir_fd=parent_fd)
                except OSError as exc:
                    counts["failed"] += 1
                    print(wa.log_line("failed %s: %s" % (name, exc)), file=sys.stderr)
                else:
                    counts["removed"] += 1
                    counts["bytes"] += size
    finally:
        os.close(parent_fd)
    return counts


def _non_negative(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("not an integer: %r" % text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be >= 0: %r" % text)
    return value


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description="Purge a marked self-hosted runner TMPDIR (#7748).")
    parser.add_argument("--tmpdir", default=None, help="directory to purge (default: $TMPDIR)")
    parser.add_argument("--older-than-minutes", type=_non_negative, default=0)
    parser.add_argument("--apply", action="store_true", help="remove (default: dry run, list only)")
    parser.add_argument("--marker", default=DEFAULT_MARKER)
    args = parser.parse_args(argv)
    if os.sep in args.marker or args.marker in ("", ".", ".."):
        parser.error("--marker must be a plain file name")
    tmpdir = args.tmpdir if args.tmpdir is not None else environ.get("TMPDIR", "")
    if not tmpdir:
        print(wa.annotation("notice", "clean_job_tmpdir: TMPDIR is unset or empty; nothing to purge"))
        return 0
    canonical = os.path.realpath(tmpdir)
    if os.path.normpath(os.path.abspath(tmpdir.rstrip(os.sep) or os.sep)) != canonical:
        print(wa.annotation(
            "notice",
            "clean_job_tmpdir: refusing, non-canonical TMPDIR (symlink or `..` through a link): %s" % tmpdir))
        return 0
    home = os.path.expanduser("~")
    reason = refusal_reason(canonical, home, FORBIDDEN_TREES, args.marker)
    if reason:
        print(wa.annotation("notice", "clean_job_tmpdir: refusing, %s" % reason))
        return 0
    counts = purge(canonical, args.older_than_minutes, args.apply, args.marker)
    print(wa.log_line("clean_job_tmpdir: mode=%s removed=%d failed=%d skipped=%d bytes=%d dir=%s" % (
        "apply" if args.apply else "dry-run", counts["removed"], counts["failed"],
        counts["skipped"], counts["bytes"], canonical)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
