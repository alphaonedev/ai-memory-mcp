#!/usr/bin/env python3
"""Split the serial shard into pooled and residual-serial binaries (#6383 / #6386).

Reads ``serial.txt`` (one cargo selector per line, written by
``partition_test_binaries.py``) and the same build JSON, then writes to
``--out-dir``:

* ``iso_targets.txt``   every ``--test NAME`` line of the serial shard, for the
                        serial shard isolated binaries step (#9592), which runs
                        them through ``scripts/test/pg_isolated_binary.py run``.
* ``iso_residual.txt``  the names among them that must stay serial on the
                        shared database: unknown source, a fixed loopback port,
                        a shared filesystem path (cross-process state a
                        per-binary database cannot isolate), or named in
                        ``scripts/ci/pg_isolate_serial_residual.txt``.
* ``iso_other.txt``     the remaining selectors (``--bin``, ``--example``, ``--bench``;
                        ``--lib`` is left to the existing lib run), which keep
                        the existing single-process path.

Fail closed (exit 2, ``::error::`` on stderr) on an unreadable input or an
unsafe selector. Python 3.9+, standard library only.
"""
import argparse
import sys
from pathlib import Path


# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "pg_isolate_split"
SIBLING_EXIT_LOAD_REFUSED = 3

WA_REQUIRED = ("annotation", "err", "out")  # each must be a callable of workflow_annotation.py (#9365)

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

try:
    ptb = _load_sibling("partition_test_binaries.py", "partition_test_binaries")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "partition_test_binaries.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


class SplitError(Exception):
    """A fail-closed condition."""


def load_static_residual(path):
    names = set()
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            if not ptb.SAFE_NAME_RE.match(line):
                raise SplitError('unsafe name %r in %s' % (line, path))
            names.add(line)
    return names


def residual_reason(exe, static):
    """Why this binary cannot be pooled, or None when it can."""
    if exe.name in static:
        return 'listed'
    text = ptb.read_sources(exe.src_path)
    if text is None:
        return 'unknown-source'
    if ptb.PORT_RE.search(text):
        return 'port'
    if ptb.SHARED_PATH_RE.search(text):
        return 'shared-path'
    return None


def split(serial_lines, exes, static):
    """Return (targets, residual_names, other) for the serial selector lines."""
    by_selector = {e.selector: e for e in exes}
    targets, residual, other = [], [], []
    for line in serial_lines:
        if line == '--lib':
            continue
        exe = by_selector.get(line)
        if exe is None:
            raise SplitError('serial selector %r is not a built executable' % line)
        # #9592: only integration test binaries are deferred to the isolated
        # step (its targets file takes `--test NAME` lines only); a --bin
        # target's unit tests stay in the serial shard, run in-line.
        if exe.kind == 'test':
            targets.append(line)
            if residual_reason(exe, static) is not None:
                residual.append(exe.name)
        else:
            other.append(line)
    return targets, residual, other


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    ap.add_argument('--build-json', required=True)
    ap.add_argument('--serial-file', required=True)
    ap.add_argument('--static-residual', default=str(Path(__file__).resolve().parent / 'pg_isolate_serial_residual.txt'))
    ap.add_argument('--out-dir', required=True)
    args = ap.parse_args(argv)
    try:
        exes = ptb.parse_build_json(Path(args.build_json).read_text().splitlines())
        serial = [l.strip() for l in Path(args.serial_file).read_text().splitlines() if l.strip()]
        static = load_static_residual(args.static_residual)
        targets, residual, other = split(serial, exes, static)
    except (OSError, ptb.PartitionError, SplitError) as exc:
        wa.err(wa.annotation("error", "pg_isolate_split: %s" % exc))
        return 2
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'iso_targets.txt').write_text(''.join(l + '\n' for l in targets))
    (out / 'iso_residual.txt').write_text(''.join(n + '\n' for n in residual))
    (out / 'iso_other.txt').write_text(''.join(l + '\n' for l in other))
    wa.out('pg_isolate_split: %d pooled, %d residual-serial, %d other' % (len(targets) - len(residual), len(residual), len(other)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
