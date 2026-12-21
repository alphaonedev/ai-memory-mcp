"""The deliverer's pid file: a pid plus a start token, so a recycled pid is never signalled.

The start token is the process start time: field 22 of /proc/<pid>/stat where /proc exists, else `ps -o lstart=`.
"""

from pathlib import Path

from . import proc, state

PID_FILE = "deliver.pid"
PROC_ROOT = Path("/proc")
STAT_FILE = "stat"
STAT_START_FIELD = 19  # starttime, counted after the ")" that closes the command name (field 22 overall)
PS_BIN = "ps"
PS_TIMEOUT_SECS = 10


def start_token(pid, runner):
    """The start time of `pid` as a string, or None when the process does not exist or cannot be read."""
    stat = PROC_ROOT / str(pid) / STAT_FILE
    if PROC_ROOT.is_dir():
        try:
            raw = stat.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        fields = raw[raw.rfind(")") + 1:].split()
        return fields[STAT_START_FIELD] if len(fields) > STAT_START_FIELD else None
    try:
        result = runner([PS_BIN, "-o", "lstart=", "-p", str(pid)], input_bytes=None, timeout=PS_TIMEOUT_SECS)
    except proc.RunnerError:
        return None
    token = result.stdout.decode("utf-8", "replace").strip()
    return token if result.returncode == 0 and token else None


def write(state_dir, pid, token):
    state.write_json(Path(state_dir) / PID_FILE, {"pid": pid, "token": token})


def read(state_dir):
    """(pid, token) from the pid file, or None when it is absent; StateError when it is malformed."""
    doc = state.read_json(Path(state_dir) / PID_FILE, None)
    if doc is None:
        return None
    pid, token = (doc.get("pid"), doc.get("token")) if isinstance(doc, dict) else (None, None)
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1 or not isinstance(token, str):
        raise state.StateError("state error: %s is malformed" % (Path(state_dir) / PID_FILE))
    return pid, token


def remove(state_dir):
    (Path(state_dir) / PID_FILE).unlink(missing_ok=True)
