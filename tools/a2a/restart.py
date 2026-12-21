#!/usr/bin/env python3
"""Restart this agent's deliverer: stop the running one (if any), then start deliver.py detached.

The running deliverer is found through its pid file in paths.state_dir. It is signalled (SIGTERM) only when the pid
file's start token still matches that process, so a recycled pid is never touched. The new deliverer runs as
`<this python> -I deliver.py --config <the same config>` in its own session, its output appended to
deliver.out in paths.state_dir.

Exit codes: 0 done, 1 the old deliverer did not stop or the new one could not start, 2 config or usage error.
"""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from a2alib import cli, config as cfgmod, pidfile, state  # noqa: E402

READS = ("agent.id", "memory.db", "memory.key_dir", "paths.state_dir", "paths.tmp_dir",
         "transport.webhook_token_env")
DELIVER_PROGRAM = Path(__file__).resolve().parent / "deliver.py"
OUT_FILE = "deliver.out"
STOP_WAIT_TRIES = 30
STOP_POLL_SECS = 0.5


def stop(state_dir, runner, kill=os.kill, sleep=time.sleep):
    """Stop the recorded deliverer; (True, what happened) or (False, why not)."""
    recorded = pidfile.read(state_dir)
    if recorded is None:
        return True, "no deliverer recorded"
    pid, token = recorded
    live = pidfile.start_token(pid, runner)
    if live is not None and not token:
        return False, "recorded deliverer %d has no start token; it is not signalled" % pid
    if live is None or live != token:
        pidfile.remove(state_dir)
        return True, "recorded deliverer %d is gone" % pid
    try:
        kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pidfile.remove(state_dir)
        return True, "recorded deliverer %d is gone" % pid
    for _ in range(STOP_WAIT_TRIES):
        sleep(STOP_POLL_SECS)
        if pidfile.start_token(pid, runner) != token:
            return True, "stopped deliverer %d" % pid
    return False, "deliverer %d did not stop after SIGTERM" % pid


def start(config, environ, popen=subprocess.Popen):
    """Start deliver.py detached; the child pid."""
    state_dir = state.private_dir(config.state_dir)
    out_fd = os.open(state_dir / OUT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                     state.FILE_MODE)
    try:
        source = str(Path(config.source).resolve())
        env = cfgmod.child_env(config, environ)
        env[cfgmod.CONFIG_ENV_VAR] = source
        token_env = config.transport.webhook_token_env
        if token_env is not None and token_env in environ:
            env[token_env] = environ[token_env]  # named by config; the value is never logged or put in argv
        child = popen([sys.executable, "-I", str(DELIVER_PROGRAM), "--config", source],
                      stdin=subprocess.DEVNULL, stdout=out_fd, stderr=out_fd, env=env, start_new_session=True,
                      close_fds=True)
    finally:
        os.close(out_fd)
    return child.pid


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    parser.add_argument("--stop-only", action="store_true", help="stop the running deliverer, start nothing")
    return parser


def main(argv=None, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(argv)

    def body(_argv):
        config = cli.load(args)
        config.require("agent.id", "paths.state_dir")
        ok, what = stop(config.state_dir, cli.runner_for(config))
        stdout.write(what + "\n")
        if not ok:
            stderr.write(cli.ERROR_PREFIX + what + "\n")
            return cli.EXIT_RUNTIME
        if args.stop_only:
            return cli.EXIT_OK
        stdout.write("started deliverer %d\n" % start(config, os.environ))
        return cli.EXIT_OK

    return cli.run_main(body, argv, stderr)


if __name__ == "__main__":
    sys.exit(main())
