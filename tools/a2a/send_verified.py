#!/usr/bin/env python3
"""Type one line of text into an agent through the configured transport, only when it is idle, and verify it.

For a pane transport (tmux, tmux-ssh) the pane is read through the agent profile: the text is pasted only when the
prompt is idle (or, with --allow-busy, while the agent is busy and its composer is empty), Enter is pressed and the
composer is read again until the text is gone (timing.enter_tries). Typed-but-unsent text of someone else is never
touched. Other transports send at once. The text is sanitised (no newline or control character) and cut to
timing.pane_limit_chars.

Exit codes: 0 submitted, 1 no pane (the transport cannot be reached) or the send failed (for example text that is
not valid UTF-8: "error: <kind> send failed: text is not valid UTF-8", nothing sent), 2 pasted but not submitted, 3 not idle after
timing.idle_wait_tries reads, 4 submitted while the agent was busy (--allow-busy), 5 the pane cannot be read
(no prompt line found), 64 config or usage error (kept apart from 2, which here means "not submitted").
"""

import dataclasses
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from a2alib import busy, cli, config as cfgmod, text as textmod, transport as tmod  # noqa: E402

READS = ("transport.kind", "transport.target", "transport.tmux_bin", "transport.ssh_bin", "transport.ssh_host",
         "transport.ssh_options", "transport.file_dir", "transport.file_max_pending", "transport.webhook_url",
         "transport.webhook_token_file", "transport.webhook_token_env", "transport.webhook_allow_http",
         "transport.webhook_token_in_clear", "transport.webhook_proxy", "profile.name", "profile.file", "profiles.<name>", "paths.tmp_dir", "timing.pane_limit_chars",
         "timing.capture_limit_chars", "timing.idle_wait_tries", "timing.idle_wait_secs", "timing.settle_secs",
         "timing.enter_tries", "timing.command_timeout_secs")
STDIN_MARK = "-"
MAX_TEXT_BYTES = 4 * 1024 * 1024
CUT_MARK = " [CUT]"
PANE_KINDS = (tmod.TmuxLocal.kind, tmod.TmuxSsh.kind)

SUBMITTED = 0
NO_PANE = 1
NOT_SUBMITTED = 2
NOT_IDLE = 3
SUBMITTED_BUSY = 4
UNREADABLE = 5
USAGE = 64
UNREADABLE_STATES = (busy.PaneState.EMPTY, busy.PaneState.NO_PROMPT)


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="the text to type")
    source.add_argument("--text-file", help="file holding the text ('-' reads stdin)")
    parser.add_argument("--transport", choices=cfgmod.TRANSPORT_KINDS, help="override transport.kind")
    parser.add_argument("--allow-busy", action="store_true",
                        help="also submit while the agent is busy (its composer empty); exit 4")
    return parser


def read_state(target, limit_chars, composer_only=False):
    """The pane state, or None when the pane cannot be captured. composer_only ignores the busy markers, so the
    answer says only whether the composer is empty (IDLE) or holds text (TYPED)."""
    try:
        captured = target.capture()
    except tmod.TransportError:
        return None
    profile = dataclasses.replace(target.profile, busy=()) if composer_only else target.profile
    return busy.classify_pane(captured, profile, limit_chars)


def wait_ready(target, timing, allow_busy, sleep):
    """The last state read: IDLE (or BUSY with an empty composer, with allow_busy) as soon as seen."""
    state = None
    limit = timing["capture_limit_chars"]
    for attempt in range(timing["idle_wait_tries"]):
        if attempt:
            sleep(timing["idle_wait_secs"])
        state = read_state(target, limit)
        if state is None or state is busy.PaneState.IDLE:
            return state
        if allow_busy and state is busy.PaneState.BUSY:
            if read_state(target, limit, composer_only=True) is busy.PaneState.IDLE:
                return state
    return state


def submit(target, text, timing, sleep):
    """Paste, Enter, then re-read the composer until it is empty; True when the text left the composer."""
    target.paste(text)
    sleep(timing["settle_secs"])
    target.press_enter()
    for attempt in range(timing["enter_tries"]):
        sleep(timing["settle_secs"])
        state = read_state(target, timing["capture_limit_chars"], composer_only=True)
        if state is None:
            return False
        if state is not busy.PaneState.TYPED:
            return True
        if attempt + 1 < timing["enter_tries"]:
            target.press_enter()
    return False


def send_verified(target, text, timing, allow_busy=False, sleep=time.sleep):
    """One verified send; the exit code."""
    text = textmod.cut(textmod.sanitize(text), timing["pane_limit_chars"], CUT_MARK)
    if target.kind not in PANE_KINDS:
        target.send(text)
        return SUBMITTED
    state = wait_ready(target, timing, allow_busy, sleep)
    if state is None:
        return NO_PANE
    if state in UNREADABLE_STATES:
        return UNREADABLE
    if state is busy.PaneState.IDLE:
        return SUBMITTED if submit(target, text, timing, sleep) else NOT_SUBMITTED
    if state is busy.PaneState.BUSY and allow_busy:
        return SUBMITTED_BUSY if submit(target, text, timing, sleep) else NOT_SUBMITTED
    return NOT_IDLE


def read_text(args, stdin):
    if args.text is not None:
        return args.text
    if args.text_file == STDIN_MARK:
        raw = stdin.buffer.read(MAX_TEXT_BYTES + 1)
    else:
        with open(args.text_file, "rb") as handle:
            raw = handle.read(MAX_TEXT_BYTES + 1)
    if len(raw) > MAX_TEXT_BYTES:
        raise cfgmod.ConfigError("usage error: the text is larger than %d bytes" % MAX_TEXT_BYTES)
    return raw.decode("utf-8", "replace")


def main(argv=None, stdin=None, stderr=None):
    stdin, stderr = stdin or sys.stdin, stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return USAGE if exc.code == cli.EXIT_CONFIG else exc.code

    def body(_argv):
        config = cli.load(args)
        target = tmod.build_transport(config, kind=args.transport, runner=cli.runner_for(config))
        code = send_verified(target, read_text(args, stdin), config.timing, args.allow_busy)
        if code not in (SUBMITTED, SUBMITTED_BUSY):
            stderr.write("send_verified: exit %d\n" % code)
        return code

    return cli.run_main(body, argv, stderr, config_code=USAGE)


if __name__ == "__main__":
    sys.exit(main())
