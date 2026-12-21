#!/usr/bin/env python3
"""Send the whole of one UTF-8 text file to another agent as the payload of one `ai-memory notify`.

Exit codes: 0 sent, 1 the notify call failed (also when an argument such as the title cannot be encoded for the
operating system: "error: notify failed: runner error: an argument cannot be encoded for the operating system"),
2 config or usage error, 3 the file cannot be read, is larger than the payload limit or is not UTF-8 (nothing is
sent).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from a2alib import cli, memory  # noqa: E402

READS = ("agent.id", "agent.id_pattern", "memory.bin", "memory.db", "memory.key_dir", "memory.db_passphrase_file",
         "paths.tmp_dir", "notify.priority", "notify.tier", "timing.command_timeout_secs")
EXIT_BAD_FILE = 3


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    parser.add_argument("--to", required=True, help="target agent id")
    parser.add_argument("--title", help="message title (default: the file name)")
    parser.add_argument("--file", required=True, help="the text file to send")
    parser.add_argument("--priority", type=int)
    parser.add_argument("--tier")
    return parser


def read_text(path):
    """(text, None) or (None, reason) for the file at `path`."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(memory.MAX_PAYLOAD_BYTES + 1)
    except OSError as exc:
        return None, "cannot read %s: %s" % (path, exc.strerror)
    if len(raw) > memory.MAX_PAYLOAD_BYTES:
        return None, "%s is larger than %d bytes" % (path, memory.MAX_PAYLOAD_BYTES)
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "%s is not UTF-8 text" % path


def main(argv=None, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(argv)

    def body(_argv):
        config = cli.load(args)
        payload, reason = read_text(args.file)
        if payload is None:
            stderr.write(cli.ERROR_PREFIX + reason + "\n")
            return EXIT_BAD_FILE
        title = args.title or Path(args.file).name
        row_id = memory.send_notify(cli.runner_for(config), config, args.to, title, payload, args.priority,
                                    args.tier)
        stdout.write("sent %s (%d bytes)\n" % (row_id or "(no id reported)", len(payload.encode("utf-8"))))
        return cli.EXIT_OK

    return cli.run_main(body, argv, stderr)


if __name__ == "__main__":
    sys.exit(main())
