#!/usr/bin/env python3
"""Read this agent's inbox: --list prints one line per message, --id prints one message whole.

The sender shown is the id the sender claimed, tagged "(claimed)": the store attests no sender yet (issue #9345).
Control characters in message text are replaced by spaces (newlines and tabs are kept for --id).
The deliverer deletes (archives) each row once handled and holds a private copy under <paths.state_dir>/held; --id
reads that copy when the inbox no longer lists the row, so a cut notice's pointer still answers.

Exit codes: 0 done, 1 the inbox call failed or a held copy is corrupt, 2 config or usage error, 3 no message with
that id.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from a2alib import cli, held, memory, text as textmod  # noqa: E402

READS = ("agent.id", "agent.id_pattern", "memory.bin", "memory.db", "memory.key_dir", "memory.db_passphrase_file",
         "paths.state_dir", "paths.tmp_dir", "timing.command_timeout_secs", "timing.inbox_limit")
EXIT_NOT_FOUND = 3


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--id", help="print the message with this id, whole")
    mode.add_argument("--list", action="store_true", help="print one line per message")
    return parser


def render_whole(message):
    return "\n".join([
        "id: %s" % textmod.one_line(message.id),
        "from: %s" % memory.format_sender(message),
        "priority: %d" % message.priority,
        "created_at: %s" % textmod.one_line(message.created_at),
        "title: %s" % textmod.one_line(message.title),
        "",
        textmod.sanitize_multiline(message.content),
    ])


def main(argv=None, stdout=None, stderr=None):
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(argv)

    def body(_argv):
        config = cli.load(args)
        messages = memory.read_inbox(cli.runner_for(config), config)
        if args.list:
            for message in messages:
                stdout.write("%s p%d %s: %s\n" % (textmod.one_line(message.id), message.priority,
                                                  memory.format_sender(message), textmod.one_line(message.title)))
            return cli.EXIT_OK
        found = next((m for m in messages if m.id == args.id), None)
        if found is None and config.state_dir is not None:
            found = held.find(config.state_dir, args.id)
        if found is None:
            stderr.write(cli.ERROR_PREFIX + "no message with id %s in the inbox or among held messages\n"
                         % textmod.one_line(args.id))
            return EXIT_NOT_FOUND
        stdout.write(render_whole(found) + "\n")
        return cli.EXIT_OK

    return cli.run_main(body, argv, stderr)


if __name__ == "__main__":
    sys.exit(main())
