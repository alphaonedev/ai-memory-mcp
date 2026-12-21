#!/usr/bin/env python3
"""A2A lane messaging through the ai-memory CLI: register this agent, list its inbox, send a message.

Subcommands:
  register   run `ai-memory agents register` for agent.id with agent.type and agent.capabilities
  inbox      list this agent's inbox (JSON with --format json, else one line per message); every sender is the id
             the sender claimed, shown "(claimed)", and "attested" is always false: the store attests no sender yet
             (issue #9345)
  send       send one message with `ai-memory notify` (payload from --payload, --payload-file or stdin)

Exit codes: 0 done, 1 the ai-memory call failed or answered something unusable, 2 config or usage error.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from a2alib import cli, memory, text as textmod  # noqa: E402

READS = ("agent.id", "agent.type", "agent.capabilities", "agent.id_pattern", "memory.bin", "memory.db",
         "memory.key_dir", "memory.db_passphrase_file", "paths.tmp_dir", "notify.priority", "notify.tier",
         "timing.command_timeout_secs", "timing.inbox_limit")
STDIN_MARK = "-"
FORMATS = ("text", "json")


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("register", help="register this agent")
    inbox = sub.add_parser("inbox", help="list this agent's inbox")
    inbox.add_argument("--limit", type=int, help="rows to read (default timing.inbox_limit)")
    inbox.add_argument("--format", choices=FORMATS, default="text")
    send = sub.add_parser("send", help="send one message")
    send.add_argument("--to", required=True, help="target agent id")
    send.add_argument("--title", required=True)
    body = send.add_mutually_exclusive_group(required=True)
    body.add_argument("--payload")
    body.add_argument("--payload-file", help="file holding the payload ('-' reads stdin)")
    send.add_argument("--priority", type=int)
    send.add_argument("--tier")
    return parser


def read_payload(args, stdin):
    if args.payload is not None:
        return args.payload
    if args.payload_file == STDIN_MARK:
        raw = stdin.buffer.read(memory.MAX_PAYLOAD_BYTES + 1)
    else:
        with open(args.payload_file, "rb") as handle:
            raw = handle.read(memory.MAX_PAYLOAD_BYTES + 1)
    if len(raw) > memory.MAX_PAYLOAD_BYTES:
        raise memory.MemoryError_("payload is larger than %d bytes" % memory.MAX_PAYLOAD_BYTES)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise memory.MemoryError_("payload is not UTF-8") from None


def render_line(message):
    return "%s p%d %s %s: %s" % (textmod.one_line(message.id), message.priority, textmod.one_line(message.created_at),
                                 memory.format_sender(message), textmod.one_line(message.title))


def main(argv=None, stdout=None, stdin=None):
    stdout, stdin = stdout or sys.stdout, stdin or sys.stdin
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "limit", None) is not None and not 1 <= args.limit <= memory.MAX_INBOX_LIMIT:
        parser.error("--limit must be between 1 and %d" % memory.MAX_INBOX_LIMIT)

    def body(_argv):
        config = cli.load(args)
        runner = cli.runner_for(config)
        if args.command == "register":
            memory.run_verb(runner, config, "agents register", memory.register_argv(config))
            stdout.write("registered %s\n" % config.agent_id)
        elif args.command == "inbox":
            messages = memory.read_inbox(runner, config, limit=args.limit)
            if args.format == "json":
                rows = [{"id": m.id, "sender": m.sender, "attested": m.attested, "title": m.title,
                         "content": m.content, "priority": m.priority, "created_at": m.created_at} for m in messages]
                stdout.write(json.dumps({"agent_id": config.agent_id, "count": len(rows), "messages": rows}) + "\n")
            else:
                for message in messages:
                    stdout.write(render_line(message) + "\n")
        else:
            payload = read_payload(args, stdin)
            row_id = memory.send_notify(runner, config, args.to, args.title, payload, args.priority, args.tier)
            stdout.write("sent %s\n" % (row_id or "(no id reported)"))
        return cli.EXIT_OK

    return cli.run_main(body, argv)


if __name__ == "__main__":
    sys.exit(main())
