# A2A helper tools

Small Python programs that let any AI agent (any vendor, any terminal or none) send and receive ai-memory A2A
messages. They need Python 3.12 or newer and nothing outside the standard library. Each program reads one config
file, named by `--config` or the `A2A_CONFIG` environment variable. No host name, path, agent id, address, port, key
or token is written in the source: every deployment value comes from that file or from the environment.

| Program | What it does |
|---|---|
| `a2a_lane.py register` | register this agent (`ai-memory agents register`) |
| `a2a_lane.py send` | send one message (`ai-memory notify`) |
| `a2a_lane.py inbox` | list this agent's inbox, as text or JSON |
| `send_file.py` | send a UTF-8 file as one message |
| `inbox_read.py` | print one inbox message whole, by id |
| `send_verified.py` | type one line into an idle agent and check that it was submitted |
| `deliver.py` | the deliverer: hand each new inbox message to the agent through one transport |
| `restart.py` | stop the running deliverer (pid plus start-time check) and start it again |

Every program has `--help`, which lists each config key it reads. The exit codes are the same everywhere:
0 is success, 1 is a runtime failure and 2 is a config or usage error. `send_file.py` and `inbox_read.py` add
3 (unreadable file, unknown id). `send_verified.py` uses its own codes, listed in its `--help`. Text that cannot be
encoded as UTF-8 (a lone surrogate) is refused before anything is sent: `error: <kind> send failed: text is not
valid UTF-8` (exit 1), and a command argument the operating system cannot take is `error: ... runner error: an
argument cannot be encoded for the operating system` (exit 1).

## Config schema

TOML. A path ending in `.json` is read as JSON instead, with the same tables. An unknown section or key is an error.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `agent.id` | string | none | this agent's id; it must fully match `agent.id_pattern` |
| `agent.type` | string | `agent` | passed to `agents register` |
| `agent.capabilities` | list of strings | `[]` | passed to `agents register` |
| `agent.id_pattern` | regex | `[A-Za-z0-9][A-Za-z0-9:._@-]{0,127}` | every agent id (own and target) must match it |
| `memory.bin` | string | `ai-memory` | the ai-memory binary |
| `memory.db` | absolute path | none | passed as `--db` |
| `memory.key_dir` | absolute path | none | exported as `AI_MEMORY_KEY_DIR` |
| `memory.db_passphrase_file` | absolute path | none | passed as `--db-passphrase-file` (the path, never the value) |
| `paths.state_dir` | absolute path | none | seen ids, held copies, digest queue, pid file, logs (mode 0700) |
| `paths.tmp_dir` | absolute path | none | triage scratch files and the children's `TMPDIR` |
| `transport.kind` | string | `stdout` | `file`, `stdout`, `tmux`, `tmux-ssh` or `webhook` |
| `transport.target` | string | none | tmux pane target |
| `transport.tmux_bin` | string | `tmux` | tmux binary |
| `transport.ssh_bin` | string | `ssh` | ssh binary |
| `transport.ssh_host` | string | none | ssh destination for `tmux-ssh`; may not start with `-` |
| `transport.ssh_options` | list of strings | `[]` | extra ssh arguments, one per item |
| `transport.file_dir` | absolute path | none | directory for the `file` transport |
| `transport.file_max_pending` | integer | 100 | the file channel reads busy at this many unread files |
| `transport.webhook_url` | string | none | https URL; credentials, whitespace and control characters are refused |
| `transport.webhook_token_file` | absolute path | none | file holding the bearer token |
| `transport.webhook_token_env` | string | none | name of the variable holding the bearer token |
| `transport.webhook_allow_http` | bool | false | allow a plain `http` URL |
| `transport.webhook_token_in_clear` | bool | false | required with an `http` URL and a token: accepts that the token crosses the network in clear text |
| `transport.webhook_proxy` | string | none | `http` or `https` proxy URL; environment proxy variables are never used |
| `profile.name` | string | none | the agent profile that reads the pane (`tmux`, `tmux-ssh`) |
| `profile.file` | absolute path | none | a file of `[profiles.<name>]` tables (see `examples/profiles.toml`) |
| `profiles.<name>` | table | none | an inline profile: `busy_patterns`, `prompt_patterns`, `placeholder_patterns`, `echo_patterns`, `tail_lines`, `footer_lines` (0..50, default 3) |
| `triage.kind` | string | `none` | `none`, `jev` or `command` |
| `triage.command` | list of strings | `[]` | the triage program's argv |
| `triage.confidence_floor` | number 0..1 | 0.8 | a status answer below it is delivered at once |
| `triage.noise_floor` | number 0..1 | 0.85 | a noise answer at or above it is logged, not typed |
| `authority.senders` | list of strings | `[]` | inert until the store attests senders (issue #9345); no sender skips triage |
| `authority.bypass_leads` | list of strings | `[]` | title leads (whole words, any case) that skip triage |
| `authority.bypass_priority` | integer 1..10 | none | priorities at or above it skip triage |
| `notify.priority` | integer 1..10 | 5 | default send priority |
| `notify.tier` | string | `mid` | default send tier: `short`, `mid` or `long` |
| `timing.*` | number | see `--help` | bounds and waits; each has a fixed lower and upper limit |

`paths.state_dir`, `paths.tmp_dir` and `transport.file_dir` are refused under `/tmp`, `/var/tmp`, `/private/tmp`,
`/dev/shm` and `/run`, before and after symlinks are followed. A private directory the tools find already there
(`paths.state_dir`, `transport.file_dir`, the held copies) is refused when it is a symlink or not a directory, when
another user owns it, or when its mode is wider than 0700; it is never repaired silently.

### Pane state

A profile reads busy markers only in the status region of the pane, not in the transcript: a message that names a
marker is echoed into the pane and must not make an idle agent look busy. The region is the lines below the last
prompt line plus at most `footer_lines` lines above it that hold a letter or digit (blank lines and box borders are
skipped). The walk upward stops at a line an `echo_patterns` pattern matches (the agent's echo of a message) or at an
earlier prompt line. With no prompt on screen the region is the last `footer_lines` text lines.

### Child processes

Every child (ai-memory, tmux, ssh, a triage program) runs in its own process group with a timeout. On a timeout, or
when the child exits but something it started still holds its output open, the whole group is killed and every pipe
is closed. An ssh connection shared through `ControlMaster`/`ControlPersist` lives outside that group: use
`ControlPersist=no` (or no control master) in `transport.ssh_options` if you need the kill to reach the remote side.

### Secrets

A secret is only ever named by the file or the variable that holds it: `memory.db_passphrase_file`,
`transport.webhook_token_file` or `transport.webhook_token_env`. The tools read it at the point of use. They never
log it, print it, put it in an error message or pass it on a command line.

### Triage

Triage is optional and advisory. With `triage.kind = "none"` every message is delivered. With `jev` the deliverer
runs `triage.command` with `--state-file`, `--questions` and `--format json` (scratch files in `paths.tmp_dir`,
removed afterwards). With `command` it writes `{"state": ..., "question": ...}` to the program's stdin and reads
`{"choice": "action"|"status"|"noise", "confidence": 0..1}`. A triage program that is missing, fails, times out,
answers badly or is unsure always means "deliver". Status answers are folded into one digest line; noise answers are
recorded in `noise.log` in the state directory by id, sender, length and hash (see Logs and suspicious messages).

### Sender authority

The sender shown in a notice is the inbox row's `from` field: the `--agent-id` the sender passed to `notify`. The
store does not attest it (no inbox row field says a sender was verified; issue #9345 tracks a signed `notify`), so
every sender is shown with ` (claimed)` and authority fails closed: no sender skips triage, whatever
`authority.senders` lists and whatever extra field a row carries. A row whose `from` disagrees with its `agent_id`,
`metadata.agent_id` or `from_agent_id` is shown with sender `?`. Title leads and priorities still skip triage
(`authority.bypass_leads`, `authority.bypass_priority`); a sender can set both, so they only make delivery louder,
never quieter.

### Delivery state

Each message is sent at most once, and handled messages never hide newer ones:

- `ai-memory inbox` lists priority first, then newest first, at most `timing.inbox_limit` rows, with no offset and
  no read marker (`--unread-only` narrows nothing, so the tools do not pass it). A handled row would stay listed
  for ever, so the deliverer acknowledges it: it holds a private copy under `<paths.state_dir>/held` (mode 0600,
  the newest 200 kept, file names are a digest of the id), then runs `ai-memory delete <id>`, which archives the
  row (it stays restorable). No row is deleted without a held copy.
- The id goes into `seen.json` before the delete. A refused delete is logged once (`ack-failed`) and retried each
  round; the id stays seen, so the message is never sent twice.
- `seen.json` keeps at most `timing.seen_max_ids` ids and drops the oldest ids the inbox no longer lists first.
  `timing.seen_max_ids` below `timing.inbox_limit` is refused at load, so every listed id always fits.
- `inbox_read.py --id <id>` reads the held copy when the inbox no longer lists the row, so the pointer in a cut
  notice still answers.

### Logs and suspicious messages

Triage and logs never see a suspicious body. No tool masks secrets inside a message any more; a message that might
hold one is kept away from every place it could leak instead.

- **Logs hold metadata only.** `deliver.log`, `noise.log`, every error line and every stderr diagnostic name a
  message by its id, its claimed sender, the byte length and the first 12 hex digits of the SHA-256 of its title, a
  newline and its content (UTF-8), plus the decision and its reason. No part of the title or body is ever logged and
  no option turns body logging on. To read a message, use `inbox_read.py --id <id>`; the hash lets an operator match
  a log line to a message without the log holding its text.
- **A suspicious message is withheld from triage.** Before a triage hook runs, the title and body pass a credential
  detector (`a2alib/suspicion.py`). It normalises first, then matches. Normalising runs six steps in order: decode
  (NFKC, percent escapes and HTML character references, repeated at most 4 times), remove invisible characters
  (zero-width, soft hyphen, bidirectional and other format or control characters), remove combining marks, map
  look-alike letters to Latin ones, join a word split by a line break or a hyphen and a line break, and join a word
  spaced out letter by letter. Matching then looks for an indicator word (password, secret, token and key words in
  English and in the other languages of the `VOCABULARY` table in `a2alib/suspicion.py`; PIN, OTP, MFA, passcode
  and login next to a value; mnemonic and seed phrase words), key armour, a command-line credential flag (`-p<value>`, `-u`, `-H`, `--password` and the like),
  URL userinfo, a known key prefix, and a generated-looking value (20 or more token characters mixing digits,
  upper-case and lower-case letters, or 10 or more of all three that change class, on average, at least once
  every second character). A flagged message,
  or one the detector fails on, is not sent to the hook: it is delivered at once with the reason
  `triage: withheld (suspicion)`. It is never dropped.
- **Fail closed.** A body that is not valid Unicode, longer than 262,144 characters, longer than four times that once
  decoded, still changing after the last decode pass, or not checked within 5 seconds is withheld, and so is a body
  the detector raises on.
- **Why withhold rather than mask.** The hook is an external program whose input may be logged or kept by someone
  else, and masking has to find every form a secret can take. The detector only has to suspect one. Over-withholding
  costs only a triage decision, since a withheld message is delivered: in the test corpus of 70 ordinary status
  messages 4 are withheld (5.7 percent), each for a credential word used as a word ("password policy", "bearer",
  "max_tokens") or the flag `-p`.
- **Bounds.** Every step is one linear pass and the module uses no regular expression (a test forbids importing
  one). Every pair of 16 character classes repeated to 200,000 characters is checked inside the test ceiling, and
  the triage state is cut to `TRIAGE_STATE_CHARS` before it is written.

#### What the detector cannot catch

Each of these is let through, with one test row apiece (`LIMIT_ROWS` in `tests/test_suspicion.py`).

- A bare value with no indicator word, flag or armour beside it: a short password ("use Hx7q2 for it"), a value in
  one letter case or in hex, or a generated value shorter than 10 characters.
- A short indicator word followed by a value with no digit and no case change ("pass hunter").
- A seed or recovery phrase with no phrase word beside it.
- A message encoded or encrypted as a whole by anything other than percent escapes and HTML references: base64 of a
  short message, rot13, a cipher.
- An indicator word in a language or script the vocabulary table does not hold, or written with a look-alike letter
  the table does not map and no Latin letter beside it.
- **Transport is unchanged.** The notice a transport delivers carries the message as before; only triage and the
  logs are kept from it.

## Transports, one worked example each

The common part of each example:

```toml
[agent]
id = "builder-1"

[memory]
db = "/srv/agents/a2a.db"

[paths]
state_dir = "/srv/agents/builder-1/state"
tmp_dir = "/srv/agents/builder-1/tmp"
```

### `tmux`: an agent in a tmux pane on this host

```toml
[transport]
kind = "tmux"
target = "work:0.1"

[profile]
name = "claude-code"
file = "/srv/agents/profiles.toml"
```

`python3 -I deliver.py --config builder-1.toml` types `[A2A] from <sender> p<prio> id <id>: <title> | <content>`
into pane `work:0.1` when the pane reads idle. The text goes in through a tmux paste buffer on stdin, never as a
command argument, and is pasted only into an empty composer.

### `tmux-ssh`: an agent in a tmux pane on another host

```toml
[transport]
kind = "tmux-ssh"
target = "work:0.1"
ssh_host = "build-peer"               # a Host alias from your ssh config
ssh_options = ["-o", "BatchMode=yes"]

[profile]
name = "codex"
file = "/srv/agents/profiles.toml"
```

The local command is `ssh <options> -- build-peer '<quoted tmux command>'`. Every value in the remote command is
quoted with `shlex`, and message text only travels on stdin.

### `file`: an agent that reads a directory

```toml
[transport]
kind = "file"
file_dir = "/srv/agents/builder-1/inbox"
file_max_pending = 50
```

Each notice is one `*.msg` file (mode 0600, written atomically). The agent deletes a file once it has read it. When
50 files are waiting, the channel reads busy and the deliverer holds back.

### `stdout`: a supervisor that reads a pipe

```toml
[transport]
kind = "stdout"
```

`python3 -I deliver.py --config builder-1.toml --once` prints one notice per line and exits; without `--once` it
keeps polling. Useful for a process supervisor, a log or a test.

### `webhook`: a chat or HTTP endpoint

```toml
[transport]
kind = "webhook"
webhook_url = "https://hooks.example.net/a2a/builder-1"
webhook_token_env = "BUILDER1_WEBHOOK_TOKEN"
```

Each notice is POSTed as `{"text": "..."}` with `Authorization: Bearer <token>` when a token is configured.
Redirects are not followed (the token never goes to a host the config did not name). The URL comes only from the
config file, never from a message. The whole request has one deadline, `timing.command_timeout_secs`: a server that
answers slowly but steadily still fails at that deadline (`webhook send failed: no answer within <n> s`). The
deadline shuts open connections down, but it cannot interrupt a connect still in progress: that request runs on to
the socket timeout and can reach the endpoint after the send was reported failed. The next round sends the notice
again, so webhook delivery is at-least-once: a slow endpoint may receive the same notice twice, never zero times. Proxy
variables in the environment (`http_proxy`, `https_proxy` and their upper-case forms) are ignored; set
`transport.webhook_proxy` to use a proxy. A plain `http` URL with a token is refused unless
`transport.webhook_token_in_clear = true` states that the token may cross the network unencrypted.

`deliver.py` keeps running through a failed round (it logs `round-failed` and tries again after
`timing.poll_sleep_secs`). SIGTERM or SIGINT stops it: a wait between rounds ends at once, a running round finishes
first, then `stopped` is logged, the pid file is removed and the exit code is 0.

## Sending

```sh
python3 -I a2a_lane.py --config builder-1.toml send --to reviewer-2 --title "READY 1234" --payload "head abc123"
python3 -I send_file.py --config builder-1.toml --to reviewer-2 --title "report" --file /srv/agents/report.md
python3 -I a2a_lane.py --config builder-1.toml inbox --format json
python3 -I inbox_read.py --config builder-1.toml --id <message id>
```

Sending runs `ai-memory notify` with the sender from `agent.id`. Every value is a separate argument; nothing is run
through a shell.

## Tests

```sh
python3 -I -m unittest discover -s tools/a2a/tests -t tools/a2a
```

The suite includes a source ratchet (`tests/literal_allowlist.json`). Every file under `tools/a2a` is covered, tests and
examples included. Each literal, comment, call, import and string or number assembly is listed as a site: the file,
the enclosing function or class, the AST node kind and the value, with a count. So a host, a path, a port or a token
cannot slip in, even when it is assembled from fragments that are allowed elsewhere. A non-Python file is listed by
its lines. Some forms are refused even if listed:

- `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `eval` and `exec`;
- any `shell=` other than `shell=False`;
- `socket` outside the webhook module;
- importing the test or example tree from shipped code.

Only interpreter bytecode inside `__pycache__` and the allowlist file itself are left out, each with its reason. After
a reviewed change, rebuild the `files` table from the tree and review its diff.
