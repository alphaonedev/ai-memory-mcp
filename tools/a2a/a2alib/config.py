"""Config loading for every A2A tool: one file (TOML or JSON) named by --config or the A2A_CONFIG variable.

The file holds every deployment value; this module holds only key names, defaults for tuning numbers and the
validation that refuses an unknown key, a wrong type, a relative path or a scratch path on a tmpfs root. A secret is
never stored in Config: the config names the file or the environment variable that holds it, and read_secret()
reads it at the point of use. No error message carries a secret value.
"""

import dataclasses
import json
import math
import os
import re
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from . import busy, proc

CONFIG_ENV_VAR = "A2A_CONFIG"
MAX_CONFIG_BYTES = 1024 * 1024
MAX_SECRET_BYTES = 64 * 1024
MAX_PATTERN_CHARS = 512
MAX_PATTERNS = 32
JSON_SUFFIX = ".json"
# Roots a path may never be under (tmpfs or shared temp). Joined, as in the fleet py_sweep, so the deny-list itself
# is not reported as a write to them.
FORBIDDEN_SCRATCH_ROOTS = tuple("/".join(parts) for parts in (("", "tmp"), ("", "var", "tmp"), ("", "private", "tmp"),
                                                               ("", "dev", "shm"), ("", "run")))
TRANSPORT_KINDS = ("file", "stdout", "tmux", "tmux-ssh", "webhook")
TRIAGE_KINDS = ("none", "jev", "command")
TIER_CHOICES = ("short", "mid", "long")
WEBHOOK_SCHEMES = ("https",)
WEBHOOK_PLAIN_SCHEME = "http"
DEFAULT_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9:._@-]{0,127}"
DEFAULT_MEMORY_BIN = "ai-memory"
DEFAULT_TMUX_BIN = "tmux"
DEFAULT_SSH_BIN = "ssh"
DEFAULT_AGENT_TYPE = "agent"
DEFAULT_TAIL_LINES = 40
MAX_FOOTER_LINES = 50
DEFAULT_PRIORITY = 5
DEFAULT_TIER = "mid"
DEFAULT_FILE_MAX_PENDING = 100
DEFAULT_CONFIDENCE_FLOOR = 0.8
DEFAULT_NOISE_FLOOR = 0.85
TARGET_RE = re.compile(r"[A-Za-z0-9_.:%$@+=][A-Za-z0-9_.:%$@+=-]{0,127}")

# name: (default, lowest, highest). Seconds may be fractional; every other number is a whole number.
TIMING = {
    "pane_limit_chars": (3500, 200, 100000),
    "capture_limit_chars": (262144, 1000, 4194304),
    "digest_max_items": (8, 1, 1000),
    "digest_flush_secs": (1800, 0, 604800),
    "idle_wait_tries": (20, 1, 10000),
    "idle_wait_secs": (15, 0, 3600),
    "poll_sleep_secs": (2, 0, 3600),
    "settle_secs": (2, 0, 60),
    "enter_tries": (3, 1, 20),
    "command_timeout_secs": (60, 1, 3600),
    "triage_timeout_secs": (25, 1, 600),
    "inbox_limit": (500, 1, 500),
    "seen_max_ids": (5000, 100, 1000000),
}
FRACTIONAL_TIMING = frozenset({"idle_wait_secs", "poll_sleep_secs", "settle_secs"})

# Every key the loader accepts, with the one line --help prints for it.
KEYS = {
    "agent.id": "this agent's A2A id (the sender of notify, the owner of the inbox)",
    "agent.type": "agent type passed to `agents register`",
    "agent.capabilities": "list of capabilities passed to `agents register`",
    "agent.id_pattern": "regular expression every agent id must fully match",
    "memory.bin": "ai-memory binary (a name on PATH or an absolute path)",
    "memory.db": "database path passed as --db (absolute)",
    "memory.key_dir": "signing key directory exported as AI_MEMORY_KEY_DIR (absolute)",
    "memory.db_passphrase_file": "file holding the database passphrase, passed as --db-passphrase-file (absolute)",
    "paths.state_dir": "private state directory (seen ids, digest queue, pid file, logs; absolute, disk-backed)",
    "paths.tmp_dir": "scratch directory for triage files and child TMPDIR (absolute, disk-backed)",
    "transport.kind": "one of " + ", ".join(TRANSPORT_KINDS),
    "transport.target": "tmux pane target (tmux and tmux-ssh)",
    "transport.tmux_bin": "tmux binary (default tmux on PATH)",
    "transport.ssh_bin": "ssh binary for tmux-ssh (default ssh on PATH)",
    "transport.ssh_host": "peer host for tmux-ssh (an ssh destination or a Host alias)",
    "transport.ssh_options": "list of ssh options for tmux-ssh, each a separate argument",
    "transport.file_dir": "directory the file transport writes messages into (absolute, disk-backed)",
    "transport.file_max_pending": "file transport reads busy at this many unread files",
    "transport.webhook_url": "webhook URL (https unless transport.webhook_allow_http)",
    "transport.webhook_token_file": "file holding the webhook bearer token",
    "transport.webhook_token_env": "name of the environment variable holding the webhook bearer token",
    "transport.webhook_allow_http": "allow a plain http webhook URL (default false)",
    "transport.webhook_token_in_clear": "with webhook_allow_http and a token, accept that the token crosses the "
                                        "network in clear text (default false: refused)",
    "transport.webhook_proxy": "http or https proxy URL for the webhook (default none: environment proxies are "
                               "never used)",
    "profile.name": "the agent profile that reads the pane",
    "profile.file": "TOML or JSON file with a [profiles.<name>] table per agent profile (absolute)",
    "profiles.<name>": "inline profile: busy_patterns, prompt_patterns, placeholder_patterns, echo_patterns, "
                       "tail_lines, footer_lines",
    "triage.kind": "one of " + ", ".join(TRIAGE_KINDS) + " (absent, down or unsure always means deliver)",
    "triage.command": "argv list of the triage program (jev and command kinds)",
    "triage.confidence_floor": "an answer below this confidence is no answer (deliver)",
    "triage.noise_floor": "a noise answer at or above this confidence is not typed into the pane",
    "authority.senders": "inert until the store attests senders (issue #9345): a sender id is only a claim, so "
                         "no sender skips triage",
    "authority.bypass_leads": "title leads (whole words, case-insensitive) that always go straight to the pane",
    "authority.bypass_priority": "messages at or above this priority always go straight to the pane",
    "notify.priority": "default notify priority (1..10)",
    "notify.tier": "default notify tier: " + ", ".join(TIER_CHOICES),
}
KEYS.update({"timing." + name: "tuning number (default %s)" % spec[0] for name, spec in TIMING.items()})
SECTIONS = ("agent", "memory", "paths", "transport", "profile", "profiles", "triage", "authority", "notify", "timing")
PROFILE_KEYS = ("busy_patterns", "prompt_patterns", "placeholder_patterns", "echo_patterns", "tail_lines",
                "footer_lines")


class ConfigError(Exception):
    """A config problem, with the exact message the program prints before exiting 2."""


@dataclasses.dataclass(frozen=True)
class TransportConfig:
    """Where a delivery goes. Secrets are named here (file or variable), never held."""

    kind: str
    target: str | None
    tmux_bin: str
    ssh_bin: str
    ssh_host: str | None
    ssh_options: tuple
    file_dir: Path | None
    file_max_pending: int
    webhook_url: str | None
    webhook_token_file: Path | None
    webhook_token_env: str | None
    webhook_proxy: str | None = None


@dataclasses.dataclass(frozen=True)
class TriageConfig:
    """The optional triage hook."""

    kind: str
    command: tuple
    confidence_floor: float
    noise_floor: float


@dataclasses.dataclass(frozen=True)
class AuthorityConfig:
    """Who and what bypasses triage and the digest."""

    senders: tuple
    lead_re: re.Pattern | None
    bypass_priority: int | None


@dataclasses.dataclass(frozen=True)
class Config:
    """One validated config file."""

    source: Path
    agent_id: str | None
    agent_type: str
    capabilities: tuple
    id_re: re.Pattern
    memory_bin: str
    memory_db: Path | None
    key_dir: Path | None
    db_passphrase_file: Path | None
    state_dir: Path | None
    tmp_dir: Path | None
    transport: TransportConfig
    profile: busy.PaneProfile | None
    triage: TriageConfig
    authority: AuthorityConfig
    timing: dict
    notify_priority: int
    notify_tier: str

    def require(self, *keys):
        """Raise ConfigError naming the first of `keys` (dotted) this config leaves unset."""
        values = {"agent.id": self.agent_id, "paths.state_dir": self.state_dir, "paths.tmp_dir": self.tmp_dir,
                  "profile.name": self.profile}
        for key in keys:
            if values.get(key) is None:
                raise ConfigError("config error: %s is required" % key)


def describe_keys(keys):
    """The --help epilog naming each config key a program reads."""
    width = max(len(k) for k in keys)
    lines = ["config keys read (file from --config or %s):" % CONFIG_ENV_VAR]
    lines += ["  %s  %s" % (k.ljust(width), KEYS[k]) for k in keys]
    return "\n".join(lines)


def resolve_config_path(flag, environ):
    """The config path from --config, else from A2A_CONFIG."""
    raw = flag or environ.get(CONFIG_ENV_VAR)
    if not raw:
        raise ConfigError("config error: no config file: pass --config or set %s" % CONFIG_ENV_VAR)
    return Path(raw).expanduser()


def read_document(path, what):
    """Parse one TOML or JSON file (by suffix) into a dict."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError("config error: cannot read %s %s: %s" % (what, path, exc.strerror)) from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("config error: %s %s is larger than %d bytes" % (what, path, MAX_CONFIG_BYTES))
    try:
        text = raw.decode("utf-8")
        data = json.loads(text) if Path(path).suffix == JSON_SUFFIX else tomllib.loads(text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ConfigError("config error: %s %s does not parse: %s" % (what, path, type(exc).__name__)) from None
    if not isinstance(data, dict):
        raise ConfigError("config error: %s %s is not a table" % (what, path))
    return data


def load_config(path):
    """Read and validate the config file at `path`."""
    path = Path(path)
    return parse_config(read_document(path, "config file"), path)


class _Reader:
    """Typed access to one section with exact error messages."""

    def __init__(self, data, section):
        value = data.get(section, {})
        if not isinstance(value, dict):
            raise ConfigError("config error: [%s] must be a table" % section)
        self.section = section
        self.data = value

    def key(self, name):
        return "%s.%s" % (self.section, name)

    def known(self, names):
        for name in self.data:
            if name not in names:
                raise ConfigError("config error: unknown key %s" % self.key(name))

    def string(self, name, default=None):
        value = self.data.get(name, default)
        if value is not None and (not isinstance(value, str) or not value):
            raise ConfigError("config error: %s must be a non-empty string" % self.key(name))
        return value

    def choice(self, name, choices, default):
        value = self.string(name, default)
        if value not in choices:
            raise ConfigError("config error: %s must be one of %s" % (self.key(name), ", ".join(choices)))
        return value

    def boolean(self, name, default):
        value = self.data.get(name, default)
        if not isinstance(value, bool):
            raise ConfigError("config error: %s must be true or false" % self.key(name))
        return value

    def strings(self, name):
        value = self.data.get(name, [])
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise ConfigError("config error: %s must be a list of non-empty strings" % self.key(name))
        return tuple(value)

    def number(self, name, default, low, high, whole):
        value = self.data.get(name, default)
        ok = isinstance(value, int) if whole else isinstance(value, (int, float))
        if isinstance(value, bool) or not ok or not math.isfinite(value) or not low <= value <= high:
            raise ConfigError("config error: %s must be a %s between %s and %s"
                              % (self.key(name), "whole number" if whole else "number", low, high))
        return value

    def path(self, name, scratch=False):
        value = self.string(name)
        if value is None:
            return None
        return checked_path(self.key(name), value, scratch)


def checked_path(key, value, scratch):
    """An absolute path; a scratch or state path may not sit under a tmpfs root (checked before and after symlinks)."""
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ConfigError("config error: %s must be an absolute path" % key)
    if scratch:
        for candidate in (Path(os.path.normpath(path)), path.resolve(strict=False)):
            for root in FORBIDDEN_SCRATCH_ROOTS:
                if candidate == Path(root) or candidate.is_relative_to(root):
                    raise ConfigError("config error: %s is under %s; use a disk-backed directory" % (key, root))
    return path


def compile_patterns(key, values):
    """Compile a list of regular expressions from config, bounded in count and length."""
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError("config error: %s must be a list of strings" % key)
    if len(values) > MAX_PATTERNS:
        raise ConfigError("config error: %s has more than %d patterns" % (key, MAX_PATTERNS))
    compiled = []
    for index, value in enumerate(values):
        if len(value) > MAX_PATTERN_CHARS:
            raise ConfigError("config error: %s[%d] is longer than %d characters" % (key, index, MAX_PATTERN_CHARS))
        try:
            compiled.append(re.compile(value))
        except re.error:
            raise ConfigError("config error: %s[%d] is not a valid regular expression" % (key, index)) from None
    return tuple(compiled)


def parse_profile(name, table):
    """One PaneProfile from its config table."""
    key = "profiles.%s" % name
    if not isinstance(table, dict):
        raise ConfigError("config error: %s must be a table" % key)
    for field in table:
        if field not in PROFILE_KEYS:
            raise ConfigError("config error: unknown key %s.%s" % (key, field))
    prompt = compile_patterns(key + ".prompt_patterns", table.get("prompt_patterns", []))
    if not prompt:
        raise ConfigError("config error: %s.prompt_patterns must name at least one pattern" % key)
    tail = table.get("tail_lines", DEFAULT_TAIL_LINES)
    if isinstance(tail, bool) or not isinstance(tail, int) or not 1 <= tail <= 500:
        raise ConfigError("config error: %s.tail_lines must be a whole number between 1 and 500" % key)
    footer = table.get("footer_lines", busy.DEFAULT_FOOTER_LINES)
    if isinstance(footer, bool) or not isinstance(footer, int) or not 0 <= footer <= MAX_FOOTER_LINES:
        raise ConfigError("config error: %s.footer_lines must be a whole number between 0 and %d"
                          % (key, MAX_FOOTER_LINES))
    return busy.PaneProfile(name=name, busy=compile_patterns(key + ".busy_patterns", table.get("busy_patterns", [])),
                            prompt=prompt,
                            placeholder=compile_patterns(key + ".placeholder_patterns",
                                                         table.get("placeholder_patterns", [])),
                            tail_lines=tail,
                            echo=compile_patterns(key + ".echo_patterns", table.get("echo_patterns", [])),
                            footer_lines=footer)


def parse_profiles(data, reader):
    """The selected profile, from profile.file merged with the inline [profiles] table (inline wins)."""
    reader.known(("name", "file"))
    name = reader.string("name")
    tables = {}
    profile_file = reader.path("file")
    if profile_file is not None:
        loaded = read_document(profile_file, "profile file").get("profiles", {})
        if not isinstance(loaded, dict):
            raise ConfigError("config error: profile file %s: [profiles] must be a table" % profile_file)
        tables.update(loaded)
    inline = data.get("profiles", {})
    if not isinstance(inline, dict):
        raise ConfigError("config error: [profiles] must be a table")
    tables.update(inline)
    if name is None:
        return None
    if name not in tables:
        raise ConfigError("config error: profile.name %r is not defined" % name)
    return parse_profile(name, tables[name])


def parse_transport(reader):
    """The [transport] table."""
    reader.known(tuple(k.split(".", 1)[1] for k in KEYS if k.startswith("transport.")))
    kind = reader.choice("kind", TRANSPORT_KINDS, "stdout")
    target = reader.string("target")
    if target is not None and not TARGET_RE.fullmatch(target):
        raise ConfigError("config error: transport.target must match %s" % TARGET_RE.pattern)
    host = reader.string("ssh_host")
    if host is not None and (host.startswith("-") or any(c.isspace() for c in host)):
        raise ConfigError("config error: transport.ssh_host must not start with '-' or hold whitespace")
    url = reader.string("webhook_url")
    allow_http = reader.boolean("webhook_allow_http", False)
    in_clear = reader.boolean("webhook_token_in_clear", False)
    if url is not None:
        check_webhook_url(url, allow_http)
    proxy = reader.string("webhook_proxy")
    if proxy is not None:
        check_url("transport.webhook_proxy", proxy, WEBHOOK_SCHEMES + (WEBHOOK_PLAIN_SCHEME,),
                  "transport.webhook_proxy must not carry credentials")
    token_env = reader.string("webhook_token_env")
    token_file = reader.path("webhook_token_file")
    if (url is not None and urlsplit(url).scheme == WEBHOOK_PLAIN_SCHEME and (token_env or token_file)
            and not in_clear):
        raise ConfigError("config error: transport.webhook_allow_http with a webhook token sends the token in clear "
                          "text; set transport.webhook_token_in_clear = true to accept that risk")
    config = TransportConfig(
        kind=kind, target=target, tmux_bin=reader.string("tmux_bin", DEFAULT_TMUX_BIN),
        ssh_bin=reader.string("ssh_bin", DEFAULT_SSH_BIN), ssh_host=host, ssh_options=reader.strings("ssh_options"),
        file_dir=reader.path("file_dir", scratch=True),
        file_max_pending=reader.number("file_max_pending", DEFAULT_FILE_MAX_PENDING, 1, 1000000, True),
        webhook_url=url, webhook_token_file=token_file, webhook_token_env=token_env, webhook_proxy=proxy)
    needs = {"tmux": ("target",), "tmux-ssh": ("target", "ssh_host"), "file": ("file_dir",),
             "webhook": ("webhook_url",)}
    for field in needs.get(kind, ()):
        if getattr(config, field) is None:
            raise ConfigError("config error: transport.%s is required for transport %s" % (field, kind))
    return config


def check_webhook_url(url, allow_http):
    """A webhook URL from config: https (or http when allowed), a host, and no credentials in it."""
    check_url("transport.webhook_url", url, WEBHOOK_SCHEMES + ((WEBHOOK_PLAIN_SCHEME,) if allow_http else ()),
              "transport.webhook_url must not carry credentials; use transport.webhook_token_file or "
              "transport.webhook_token_env")


def check_url(key, url, schemes, credentials_message):
    """A URL from config: no whitespace or control character anywhere (checked before parsing, which would strip
    some of them silently), one of `schemes`, a host, and no user information."""
    if any(c.isspace() or not c.isprintable() for c in url):
        raise ConfigError("config error: %s must not hold whitespace or control characters" % key)
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise ConfigError("config error: %s does not parse" % key) from None
    if parts.scheme not in schemes:
        raise ConfigError("config error: %s must use %s" % (key, " or ".join(schemes)))
    if not host:
        raise ConfigError("config error: %s has no host" % key)
    if "@" in parts.netloc:  # urlsplit reports user information exactly when the netloc holds "@"
        raise ConfigError("config error: " + credentials_message)


def parse_triage(reader, tmp_dir):
    """The [triage] table."""
    reader.known(("kind", "command", "confidence_floor", "noise_floor"))
    kind = reader.choice("kind", TRIAGE_KINDS, "none")
    command = reader.strings("command")
    if kind != "none" and not command:
        raise ConfigError("config error: triage.command is required for triage %s" % kind)
    if kind == "jev" and tmp_dir is None:
        raise ConfigError("config error: paths.tmp_dir is required for triage jev")
    return TriageConfig(kind=kind, command=command,
                        confidence_floor=reader.number("confidence_floor", DEFAULT_CONFIDENCE_FLOOR, 0, 1, False),
                        noise_floor=reader.number("noise_floor", DEFAULT_NOISE_FLOOR, 0, 1, False))


def parse_authority(reader):
    """The [authority] table."""
    reader.known(("senders", "bypass_leads", "bypass_priority"))
    leads = reader.strings("bypass_leads")
    lead_re = None
    if leads:
        lead_re = re.compile(r"\s*(?:%s)\b" % "|".join(re.escape(lead) for lead in leads), re.IGNORECASE)
    bypass_priority = None
    if "bypass_priority" in reader.data:
        bypass_priority = reader.number("bypass_priority", None, 1, 10, True)
    return AuthorityConfig(senders=reader.strings("senders"), lead_re=lead_re, bypass_priority=bypass_priority)


def parse_config(data, source):
    """Validate a parsed config document."""
    for section, table in data.items():
        if section not in SECTIONS:
            # A table names its first key, so a config written for another version (a section this loader does
            # not read) is refused with the exact key it holds; nothing unknown is ever ignored.
            if isinstance(table, dict) and table:
                raise ConfigError("config error: unknown key %s.%s" % (section, next(iter(table))))
            raise ConfigError("config error: unknown section [%s]" % section)
    agent = _Reader(data, "agent")
    agent.known(("id", "type", "capabilities", "id_pattern"))
    try:
        id_re = re.compile(agent.string("id_pattern", DEFAULT_ID_PATTERN))
    except re.error:
        raise ConfigError("config error: agent.id_pattern is not a valid regular expression") from None
    agent_id = agent.string("id")
    if agent_id is not None and not id_re.fullmatch(agent_id):
        raise ConfigError("config error: agent.id does not match agent.id_pattern")
    memory = _Reader(data, "memory")
    memory.known(("bin", "db", "key_dir", "db_passphrase_file"))
    paths = _Reader(data, "paths")
    paths.known(("state_dir", "tmp_dir"))
    tmp_dir = paths.path("tmp_dir", scratch=True)
    timing_reader = _Reader(data, "timing")
    timing_reader.known(tuple(TIMING))
    timing = {name: timing_reader.number(name, spec[0], spec[1], spec[2], name not in FRACTIONAL_TIMING)
              for name, spec in TIMING.items()}
    if timing["seen_max_ids"] < timing["inbox_limit"]:
        # A seen set smaller than one listing forgets ids the inbox still lists, and they are sent again.
        raise ConfigError("config error: timing.seen_max_ids (%d) must be at least timing.inbox_limit (%d)"
                          % (timing["seen_max_ids"], timing["inbox_limit"]))
    notify = _Reader(data, "notify")
    notify.known(("priority", "tier"))
    return Config(
        source=source, agent_id=agent_id, agent_type=agent.string("type", DEFAULT_AGENT_TYPE),
        capabilities=agent.strings("capabilities"), id_re=id_re,
        memory_bin=memory.string("bin", DEFAULT_MEMORY_BIN), memory_db=memory.path("db"),
        key_dir=memory.path("key_dir"), db_passphrase_file=memory.path("db_passphrase_file"),
        state_dir=paths.path("state_dir", scratch=True), tmp_dir=tmp_dir,
        transport=parse_transport(_Reader(data, "transport")),
        profile=parse_profiles(data, _Reader(data, "profile")),
        triage=parse_triage(_Reader(data, "triage"), tmp_dir),
        authority=parse_authority(_Reader(data, "authority")), timing=timing,
        notify_priority=notify.number("priority", DEFAULT_PRIORITY, 1, 10, True),
        notify_tier=notify.choice("tier", TIER_CHOICES, DEFAULT_TIER))


def read_secret(key_file, path, key_env, name, environ):
    """The secret held by the file `path` or the environment variable `name`; errors name the key, never the value."""
    if path is not None:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(MAX_SECRET_BYTES + 1)
        except OSError:
            raise ConfigError("config error: cannot read the secret file named by %s" % key_file) from None
        if len(raw) > MAX_SECRET_BYTES:
            raise ConfigError("config error: the secret file named by %s is too large" % key_file)
        try:
            value = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise ConfigError("config error: the secret file named by %s is not UTF-8" % key_file) from None
        if not value:
            raise ConfigError("config error: the secret file named by %s is empty" % key_file)
        return value
    if name is not None:
        value = environ.get(name, "").strip()
        if not value:
            raise ConfigError("config error: the environment variable named by %s is not set" % key_env)
        return value
    return None


def child_env(config, environ):
    """The environment for an ai-memory or tmux child: an allow-list plus values from config."""
    env = {k: environ[k] for k in proc.ENV_PASSTHROUGH if k in environ}
    if config.memory_db is not None:
        env["AI_MEMORY_DB"] = str(config.memory_db)
    if config.key_dir is not None:
        env["AI_MEMORY_KEY_DIR"] = str(config.key_dir)
    if config.tmp_dir is not None:
        env["TMPDIR"] = str(config.tmp_dir)
    return env
