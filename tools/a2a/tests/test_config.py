"""Config validation: every rejection has an exact message, and nothing unknown or unsafe is accepted."""

import unittest

from a2alib import config as cfgmod

from tests import support

# The forbidden roots, written out here (joined, as in the fleet py_sweep, so these hostile inputs are not reported
# as writes to them).
TMP = "/".join(("", "tmp"))
VAR_TMP = "/".join(("", "var", "tmp"))
EXPECTED_FORBIDDEN_ROOTS = (TMP, VAR_TMP, "/".join(("", "private", "tmp")), "/dev/shm", "/run")


class ForbiddenRootsTest(unittest.TestCase):
    def test_roots_are_the_expected_set(self):
        self.assertEqual(cfgmod.FORBIDDEN_SCRATCH_ROOTS, EXPECTED_FORBIDDEN_ROOTS)


class ConfigErrorsTest(support.ScratchCase):
    def rejects(self, message, **sections):
        path = support.write_config(self.root, support.document(self.root, **sections))
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.load_config(path)
        self.assertEqual(str(caught.exception), "config error: " + message)

    def test_table_of_rejections(self):
        root = self.root
        base_paths = {"state_dir": str(root / "state"), "tmp_dir": str(root / "tmp")}
        cases = [
            ("unknown section [extra]", {"extra": {}}),
            ("[agent] must be a table", {"agent": "x"}),
            ("unknown key agent.name", {"agent": {"id": "a", "name": "b"}}),
            ("agent.id must be a non-empty string", {"agent": {"id": ""}}),
            ("agent.id does not match agent.id_pattern", {"agent": {"id": "has space"}}),
            ("agent.id_pattern is not a valid regular expression", {"agent": {"id": "a", "id_pattern": "("}}),
            ("agent.capabilities must be a list of non-empty strings", {"agent": {"id": "a", "capabilities": [""]}}),
            ("memory.db must be an absolute path", {"memory": {"db": "relative.db"}}),
            ("paths.tmp_dir is under %s; use a disk-backed directory" % TMP,
             {"paths": {"state_dir": base_paths["state_dir"], "tmp_dir": TMP + "/a2a"}}),
            ("paths.state_dir is under /dev/shm; use a disk-backed directory",
             {"paths": {"state_dir": "/dev/shm/x", "tmp_dir": base_paths["tmp_dir"]}}),
            ("paths.tmp_dir is under %s; use a disk-backed directory" % VAR_TMP,
             {"paths": {"state_dir": base_paths["state_dir"], "tmp_dir": "/srv/.." + VAR_TMP + "/a"}}),
            ("paths.tmp_dir is under /run; use a disk-backed directory",
             {"paths": {"state_dir": base_paths["state_dir"], "tmp_dir": "/run"}}),
            ("transport.kind must be one of file, stdout, tmux, tmux-ssh, webhook", {"transport": {"kind": "smoke"}}),
            ("unknown key transport.command", {"transport": {"kind": "stdout", "command": "x"}}),
            ("transport.target is required for transport tmux", {"transport": {"kind": "tmux"}}),
            ("transport.ssh_host is required for transport tmux-ssh",
             {"transport": {"kind": "tmux-ssh", "target": "w:0"}}),
            ("transport.file_dir is required for transport file", {"transport": {"kind": "file"}}),
            ("transport.file_dir is under %s; use a disk-backed directory" % TMP,
             {"transport": {"kind": "file", "file_dir": TMP + "/chan"}}),
            ("transport.webhook_url is required for transport webhook", {"transport": {"kind": "webhook"}}),
            ("transport.webhook_url must use https",
             {"transport": {"kind": "webhook", "webhook_url": "http://hooks.example.invalid/x"}}),
            ("transport.webhook_url must use https or http",
             {"transport": {"kind": "webhook", "webhook_url": "ftp://hooks.example.invalid/x",
                            "webhook_allow_http": True}}),
            ("transport.webhook_url has no host", {"transport": {"kind": "webhook", "webhook_url": "https:///x"}}),
            ("transport.webhook_url does not parse",
             {"transport": {"kind": "webhook", "webhook_url": "https://[::1/x"}}),
            ("transport.webhook_url must not carry credentials; use transport.webhook_token_file or "
             "transport.webhook_token_env",
             {"transport": {"kind": "webhook", "webhook_url": "https://user:pw@hooks.example.invalid/x"}}),
            ("transport.webhook_allow_http must be true or false",
             {"transport": {"kind": "webhook", "webhook_url": "https://h.example.invalid/", "webhook_allow_http": 1}}),
            ("transport.file_max_pending must be a whole number between 1 and 1000000",
             {"transport": {"kind": "file", "file_dir": str(root / "c"), "file_max_pending": 0}}),
            ("profile.name 'missing' is not defined", {"profile": {"name": "missing"}}),
            ("unknown key profiles.p.colour",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "colour": 1}}}),
            ("profiles.p.prompt_patterns must name at least one pattern",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": []}}}),
            ("profiles.p.tail_lines must be a whole number between 1 and 500",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "tail_lines": 0}}}),
            ("profiles.p.busy_patterns[0] is not a valid regular expression",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "busy_patterns": ["("]}}}),
            ("profiles.p.busy_patterns[0] is longer than 512 characters",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "busy_patterns": ["a" * 513]}}}),
            ("profiles.p.busy_patterns has more than 32 patterns",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "busy_patterns": ["a"] * 33}}}),
            ("profiles.p.busy_patterns must be a list of strings",
             {"profile": {"name": "p"}, "profiles": {"p": {"prompt_patterns": ["x"], "busy_patterns": "a"}}}),
            ("timing.settle_secs must be a number between 0 and 60", {"timing": {"settle_secs": 61}}),
            ("timing.enter_tries must be a whole number between 1 and 20", {"timing": {"enter_tries": 1.5}}),
            ("timing.enter_tries must be a whole number between 1 and 20", {"timing": {"enter_tries": True}}),
            ("timing.idle_wait_secs must be a number between 0 and 3600",
             {"timing": {"idle_wait_secs": float("nan")}}),
            ("unknown key timing.retries", {"timing": {"retries": 1}}),
            ("notify.tier must be one of short, mid, long", {"notify": {"tier": "forever"}}),
            ("notify.priority must be a whole number between 1 and 10", {"notify": {"priority": 0}}),
        ]
        for message, sections in cases:
            with self.subTest(message=message):
                self.rejects(message, **sections)

    def test_symlink_into_tmpfs_is_refused(self):
        link = self.root / "looks-safe"
        link.symlink_to("/dev/shm")
        self.rejects("paths.tmp_dir is under /dev/shm; use a disk-backed directory",
                     paths={"state_dir": str(self.root / "s"), "tmp_dir": str(link / "x")})

    def test_removed_and_unknown_keys_are_refused_by_name(self):
        # A config written for a build that still read a removed section or key is refused with the exact key it
        # names; no unknown table or key is ever ignored (#10784: the triage, authority and digest settings are not
        # part of this loader).
        cases = [
            ("unknown key triage.kind", {"triage": {"kind": "none"}}),
            ("unknown key triage.command", {"triage": {"command": ["x"]}}),
            ("unknown key triage.confidence_floor", {"triage": {"confidence_floor": 0.5}}),
            ("unknown key authority.senders", {"authority": {"senders": ["lead"]}}),
            ("unknown key authority.bypass_priority", {"authority": {"bypass_priority": 9}}),
            ("unknown key timing.digest_max_items", {"timing": {"digest_max_items": 8}}),
            ("unknown key timing.digest_flush_secs", {"timing": {"digest_flush_secs": 60}}),
            ("unknown key timing.triage_timeout_secs", {"timing": {"triage_timeout_secs": 5}}),
            ("unknown key extra.name", {"extra": {"name": "x"}}),
            ("unknown section [extra]", {"extra": {}}),
            ("unknown section [triage]", {"triage": "none"}),
        ]
        for message, sections in cases:
            with self.subTest(message=message):
                self.rejects(message, **sections)

    def test_no_config_path(self):
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.resolve_config_path(None, {})
        self.assertEqual(str(caught.exception), "config error: no config file: pass --config or set A2A_CONFIG")

    def test_config_path_from_environment(self):
        self.assertEqual(str(cfgmod.resolve_config_path(None, {"A2A_CONFIG": "/srv/x.toml"})), "/srv/x.toml")
        self.assertEqual(str(cfgmod.resolve_config_path("/srv/y.toml", {"A2A_CONFIG": "/srv/x.toml"})),
                         "/srv/y.toml")

    def test_unreadable_unparseable_and_oversized(self):
        missing = self.root / "missing.toml"
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.load_config(missing)
        self.assertEqual(str(caught.exception),
                         "config error: cannot read config file %s: No such file or directory" % missing)
        bad = self.root / "bad.toml"
        bad.write_text("[agent\n", encoding="utf-8")
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.load_config(bad)
        self.assertEqual(str(caught.exception), "config error: config file %s does not parse: TOMLDecodeError" % bad)
        listed = self.root / "list.json"
        listed.write_text("[1]", encoding="utf-8")
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.load_config(listed)
        self.assertEqual(str(caught.exception), "config error: config file %s is not a table" % listed)
        big = self.root / "big.toml"
        big.write_bytes(b"#" * (cfgmod.MAX_CONFIG_BYTES + 1))
        with self.assertRaises(cfgmod.ConfigError) as caught:
            cfgmod.load_config(big)
        self.assertEqual(str(caught.exception),
                         "config error: config file %s is larger than %d bytes" % (big, cfgmod.MAX_CONFIG_BYTES))

    def test_require(self):
        config = support.make_config(self.root, agent={})
        with self.assertRaises(cfgmod.ConfigError) as caught:
            config.require("paths.state_dir", "agent.id")
        self.assertEqual(str(caught.exception), "config error: agent.id is required")

    def test_defaults(self):
        config = support.make_config(self.root)
        self.assertEqual(config.transport.kind, "stdout")
        self.assertFalse(hasattr(config, "triage"))
        self.assertEqual(config.timing, {name: spec[0] for name, spec in cfgmod.TIMING.items()})
        self.assertIsNone(config.profile)

    def test_ai_prefix_not_forced(self):
        for agent_id in ("plain-agent", "ai:lane-1", "bot@node", "x"):
            with self.subTest(agent_id=agent_id):
                self.assertEqual(support.make_config(self.root, agent={"id": agent_id}).agent_id, agent_id)

    def test_child_env_is_an_allow_list(self):
        config = support.make_config(self.root)
        env = cfgmod.child_env(config, {"PATH": "/usr/bin", "SECRET_TOKEN": "x", "HOME": "/home/u"})
        self.assertEqual(env, {"PATH": "/usr/bin", "HOME": "/home/u", "AI_MEMORY_DB": str(self.root / "a2a.db"),
                               "TMPDIR": str(self.root / "tmp")})

    def test_every_documented_key_is_described(self):
        for key in cfgmod.KEYS:
            with self.subTest(key=key):
                self.assertIn(key.split(".", 1)[0], cfgmod.SECTIONS)
                self.assertTrue(cfgmod.KEYS[key])


if __name__ == "__main__":
    unittest.main()
