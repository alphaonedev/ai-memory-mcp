"""Shared command-line plumbing: the --config flag, the --help epilog naming config keys, and exit-code mapping."""

import argparse
import os
import sys

from . import config as cfgmod, memory, proc, state, transport

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_CONFIG = 2
ERROR_PREFIX = "error: "
RUNTIME_ERRORS = (memory.MemoryError_, transport.TransportError, state.StateError, proc.RunnerError, OSError)


def make_parser(doc, reads):
    """An ArgumentParser whose description is the program docstring and whose epilog names every config key read."""
    parser = argparse.ArgumentParser(description=doc, epilog=cfgmod.describe_keys(reads),
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="config file (TOML, or JSON by .json suffix); default: $%s"
                        % cfgmod.CONFIG_ENV_VAR)
    return parser


def load(args, environ=None):
    """The validated config named by --config or A2A_CONFIG."""
    environ = os.environ if environ is None else environ
    return cfgmod.load_config(cfgmod.resolve_config_path(args.config, environ))


def runner_for(config, environ=None):
    """The subprocess runner with the allow-listed child environment."""
    environ = os.environ if environ is None else environ
    return proc.make_runner(cfgmod.child_env(config, environ))


def run_main(body, argv, stderr=None, config_code=EXIT_CONFIG):
    """Call body(argv) and map exceptions to exit codes: config `config_code`, runtime 1; the message to stderr."""
    stderr = sys.stderr if stderr is None else stderr
    try:
        return body(argv)
    except cfgmod.ConfigError as exc:
        stderr.write("%s\n" % exc)
        return config_code
    except RUNTIME_ERRORS as exc:
        stderr.write(ERROR_PREFIX + "%s\n" % (exc.strerror if isinstance(exc, OSError) and exc.strerror else exc))
        return EXIT_RUNTIME
