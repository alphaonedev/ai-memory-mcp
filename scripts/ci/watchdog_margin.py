#!/usr/bin/env python3
"""Warn when a GREEN test shard used most of its watchdog budget (#7343).

The #1492 watchdog notice prints ``% used`` after every shard, but a green shard
creeping toward 100 % stays invisible until it goes red (PR #7298: the serial
shard ran 3611 s of its 3611 s budget). ``run_tests`` calls this after every
green invocation; above ``--threshold`` percent it prints a GitHub Actions
``::warning::`` line, so the ratchet shows in the run summary first.

Never fails the step: a zero or negative budget prints nothing and exits 0 (a
margin warning must not turn a green run red). Exit 2 is reserved for argparse
usage errors (a missing or non-integer argument) and exit 3 for a missing or
broken ``workflow_annotation.py``; the workflow ignores them with ``|| true``.
Every value written into the workflow command goes through the shared
``workflow_annotation`` module (``wa.annotation`` / ``wa.render``), neutralising
``%``, control characters, ``::`` and ``##[`` (#7350, #9365).

Python 3.9+, standard library only.
"""
import argparse
import sys


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "watchdog_margin"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "render")
WA_EXIT_LOAD_REFUSED = 3  # 0 ok, 2 argparse usage, 3 shared module load refused
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=watchdog_margin refused::watchdog_margin: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

DEFAULT_THRESHOLD_PCT = 85


def percent_used(elapsed, budget):
    """Whole percent of the budget used; None when the budget is not positive."""
    if budget <= 0:
        return None
    return elapsed * 100 // budget


def warning_for(label, elapsed, budget, threshold, tier, node):
    """Return the ::warning:: line when used% exceeds the threshold, else None."""
    pct = percent_used(elapsed, budget)
    if pct is None or pct <= threshold:
        return None
    return wa.annotation(
        "warning",
        wa.render(
            "[#7343] '{label}' passed but used {elapsed}s of the {budget}s watchdog budget "
            "({pct}% used, over the {threshold}% margin guard, {left}s left; tier={tier} node={node}): "
            "the shard is close to going red under host load",
            label=label,
            elapsed=elapsed,
            budget=budget,
            pct=pct,
            threshold=threshold,
            left=budget - elapsed,
            tier=tier,
            node=node,
        ),
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--label", required=True)
    ap.add_argument("--elapsed", type=int, required=True)
    ap.add_argument("--budget", type=int, required=True)
    ap.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD_PCT)
    ap.add_argument("--tier", default="unknown")
    ap.add_argument("--node", default="unknown")
    a = ap.parse_args(argv)
    line = warning_for(a.label, a.elapsed, a.budget, a.threshold, a.tier, a.node)
    if line:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
