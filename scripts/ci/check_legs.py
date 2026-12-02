#!/usr/bin/env python3
"""Decide which ``Check`` matrix tiers run on this workflow run (#8174).

The ``Check`` job in ``.github/workflows/ci.yml`` has four legs. Two of them
(``linux-fed,enterprise-fed`` and ``macos-fed,enterprise-fed``) run the sharded
sal-postgres suite on a self-hosted ``linux-fed`` / ``macos-fed`` runner. Run on
EVERY topic-branch pull request, the linux-fed leg held one of the four
linux-fed runners for 2 h 09 min to 2 h 37 min per PR run, green or red
(measured: runs 40172299587 and 40181658963 passed in 2 h 09-2 h 11; job
121109122420 ran 17:56Z-20:31Z and the #1492 watchdog then killed the serial
shard). The justification is compute, not signal. sal-postgres coverage for
topic PRs lives in ``cert-postgres-age.yml`` and ``postgres-ignored.yml``; both run on every
same-repo ``pull_request`` to ``release/**``, ``rehearsal/**`` and ``chain/**`` (neither is
label-gated).

Rule, one place:

* ``pull_request`` whose BASE branch starts with ``chain/`` and whose head
  branch does NOT (a topic PR into a chain carrier): only the ``sqlite`` tier
  is active. The hosted no-op is sound only because the chain carrier PR runs
  the real legs afterwards, so a PR that lands anywhere else (``release/**``,
  ``rehearsal/**``, ``main``, ``develop``) keeps both tiers (security r1 F1).
* every other run (``pull_request`` from a ``chain/`` carrier branch or into a non-chain base, ``push``,
  ``merge_group``, ``schedule`` and anything unknown; ci.yml itself triggers only on
  ``push``, ``pull_request`` and ``merge_group``):
  both tiers are active. The chain branch is tested ONLY through the
  ``pull_request`` runs of its carrier PR, so "push only" would drop the chain
  from coverage; the ``chain/`` carve-out keeps it.

Fail closed: an event this script does not recognise runs everything.

The workflow keeps all four legs (the check names never change). A leg whose
tier is inactive is rerouted to a hosted runner: the checkout and the notice
step run and the tier-guarded steps are skipped, the same no-op shape the
cargo_skip path already uses (while draft PRs without ``ci-fix`` still fail red
via ``Draft skip (#9821)``), so no self-hosted runner is held and the contexts
still report.

Usage (in the ``classify`` job, context passed through env, never inlined):
    EVENT_NAME=pull_request HEAD_REF=fix/x BASE_REF=chain/x python3 -I scripts/ci/check_legs.py \\
        --github-output "$GITHUB_OUTPUT"
prints ``check_tiers=sqlite`` (comma separated) and, with ``--github-output``,
appends the same line to that file using ``workflow_annotation.env_file_value`` (#9365).
With ``--notice``, verifies ``BASE_REF`` starts with ``chain/`` and emits the
escaped inactive-leg notice/error via ``workflow_annotation.annotation`` (#9365).

Exit codes: 0 success, 1 non-chain base refusal in ``--notice`` mode, 2 bad
arguments (empty ``EVENT_NAME``) or a malformed event (``pull_request`` with an
empty ``HEAD_REF`` or ``BASE_REF``: loud, never a silent drop of the
enterprise-fed tier), 3 shared ``workflow_annotation.py`` cannot be loaded.

Python 3.9+, standard library only.
"""
import argparse
import os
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


WA_PROG = "check_legs"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "env_file_value")
WA_EXIT_LOAD_REFUSED = 3
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=check_legs refused::check_legs: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

TIER_SQLITE = 'sqlite'
TIER_ENTERPRISE_FED = 'enterprise-fed'
ALL_TIERS = (TIER_SQLITE, TIER_ENTERPRISE_FED)
EVENT_PULL_REQUEST = 'pull_request'
CHAIN_BRANCH_PREFIX = 'chain/'
OUTPUT_KEY = 'check_tiers'
EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2
EXIT_MALFORMED_EVENT = 2


def active_tiers(event_name, head_ref, base_ref):
    """Return the tuple of tiers the ``Check`` job runs for this event."""
    if (event_name == EVENT_PULL_REQUEST and base_ref.startswith(CHAIN_BRANCH_PREFIX)
            and not head_ref.startswith(CHAIN_BRANCH_PREFIX)):
        return (TIER_SQLITE,)
    return ALL_TIERS


def output_line(tiers):
    return '%s=%s' % (OUTPUT_KEY, wa.env_file_value(','.join(tiers)))


def emit_notice(leg, event_name, head_ref, base_ref, step_summary=None):
    """Verify the base ref is chain/* and emit the inactive-leg notice (or error) via workflow_annotation."""
    if not base_ref.startswith(CHAIN_BRANCH_PREFIX):
        print(wa.annotation(
            'error',
            "leg %s refuses the hosted no-op: base ref '%s' is not chain/*, so no carrier run follows this PR"
            % (leg, base_ref),
        ), flush=True)
        return EXIT_REFUSED
    msg = (
        "leg %s is inactive on this run (event %s, head ref %s, base ref %s): "
        "enterprise-fed legs run on chain/* pull requests, push, merge_group and any pull request "
        "whose base is not chain/*; this topic-PR run into a chain base reports a no-op so the "
        "required context is satisfied without holding a self-hosted runner; sal-postgres coverage "
        "on topic PRs comes from cert-postgres-age.yml and postgres-ignored.yml"
        % (leg, event_name, head_ref, base_ref)
    )
    print(wa.annotation('notice', msg), flush=True)
    if step_summary:
        with open(step_summary, 'a', encoding='utf-8') as handle:
            handle.write(wa.env_file_value(msg) + '\n')
    return EXIT_OK


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--event-name', default=os.environ.get('EVENT_NAME', ''))
    parser.add_argument('--head-ref', default=os.environ.get('HEAD_REF', ''))
    parser.add_argument('--base-ref', default=os.environ.get('BASE_REF', ''))
    parser.add_argument('--leg', default=os.environ.get('LEG', ''))
    parser.add_argument('--notice', action='store_true',
                        help='emit the inactive-leg notice (or refuse a non-chain base)')
    parser.add_argument('--github-output', default=None,
                        help='file to append the output line to (the $GITHUB_OUTPUT file)')
    parser.add_argument('--step-summary', default=os.environ.get('GITHUB_STEP_SUMMARY', None),
                        help='file to append the summary line to in --notice mode')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.notice:
        return emit_notice(args.leg, args.event_name, args.head_ref, args.base_ref, args.step_summary)
    if not args.event_name:
        print('check_legs: EVENT_NAME is empty', file=sys.stderr)
        return EXIT_USAGE
    if args.event_name == EVENT_PULL_REQUEST and not args.head_ref:
        print('check_legs: malformed event: pull_request with an empty head ref (HEAD_REF)',
              file=sys.stderr)
        return EXIT_MALFORMED_EVENT
    if args.event_name == EVENT_PULL_REQUEST and not args.base_ref:
        print('check_legs: malformed event: pull_request with an empty base ref (BASE_REF)',
              file=sys.stderr)
        return EXIT_MALFORMED_EVENT
    tiers = active_tiers(args.event_name, args.head_ref, args.base_ref)
    line = output_line(tiers)
    print(line)
    if args.github_output:
        with open(args.github_output, 'a', encoding='utf-8') as handle:
            handle.write('%s=%s\n' % (OUTPUT_KEY, wa.env_file_value(','.join(tiers))))
    return EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
