#!/usr/bin/env python3
"""Pins for the chain-only enterprise-fed ``Check`` legs (#8174).

Topic-branch pull requests run only the sqlite legs of the ``Check`` job; the
two enterprise-fed legs run on chain carrier PRs, pushes, merge groups. This suite pins (1) the decision script
``scripts/ci/check_legs.py``, (2) the ``.github/workflows/ci.yml`` wiring that
consumes it (all four legs and their names unchanged, runner rerouted for an
inactive tier, every guarded step carrying the tier guard) and (3) a mutation
table: each deliberate break must make the pins fail.

Fail-closed cost (#8174 security r5 F1): inside the ``check`` and ``classify`` jobs the token
``continue-on-error`` is refused on any non-comment line outside the single failure-only
``Red cause summary (#9709)`` diagnostic step, so a ``run:`` line that merely echoes
the word is refused too; the live ci.yml carries no such line.

Run: python3 -m unittest discover -s scripts/ci/tests
Python 3.9+, standard library only (the workflow is read as text).
"""
import importlib.util
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / 'scripts' / 'ci' / 'check_legs.py'
CI_YML = REPO / '.github' / 'workflows' / 'ci.yml'

TIER_GUARD = 'contains(needs.classify.outputs.check_tiers, matrix.tier)'
CARGO_GUARD = "needs.classify.outputs.cargo_skip != 'true'"
LEG_SKIP_GUARD = "env.LEG_SKIP != 'true'"
NOTICE_STEP_NAME = 'name: Enterprise-fed leg inactive on this run (#8174)'
# Steps of `check` that may run without the tier guard, named exactly as ci.yml spells
# them: checkout, fork-PR refusal (exits 1), draft skip (exits 1), cargo_skip short-circuit,
# and the inactive-leg notice.
FORK_REFUSAL_STEP_NAME = 'name: Fork-PR refusal (self-hosted legs never run fork code)'
DRAFT_SKIP_STEP_NAME = 'name: Draft skip (#9821)'
CARGO_SKIP_STEP_NAME = 'name: cargo_skip short-circuit'
CARGO_SKIP_STEP_IF = "needs.classify.outputs.cargo_skip == 'true'"
RED_CAUSE_STEP_NAME = 'name: Red cause summary (#9709)'
TIER_GUARD_EXEMPT_STEPS = (
    FORK_REFUSAL_STEP_NAME,
    DRAFT_SKIP_STEP_NAME,
    CARGO_SKIP_STEP_NAME,
    NOTICE_STEP_NAME,
)
# The checkout is pinned to a full commit sha plus an optional trailing version comment.
CHECKOUT_STEP_RE = re.compile(r'^uses: actions/checkout@[0-9a-f]{40}( # v[0-9.]+)?$')
DRAFT_FLIP_CONDITION = (
    "github.event_name == 'pull_request' && github.event.pull_request.draft == true "
    "&& contains(matrix.runner, 'self-hosted') "
    "&& !contains(github.event.pull_request.labels.*.name, 'ci-fix')"
)
RUNS_ON = (
    "runs-on: ${{ fromJSON(((" + DRAFT_FLIP_CONDITION + ") || !" + TIER_GUARD
    + ") && '[\"ubuntu-latest\"]' || matrix.runner) }}"
)

# The four legs, in order, matching live `.github/workflows/ci.yml`:
#   leg: ubuntu-latest,sqlite      runner: '["ubuntu-latest"]'              node: ubuntu-latest tier: sqlite         timeout: 95
#   leg: linux-fed,enterprise-fed  runner: '["self-hosted","linux-fed"]'    node: linux-fed     tier: enterprise-fed timeout: 300 shared_target: true cargo_debug: '0'
#   leg: macos-fed,sqlite          runner: '["self-hosted","macos-fed"]'    node: macos-fed     tier: sqlite         timeout: 87  cargo_debug: '0'
#   leg: macos-fed,enterprise-fed  runner: '["self-hosted","macos-fed"]'    node: macos-fed     tier: enterprise-fed timeout: 160 cargo_debug: '0'
LEGS = (
    {'leg': 'ubuntu-latest,sqlite', 'runner': '["ubuntu-latest"]', 'node': 'ubuntu-latest',
     'tier': 'sqlite', 'timeout': '95'},
    {'leg': 'linux-fed,enterprise-fed', 'runner': '["self-hosted","linux-fed"]', 'node': 'linux-fed',
     'tier': 'enterprise-fed', 'timeout': '300', 'shared_target': 'true', 'cargo_debug': '0'},
    {'leg': 'macos-fed,sqlite', 'runner': '["self-hosted","macos-fed"]', 'node': 'macos-fed',
     'tier': 'sqlite', 'timeout': '87', 'cargo_debug': '0'},
    {'leg': 'macos-fed,enterprise-fed', 'runner': '["self-hosted","macos-fed"]', 'node': 'macos-fed',
     'tier': 'enterprise-fed', 'timeout': '160', 'cargo_debug': '0'},
)
LINUX_FED_TIMEOUT_300 = '            timeout: 300\n          - leg: macos-fed,sqlite\n'
MACOS_FED_TIMEOUT_160 = '            timeout: 160\n    steps:\n'
INSTALL_RUST_STEP = '      - name: Install Rust 1.100.1 (matches rust-toolchain.toml pin)\n'
INSTALL_RUST_IF = (
    "        if: needs.classify.outputs.cargo_skip != 'true' && env.LEG_SKIP != 'true' && "
    + TIER_GUARD + "\n"
)
STRAY_NO_IF = '      - name: stray cargo build\n        run: cargo build\n'
STRAY_IF_FIRST = ("      - if: needs.classify.outputs.cargo_skip != 'true' && env.LEG_SKIP != 'true'\n"
                  '        run: cargo build\n')
STRAY_EXEMPT_PREFIX = '      - name: cargo_skip short-circuit cargo\n        run: cargo build\n'
STRAY_EXEMPT_TWICE = '      - name: cargo_skip short-circuit\n        run: cargo build\n'
CARGO_SKIP_IF_LINE = ("        if: needs.classify.outputs.cargo_skip == 'true'\n"
                      "        env:\n"
                      "          CARGO_SKIP_REASON: ${{ needs.classify.outputs.cargo_skip_reason }}\n"
                      "          LEG: ${{ matrix.leg }}\n"
                      '        run: echo "::notice::cargo_skip')
CARGO_SKIP_WIDENED = ("        if: needs.classify.outputs.cargo_skip == 'true' || always()\n"
                      "        env:\n"
                      "          CARGO_SKIP_REASON: ${{ needs.classify.outputs.cargo_skip_reason }}\n"
                      "          LEG: ${{ matrix.leg }}\n"
                      '        run: cargo build && echo "::notice::cargo_skip')
LEGS_RUN_LINE = '        run: python3 -I scripts/ci/check_legs.py --github-output "$GITHUB_OUTPUT"\n'
NOTICE_RUN_LINE = 'python3 -I scripts/ci/check_legs.py --notice'
LEG_KEYS = ('leg', 'runner', 'node', 'tier', 'timeout', 'shared_target', 'cargo_debug')


def load_module(source, name='check_legs_under_test'):
    """Exec ``source`` as a module (lets the mutation table run mutated copies in memory)."""
    spec = importlib.util.spec_from_loader(name, loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(SCRIPT)
    exec(compile(source, name, 'exec'), module.__dict__)
    return module


CHAIN_BASE = 'chain/promo6-ssh-r2'
NON_CHAIN_BASES = ('release/v1.0.0', 'main', 'develop', 'rehearsal/audit-wip-ssh')


def behaviour_problems(module):
    """Every way the decision function deviates from the base-and-head rule (#8174)."""
    problems = []
    both = ('sqlite', 'enterprise-fed')
    topic = tuple(module.active_tiers('pull_request', 'fix/x', CHAIN_BASE))
    if topic != ('sqlite',):
        problems.append('topic pull_request into a chain base must run only sqlite, got %r' % (topic,))
    for event, head, base in (('pull_request', 'chain/promo6-ssh-r2', CHAIN_BASE), ('push', '', ''),
                              ('workflow_dispatch', '', ''), ('merge_group', '', ''), ('schedule', '', ''),
                              ('something_new', 'fix/x', CHAIN_BASE)):
        got = tuple(module.active_tiers(event, head, base))
        if got != both:
            problems.append('%s/%s/%s must run both tiers, got %r' % (event, head, base, got))
    for base in NON_CHAIN_BASES:
        for head in ('fix/x', 'dependabot/x', 'chain/promo6-ssh-r2'):
            got = tuple(module.active_tiers('pull_request', head, base))
            if got != both:
                problems.append('pull_request %s -> %s must run both tiers, got %r' % (head, base, got))
    nested = tuple(module.active_tiers('pull_request', 'fix/chain/x', CHAIN_BASE))
    if nested != ('sqlite',):
        problems.append('chain/ must be a prefix match on the head, fix/chain/x got %r' % (nested,))
    nested_base = tuple(module.active_tiers('pull_request', 'fix/x', 'fix/chain/y'))
    if nested_base != both:
        problems.append('chain/ must be a prefix match on the base, fix/chain/y got %r' % (nested_base,))
    # Notice refusal check: non-chain base must exit 1 (refused).
    if module.emit_notice('linux-fed,enterprise-fed', 'pull_request', 'fix/x', 'release/v1.0.0') != 1:
        problems.append('emit_notice must refuse a non-chain base with exit 1')
    return problems


# A double-quoted YAML scalar in structural position carrying a backslash: a line (after any `- `
# sequence markers) that opens with a double quote, or a flow collection (`{`, `[`) with a
# double-quoted scalar containing a backslash. Shell lines inside `run:` bodies open with a command
# word, so the live workflow does not match.
DQ_ESCAPE_RE = re.compile(r'(?:-\s+)*(?:"[^"\n]*\\|[{\[].*"[^"\n]*\\)')


# #8174 security r6 F1: characters YAML 1.1 reads as a line break but `str.split('\n')` does not;
# one inside a comment hides a real key on the "next" line from the line scanner. Refused anywhere
# in ci.yml (live count 0 each). A bare CR is a YAML line break too.
YAML_LINE_BREAKS = (('\x85', 'U+0085'), ('\u2028', 'U+2028'), ('\u2029', 'U+2029'), ('\r', 'CR'))
# #8174 security r6 F2: an alias or anchor used as (or inside) a key: the token opens a line after
# any `- `/`? ` prefix, or follows `{`, `[`, `,` or a space. Refused inside the two gate jobs.
NODE_PROPERTY_RE = re.compile(r'(?:^|[\s{\[,])[*&][A-Za-z0-9_]')
# #8174 security r6 F3: the job after each gate job at indent 2. A multi-line quoted scalar whose
# continuation line is `  other:` ends `job_text` early; the pin therefore requires the key that
# really follows and that each of the four names occurs once.
JOB_FOLLOWED_BY = (('check', 'postgres-feature'), ('classify', 'lint'))


# #8174 code r6 F1 + security r7 F1: an allow-list of the key FORM. Outside block scalars, a line of a
# gate job opens (after any `- `) with a plain unquoted key (no whitespace before `:`) or with plain
# text; a line opening with a tag (!), an anchor (&), an alias (*), an explicit key (?), a quote, a
# flow bracket or a directive is refused, and so is a quoted scalar that runs over a line end or a
# key with whitespace before its colon (e.g. `- run : |`).
PLAIN_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_-]*:(?:\s|$)')
SPACED_COLON_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_-]*\s+:')
BLOCK_HEADER_RE = re.compile(r'(?:^|:\s+)[|>][+-]?\d?[+-]?\s*$')
REFUSED_KEY_STARTS = '!&*?"\'{[%@`'


def strip_yaml_comment(line):
    """Strip a YAML `# ...` comment outside single/double quotes (respects escapes)."""
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote is None:
            if ch == '#' and (i == 0 or line[i - 1] in ' \t'):
                return line[:i].rstrip(' \t')
            if ch in '\'"' and (i == 0 or line[i - 1] in ' \t[{,:-?'):
                quote = ch
        elif quote == '"':
            if ch == '\\':
                i += 1
            elif ch == '"':
                quote = None
        elif ch == "'":
            if line[i + 1:i + 2] == "'":
                i += 1
            else:
                quote = None
        i += 1
    return line


def opens_multiline_quote(line):
    """True when a quoted scalar starts on this line and is still open at its end."""
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote is None:
            if ch == '#' and (i == 0 or line[i - 1] in ' \t'):
                return False
            if ch in '\'"' and (i == 0 or line[i - 1] in ' \t[{,:-?'):
                quote = ch
        elif quote == '"':
            if ch == '\\':
                i += 1
            elif ch == '"':
                quote = None
        elif ch == "'":
            if line[i + 1:i + 2] == "'":
                i += 1
            else:
                quote = None
        i += 1
    return quote is not None


def key_form_scan(job_body):
    """Yield (line number in the job, line, kind) for every line; block-scalar bodies are 'block'.

    kind is one of blank, comment, block, plain-key, text, bad-start, multiline-quote, spaced-colon.
    """
    block_col = None
    for number, line in enumerate(job_body.split('\n'), 1):
        indent = len(line) - len(line.lstrip(' '))
        if block_col is not None:
            if not line.strip() or indent > block_col:
                yield number, line, 'block'
                continue
            block_col = None
        text = line.strip()
        if not text:
            yield number, line, 'blank'
            continue
        if text.startswith('#'):
            yield number, line, 'comment'
            continue
        body, col = text, indent
        while body.startswith('- ') or body == '-':
            body = body[1:].lstrip(' ')
            col = len(line) - len(body)
        if body and body[0] in REFUSED_KEY_STARTS:
            kind = 'bad-start'
        elif opens_multiline_quote(line):
            kind = 'multiline-quote'
        elif SPACED_COLON_KEY_RE.match(body):
            kind = 'spaced-colon'
        else:
            kind = 'plain-key' if PLAIN_KEY_RE.match(body) else 'text'
            # #8174 security r7 F1: strip trailing `# ...` comments outside quotes before
            # checking BLOCK_HEADER_RE, and always anchor `block_col` at `col` (never `indent`).
            if BLOCK_HEADER_RE.search(strip_yaml_comment(body)):
                block_col = col
        yield number, line, kind


def job_text(ci, job):
    m = re.search(r'^  %s:\n(.*?)(?=^  [a-z][a-z0-9_-]*:\n)' % re.escape(job), ci, re.S | re.M)
    return m.group(1) if m else ''


def scan_problems(ci):
    """Whole-file scanner guards: YAML line-break characters and the gate jobs' real extent."""
    problems = []
    for char, label in YAML_LINE_BREAKS:
        if char in ci:
            problems.append('ci.yml must not contain %s (a YAML line break the line scanner cannot see)' % label)
    for job, following in JOB_FOLLOWED_BY:
        for name in (job, following):
            count = len(re.findall(r'^  %s:$' % re.escape(name), ci, re.M))
            if count != 1:
                problems.append('job key %s must occur exactly once at indent 2, found %d' % (name, count))
        m = re.search(r'^  %s:\n.*?^  ([a-z][a-z0-9_-]*):\n' % re.escape(job), ci, re.S | re.M)
        if not m or m.group(1) != following:
            problems.append('job %s must be followed by %s at indent 2, found %s'
                            % (job, following, m.group(1) if m else None))
    return problems


def step_blocks(job):
    # Every list item at the step indent starts a step, whatever its first key is.
    parts = re.split(r'^      - ', job, flags=re.M)
    return parts[1:]


def is_exempt(block):
    """Exact match of the step's first line against the documented exempt set."""
    first = block.split('\n')[0].rstrip()
    return first in TIER_GUARD_EXEMPT_STEPS or CHECKOUT_STEP_RE.match(first) is not None


def step_field(block, key):
    """Value of a step key at the step-body indent (8 spaces); block scalars are joined."""
    lines = block.split('\n')
    for i, line in enumerate(lines):
        m = re.match(r'^(?:  |      - )?(?:        )?%s:(.*)$' % re.escape(key), line)
        if not m or not (line.startswith('        ' + key + ':') or line.startswith(key + ':')):
            continue
        parts = [m.group(1).strip()]
        for extra in lines[i + 1:]:
            if extra.strip() and not extra.startswith('          '):
                break
            parts.append(extra.strip())
        return ' '.join(p for p in parts if p and p not in ('>-', '>', '|', '|-'))
    return None


def top_level_conjuncts(expr):
    """Split an expression on top-level &&; report whether a top-level || exists."""
    depth, start, conj, has_or = 0, 0, [], False
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif depth == 0 and expr.startswith('&&', i):
            conj.append(expr[start:i].strip())
            start = i + 2
            i += 1
        elif depth == 0 and expr.startswith('||', i):
            has_or = True
            i += 1
        i += 1
    conj.append(expr[start:].strip())
    return conj, has_or


def matrix_legs(check_job):
    legs = []
    for block in re.split(r'^          - (?=leg: )', check_job, flags=re.M)[1:]:
        entry = {}
        for line in block.split('\n'):
            m = re.match(r'^(?:leg: |            )(\w+): ?(.*)$', line) or re.match(r'^(leg): (.*)$', line)
            if m and m.group(1) in LEG_KEYS and not line.lstrip().startswith('#'):
                entry[m.group(1)] = m.group(2).strip().strip("'")
        if 'timeout' in entry or 'leg' in entry:
            legs.append(entry)
    return legs


# Refs that try to forge a second workflow command or extra annotation lines through
# `%` (a legal refname byte that the runner percent-decodes), `::` and raw CR/LF;
# `workflow_annotation.annotation` escapes them as `\x25`, `\x3a:`, `\x0a`, `\x0d`.
ESCAPE_ROWS = (
    ('fix/a%0A::error::x', r'\x250A\x3a:error\x3a:x'),
    ('fix/a%0D%0A::error::x', r'\x250D\x250A\x3a:error\x3a:x'),
    ('fix/a\n::error::x', r'\x0a\x3a:error\x3a:x'),
    ('fix/a\r::error::x', r'\x0d\x3a:error\x3a:x'),
)

_NOTICE_SCRIPT_ESCAPE_CACHE = None


def notice_escape_problems(ci):
    """Run the notice step's Python helper; every hostile ref must come out escaped."""
    global _NOTICE_SCRIPT_ESCAPE_CACHE
    notice = [b for b in step_blocks(job_text(ci, 'check')) if b.startswith(NOTICE_STEP_NAME)]
    if len(notice) != 1:
        return ['notice step not found for the escape pin']
    run_cmd = (step_field(notice[0], 'run') or '').strip()
    if run_cmd != NOTICE_RUN_LINE:
        return ['notice step must run %r, got %r' % (NOTICE_RUN_LINE, run_cmd)]
    if _NOTICE_SCRIPT_ESCAPE_CACHE is not None:
        return list(_NOTICE_SCRIPT_ESCAPE_CACHE)
    scratch = REPO / '.local-runs'
    scratch.mkdir(exist_ok=True)
    summary = scratch / 'notice_summary.txt'
    problems = []
    try:
        for head, want in ESCAPE_ROWS:
            summary.write_text('')
            env = {'PATH': '/usr/bin:/bin', 'LEG': 'linux-fed,enterprise-fed', 'EVENT_NAME': 'pull_request',
                   'HEAD_REF': head, 'BASE_REF': CHAIN_BASE, 'GITHUB_STEP_SUMMARY': str(summary)}
            res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--notice'],
                                 env=env, capture_output=True, text=True, check=False)
            commands = [l for l in res.stdout.split('\n') if l.startswith('::')]
            if res.returncode != 0 or len(commands) != 1 or want not in res.stdout:
                problems.append('notice does not escape head ref %r (rc %d, stdout %r)' % (head, res.returncode, res.stdout))
            if '\r' in res.stdout or len(summary.read_text().strip().split('\n')) != 1:
                problems.append('notice leaks a raw CR or extra line for head ref %r' % (head,))
        # Non-chain base must be refused with exit 1 and ::error::.
        summary.write_text('')
        env = {'PATH': '/usr/bin:/bin', 'LEG': 'linux-fed,enterprise-fed', 'EVENT_NAME': 'pull_request',
               'HEAD_REF': 'fix/x', 'BASE_REF': 'release/v1.0.0', 'GITHUB_STEP_SUMMARY': str(summary)}
        refused = subprocess.run([sys.executable, '-I', str(SCRIPT), '--notice'],
                                 env=env, capture_output=True, text=True, check=False)
        if refused.returncode != 1 or not refused.stdout.startswith('::error::'):
            problems.append('notice did not refuse non-chain base (rc %d, stdout %r)'
                            % (refused.returncode, refused.stdout))
    finally:
        if summary.exists():
            summary.unlink()
    _NOTICE_SCRIPT_ESCAPE_CACHE = tuple(problems)
    return problems


def _allowed_red_cause_coe_lines(check_body):
    """Return 1-based line numbers inside `check_body` where `continue-on-error: true` is
    permitted: ONLY on the single failure-only `Red cause summary (#9709)` step when guarded
    by `(failure() || cancelled())`, `env.LEG_SKIP != 'true'`, and `TIER_GUARD`."""
    allowed = set()
    lines = check_body.split('\n')
    step_start = None
    in_red_cause = False
    red_cause_if_ok = False
    for idx, line in enumerate(lines, 1):
        if line.startswith('      - '):
            in_red_cause = line.rstrip() == '      - ' + RED_CAUSE_STEP_NAME
            red_cause_if_ok = False
            step_start = idx
            continue
        if in_red_cause and line.startswith('        if:'):
            cond = line.split(':', 1)[1].strip()
            conjuncts, has_or = top_level_conjuncts(cond)
            red_cause_if_ok = (
                not has_or
                and '(failure() || cancelled())' in conjuncts
                and LEG_SKIP_GUARD in conjuncts
                and TIER_GUARD in conjuncts
            )
        elif in_red_cause and red_cause_if_ok and line == '        continue-on-error: true':
            allowed.add(idx)
            in_red_cause = False  # at most once per step
    return allowed


def workflow_problems(ci):
    """Every way the workflow wiring deviates from the chain-only design."""
    problems = scan_problems(ci)
    check = job_text(ci, 'check')
    classify = job_text(ci, 'classify')
    if not check or not classify:
        return problems + ['check or classify job not found']
    legs = matrix_legs(check)
    if len(legs) != len(LEGS):
        problems.append('Check matrix must keep %d legs, found %d' % (len(LEGS), len(legs)))
    for want, got in zip(LEGS, legs):
        for key in LEG_KEYS:
            if want.get(key) != got.get(key):
                problems.append('leg %s key %s: want %r got %r' % (want['leg'], key, want.get(key), got.get(key)))
    if '    name: Check (${{ matrix.leg }})' not in check:
        problems.append('Check job name must stay `Check (${{ matrix.leg }})`')
    if '    ' + RUNS_ON not in check:
        problems.append('Check runs-on must reroute an inactive tier to a hosted runner')
    guarded = [b for b in step_blocks(check) if CARGO_GUARD in b]
    if len(guarded) < 30:
        problems.append('expected >= 30 cargo_skip guarded steps in Check, found %d' % len(guarded))
    blocks = step_blocks(check)
    firsts = [blk.split('\n')[0].rstrip() for blk in blocks]
    for exempt_name in TIER_GUARD_EXEMPT_STEPS:
        if firsts.count(exempt_name) != 1:
            problems.append('exempt step %r must occur exactly once in Check, found %d'
                            % (exempt_name, firsts.count(exempt_name)))
    for block in blocks:
        if not is_exempt(block):
            continue
        if 'cargo' in (step_field(block, 'run') or '') and not block.startswith(CARGO_SKIP_STEP_NAME):
            problems.append('exempt step must not run cargo: %s' % block.split('\n')[0][:80])
        if block.startswith(CARGO_SKIP_STEP_NAME):
            if step_field(block, 'if') != CARGO_SKIP_STEP_IF:
                problems.append('cargo_skip short-circuit if must be exactly %r, got %r'
                                % (CARGO_SKIP_STEP_IF, step_field(block, 'if')))
            if 'cargo build' in (step_field(block, 'run') or '') or 'cargo test' in (step_field(block, 'run') or ''):
                problems.append('exempt step must not run cargo: %s' % block.split('\n')[0][:80])
    for block in step_blocks(check):
        if is_exempt(block):
            continue
        name = block.split('\n')[0][:80]
        cond = step_field(block, 'if')
        conjuncts, has_or = top_level_conjuncts(cond or '')
        if TIER_GUARD not in conjuncts:
            problems.append('step without the tier guard as a top-level && conjunct: %s' % name)
        if has_or:
            problems.append('step guard has a top-level || (the tier guard can be bypassed): %s' % name)
    problems.extend(notice_escape_problems(ci))
    if "needs.classify.outputs.cargo_skip == 'true'" not in check or 'check_tiers' not in check:
        problems.append('Check needs a cargo_skip no-op notice and a tier-skip notice')
    notice = [b for b in step_blocks(check) if b.startswith(NOTICE_STEP_NAME)]
    if len(notice) != 1:
        problems.append('exactly one loud inactive-leg notice step is required, found %d' % len(notice))
    else:
        block = notice[0]
        want_notice_if = "if: " + CARGO_GUARD + " && " + LEG_SKIP_GUARD + " && !" + TIER_GUARD
        if want_notice_if not in block:
            problems.append('inactive-leg notice must run exactly when the tier is inactive')
        if '${{' in (step_field(block, 'run') or ''):
            problems.append('github context must not be inlined into the notice script body')
        for needle in (NOTICE_RUN_LINE, 'LEG: ${{ matrix.leg }}',
                       'EVENT_NAME: ${{ github.event_name }}', 'HEAD_REF: ${{ github.head_ref }}',
                       'BASE_REF: ${{ github.base_ref }}'):
            if needle not in block:
                problems.append('inactive-leg notice missing %r' % needle)
    if 'check_tiers: ${{ steps.legs.outputs.check_tiers }}' not in classify:
        problems.append('classify must export check_tiers from steps.legs')
    allowed_check_coe = _allowed_red_cause_coe_lines(check)
    for job_name, job_body in (('classify', classify), ('check', check)):
        if re.search(r'^    continue-on-error:', job_body, re.M):
            problems.append('the %s job must have no job-level continue-on-error (a failed leg must stay red)' % job_name)
        # #8174 code r4 F1 + security r5 F1 / code r5 F1: no step of a gate job may soften a refusal
        # in any spelling (only the failure-only Red cause summary (#9709) diagnostic step may carry
        # `continue-on-error: true`). Fail-closed, no YAML parser: refuse (a) `continue-on-error`
        # anywhere else on a non-comment line, (b) any line starting with `?` (YAML explicit key) and
        # (c) any double-quoted scalar with a backslash.
        offset = ci[:ci.index(job_body)].count('\n')
        for number, line in enumerate(job_body.split('\n'), 1):
            text = line.strip()
            if text.startswith('#'):
                continue
            where = '(line %d: %r)' % (offset + number, text)
            if NODE_PROPERTY_RE.search(line):
                problems.append('the %s job must not use a YAML alias or anchor %s' % (job_name, where))
            elif 'continue-on-error' in text:
                if job_name == 'check' and number in allowed_check_coe:
                    continue
                problems.append('the %s job must not use continue-on-error at any indent %s' % (job_name, where))
            elif text.startswith('?'):
                problems.append('the %s job must not use a YAML explicit key %s' % (job_name, where))
            elif DQ_ESCAPE_RE.match(text):
                problems.append('the %s job must not use a backslash escape in a double-quoted key or scalar %s'
                                % (job_name, where))
        # #8174 code r6 F1 + security r7 F1: the key-form allow-list, outside block scalars.
        for number, line, kind in key_form_scan(job_body):
            if kind in ('bad-start', 'multiline-quote', 'spaced-colon'):
                problems.append('the %s job must use plain unquoted keys and single-line quoted scalars: %s '
                                '(line %d: %r)' % (job_name, kind, offset + number, line.strip()))
    # The step ends only at the next list item or the end of the job: comment and blank
    # lines inside it still belong to the step.
    m = re.search(r'      - id: legs\n(.*?)(?=\n      - |\Z)', classify, re.S)
    if not m:
        problems.append('classify step `id: legs` not found')
    else:
        body = m.group(1)
        for needle in ('EVENT_NAME: ${{ github.event_name }}', 'HEAD_REF: ${{ github.head_ref }}',
                       'BASE_REF: ${{ github.base_ref }}', 'python3 -I scripts/ci/check_legs.py', '--github-output "$GITHUB_OUTPUT"'):
            if needle not in body:
                problems.append('classify legs step missing %r' % needle)
        legs_run = step_field(body, 'run') or ''
        if '${{' in legs_run:
            problems.append('github context must not be inlined into the legs script body')
        for key in ('if', 'continue-on-error'):
            if step_field(body, key) is not None:
                problems.append('the legs step must have no %s (a failed classify must stay red)' % key)
    return problems


def scan_mutants(ci):
    """#8174 security r6 F1-F3 + r7 F1 (m16) rows: line breaks, alias keys, job end, spaced colon & comment headers."""
    check_job, check_step = '    name: Check (${{ matrix.leg }})\n', '      - ' + CARGO_SKIP_STEP_NAME + '\n'
    cls_job, cls_step = '    name: Classify changes\n', '      - id: cls\n'
    rows = {}
    for char, label in YAML_LINE_BREAKS:
        for scope, (anchor, indent) in (
            ('check job level', (check_job, '    ')), ('check step level', (check_step, '        ')),
            ('classify job level', (cls_job, '    ')), ('classify step level', (cls_step, '        ')),
        ):
            hidden = '%s# note%s%scontinue-on-error: true\n' % (indent, char, indent)
            rows['m11 %s in a comment, %s' % (label, scope)] = ci.replace(anchor, anchor + hidden, 1)
    rows['m12a alias key on a check step'] = ci.replace(check_step, check_step + '        *a : true\n', 1)
    rows['m12b alias key at job level on check'] = ci.replace(check_job, check_job + '    *a : true\n', 1)
    rows['m12c step-first alias key on a classify step'] = ci.replace(
        cls_step, '      - *a : true\n        id: cls\n', 1)
    rows['m12d flow-mapping alias key on a check step'] = ci.replace(
        check_step, check_step + '        { *a : true }\n', 1)
    rows['m12e alias key at job level on classify'] = ci.replace(cls_job, cls_job + '    *a : true\n', 1)
    rows['m12f anchored key on a check step'] = ci.replace(check_step, check_step + '        &b key : true\n', 1)
    for job, following in JOB_FOLLOWED_BY:
        tail = '  %s:\n' % following
        rows['m13a %s job ended early by a quoted scalar, key after it' % job] = ci.replace(
            tail, '        note: "a\n  fakejob:\n  b"\n        continue-on-error: true\n' + tail, 1)
        rows['m13b %s followed-by key repeated inside a quoted scalar' % job] = ci.replace(
            tail, '        note: "a\n  %s:\n  b"\n' % following + tail, 1)
    # #8174 code r6 F1 (m14, m15): a tagged escaped key, an alias key whose anchor sits in another
    # job, and a fake block-scalar header opened inside a multi-line quoted scalar.
    lint_name = '    name: Lint (fmt + clippy)\n'
    positions = (('check job level', check_job, '    '), ('check step level', check_step, '        '),
                 ('classify job level', cls_job, '    '), ('classify step level', cls_step, '        '))
    for scope, anchor, indent in positions:
        for tag, label in (('!!str', 'm14a'), ('!<tag:yaml.org,2002:str>', 'm14b')):
            rows['%s tagged escaped key, %s' % (label, scope)] = ci.replace(
                anchor, anchor + '%s%s "continue\\x2don-error": true\n' % (indent, tag), 1)
        defined = ci.replace(lint_name, lint_name + '    x: &coe continue-on-error\n', 1)
        rows['m14c alias key, anchor in another job, %s' % scope] = defined.replace(
            anchor, anchor + '%s*coe : true\n' % indent, 1)
    for job, anchor in (('check', check_step), ('classify', cls_step)):
        rows['m15 %s fake block header in a quoted scalar hides a tagged key' % job] = ci.replace(
            anchor, anchor + '        note: "a\n     b: |\n"\n        !!str "continue\\x2don-error": true\n', 1)
        # #8174 security r7 F1 (m16): whitespace before colon + block header on a step item,
        # and a trailing `# ...` comment carrying `: |` pretending to open a block scalar.
        rows['m16a %s spaced colon block header hides a tagged escaped key' % job] = ci.replace(
            anchor,
            '      - run : |\n          echo ok\n        !!str "continue\\x2don-error": true\n' + anchor, 1)
        rows['m16b %s trailing comment fake block header hides a tagged escaped key' % job] = ci.replace(
            anchor,
            anchor + '        note: echo x #: |\n        !!str "continue\\x2don-error": true\n', 1)
        rows['m16c %s step-item spaced colon + trailing comment fake block header' % job] = ci.replace(
            anchor,
            '      - run : echo x #: |\n        !!str "continue\\x2don-error": true\n' + anchor, 1)
    return rows


class DecisionScript(unittest.TestCase):
    def setUp(self):
        self.source = SCRIPT.read_text()
        self.mod = load_module(self.source)

    def test_topic_pr_runs_only_the_two_sqlite_legs(self):
        self.assertEqual(self.mod.active_tiers('pull_request', 'fix/x', CHAIN_BASE), ('sqlite',))
        legs = [l['leg'] for l in LEGS if l['tier'] in self.mod.active_tiers('pull_request', 'fix/x', CHAIN_BASE)]
        self.assertEqual(legs, ['ubuntu-latest,sqlite', 'macos-fed,sqlite'])

    def test_chain_carrier_pr_runs_all_four_legs_in_order(self):
        tiers = self.mod.active_tiers('pull_request', 'chain/promo6-ssh-r2', CHAIN_BASE)
        legs = [l['leg'] for l in LEGS if l['tier'] in tiers]
        self.assertEqual(legs, [l['leg'] for l in LEGS])

    def test_push_and_dispatch_run_all_four(self):
        for event in ('push', 'workflow_dispatch', 'merge_group'):
            self.assertEqual(len([l for l in LEGS if l['tier'] in self.mod.active_tiers(event, '', '')]), 4)

    def test_behaviour_has_no_problems(self):
        self.assertEqual(behaviour_problems(self.mod), [])

    def test_cli_prints_and_appends_output_line(self):
        out = REPO / '.local-runs' / 'check_legs_output.txt'
        out.parent.mkdir(exist_ok=True)
        out.write_text('')
        try:
            res = subprocess.run(
                [sys.executable, '-I', str(SCRIPT), '--event-name', 'pull_request', '--head-ref', 'fix/x',
                 '--base-ref', CHAIN_BASE, '--github-output', str(out)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip(), 'check_tiers=sqlite')
            self.assertEqual(out.read_text(), 'check_tiers=sqlite\n')
        finally:
            out.unlink()

    def test_cli_empty_event_is_a_usage_error(self):
        res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--event-name', ''],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 2)

    def test_cli_pull_request_with_empty_head_ref_is_malformed(self):
        # #8174 code r1 F1: a pull_request without a head ref must be loud (rc 2, no
        # check_tiers line), never a silent drop of the enterprise-fed tier.
        res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--event-name', 'pull_request',
                              '--head-ref', '', '--base-ref', CHAIN_BASE], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 2)
        self.assertNotIn('check_tiers', res.stdout)
        self.assertIn('head ref', res.stderr)

    def test_cli_base_rows(self):
        # #8174 security F1: only a PR that lands on a chain/ carrier may get the hosted no-op.
        for base in NON_CHAIN_BASES:
            res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--event-name', 'pull_request',
                                  '--head-ref', 'fix/x', '--base-ref', base],
                                 capture_output=True, text=True, check=False)
            self.assertEqual((res.returncode, res.stdout.strip()), (0, 'check_tiers=sqlite,enterprise-fed'), base)
        res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--event-name', 'pull_request',
                              '--head-ref', 'fix/x', '--base-ref', CHAIN_BASE],
                             capture_output=True, text=True, check=False)
        self.assertEqual((res.returncode, res.stdout.strip()), (0, 'check_tiers=sqlite'))

    def test_cli_pull_request_with_empty_base_ref_is_malformed(self):
        res = subprocess.run([sys.executable, '-I', str(SCRIPT), '--event-name', 'pull_request',
                              '--head-ref', 'fix/x', '--base-ref', ''], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 2)
        self.assertNotIn('check_tiers', res.stdout)
        self.assertIn('base ref', res.stderr)

    def test_cli_notice_mode_and_refusal(self):
        summary = REPO / '.local-runs' / 'check_legs_notice_summary.txt'
        summary.parent.mkdir(exist_ok=True)
        summary.write_text('')
        try:
            res = subprocess.run(
                [sys.executable, '-I', str(SCRIPT), '--notice',
                 '--leg', 'linux-fed,enterprise-fed', '--event-name', 'pull_request',
                 '--head-ref', 'fix/x', '--base-ref', CHAIN_BASE,
                 '--step-summary', str(summary)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertTrue(res.stdout.startswith('::notice::'))
            self.assertIn('cert-postgres-age.yml and postgres-ignored.yml', res.stdout)
            self.assertIn('cert-postgres-age.yml and postgres-ignored.yml', summary.read_text())
            refused = subprocess.run(
                [sys.executable, '-I', str(SCRIPT), '--notice',
                 '--leg', 'linux-fed,enterprise-fed', '--event-name', 'pull_request',
                 '--head-ref', 'fix/x', '--base-ref', 'release/v1.0.0'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertTrue(refused.stdout.startswith('::error::'))
        finally:
            if summary.exists():
                summary.unlink()

    def test_output_line_round_trips(self):
        line = self.mod.output_line(self.mod.active_tiers('push', '', ''))
        key, value = line.split('=', 1)
        self.assertEqual((key, value.split(',')), ('check_tiers', ['sqlite', 'enterprise-fed']))


class WorkflowWiring(unittest.TestCase):
    def test_workflow_has_no_problems(self):
        self.assertEqual(workflow_problems(CI_YML.read_text()), [])

    def test_exempt_steps_are_unique_exact_and_cargo_free(self):
        # #8174 code r3 F1: each exempt name occurs once, the cargo_skip `if` is exact, no cargo commands.
        blocks = step_blocks(job_text(CI_YML.read_text(), 'check'))
        firsts = [b.split('\n')[0].rstrip() for b in blocks]
        for name in TIER_GUARD_EXEMPT_STEPS:
            self.assertEqual(firsts.count(name), 1, name)
        cargo_skip = [b for b in blocks if b.startswith(CARGO_SKIP_STEP_NAME)][0]
        self.assertEqual(step_field(cargo_skip, 'if'), CARGO_SKIP_STEP_IF)
        for b in blocks:
            if is_exempt(b):
                run_text = step_field(b, 'run') or ''
                self.assertNotIn('cargo build', run_text)
                self.assertNotIn('cargo test', run_text)

    def test_step_level_continue_on_error_is_a_named_defect(self):
        # #8174 code r4 F1 + code r5 observation: the defect quotes the line and its 1-based FILE line.
        ci = CI_YML.read_text()
        mutated = ci.replace('      - id: cls\n', '      - id: cls\n        continue-on-error: true\n', 1)
        line_no = mutated.split('\n').index('      - id: cls') + 2
        want = ("the classify job must not use continue-on-error at any indent (line %d: "
                "'continue-on-error: true')" % line_no)
        self.assertIn(want, workflow_problems(mutated))
        # The same number on a check-job mutant (m9b), counted from the top of ci.yml.
        step = '      - ' + CARGO_SKIP_STEP_NAME + '\n'
        m9b = ci.replace(step, step + '        "continue-on-error": true\n', 1)
        line_no = m9b.split('\n').index('        "continue-on-error": true') + 1
        want = ("the check job must not use continue-on-error at any indent (line %d: "
                "'\"continue-on-error\": true')" % line_no)
        self.assertIn(want, workflow_problems(m9b))

    def test_continue_on_error_controls_pass(self):
        # #8174 security r5 F1 controls: a comment carrying the word inside the check job passes
        # (comments do not execute); the key inside a different job is outside the ban.
        ci = CI_YML.read_text()
        step = '      - ' + CARGO_SKIP_STEP_NAME + '\n'
        m9x = ci.replace(step, '      # continue-on-error: true\n' + step, 1)
        m9y = ci.replace('    name: Lint (fmt + clippy)\n',
                         '    name: Lint (fmt + clippy)\n    continue-on-error: true\n', 1)
        for name, text in (('m9x', m9x), ('m9y', m9y)):
            with self.subTest(name):
                self.assertNotEqual(text, ci, 'control did not apply')
                self.assertEqual(workflow_problems(text), [], name)

    def test_timeout_drift_names_leg_and_both_values(self):
        # #8174 class (i): the LEGS table pins each matrix cap; a cap edited either way is refused,
        # naming the leg, the pinned value and the value found.
        ci = CI_YML.read_text()
        for name, text, want in (
            ('m10a', ci.replace(LINUX_FED_TIMEOUT_300, LINUX_FED_TIMEOUT_300.replace('300', '160'), 1),
             "leg linux-fed,enterprise-fed key timeout: want '300' got '160'"),
            ('m10b', ci.replace(MACOS_FED_TIMEOUT_160, MACOS_FED_TIMEOUT_160.replace('160', '300'), 1),
             "leg macos-fed,enterprise-fed key timeout: want '160' got '300'"),
        ):
            with self.subTest(name):
                self.assertNotEqual(text, ci, 'mutation did not apply')
                self.assertEqual(workflow_problems(text), [want], name)

    def test_notice_escapes_hostile_refs(self):
        # #8174 security r2 F1: `%` is a legal refname byte and the runner decodes it.
        self.assertEqual(notice_escape_problems(CI_YML.read_text()), [])

    def test_key_form_scan_refuses_spaced_colon_and_comment_block_header(self):
        # #8174 security r7 F1 direct unit test: neither `- run : |` nor `note: echo x #: |`
        # may open a block scalar that swallows the sibling `!!str` key.
        sample_spaced = '      - run : |\n          echo ok\n        !!str "continue\\x2don-error": true\n'
        kinds_spaced = [kind for _, _, kind in key_form_scan(sample_spaced)]
        self.assertIn('spaced-colon', kinds_spaced)
        self.assertIn('bad-start', kinds_spaced)
        sample_comment = '        note: echo x #: |\n        !!str "continue\\x2don-error": true\n'
        kinds_comment = [kind for _, _, kind in key_form_scan(sample_comment)]
        self.assertNotIn('block', kinds_comment)
        self.assertIn('bad-start', kinds_comment)


class MutationTable(unittest.TestCase):
    """Each deliberate break must make the pins fail (run against in-memory copies)."""

    def script_mutants(self):
        src = SCRIPT.read_text()
        return {
            'drop a tier (leg)': src.replace('ALL_TIERS = (TIER_SQLITE, TIER_ENTERPRISE_FED)', 'ALL_TIERS = (TIER_SQLITE,)'),
            'rename the tier': src.replace("TIER_ENTERPRISE_FED = 'enterprise-fed'", "TIER_ENTERPRISE_FED = 'enterprise'"),
            'flip the tier condition': src.replace('return (TIER_SQLITE,)', 'return (TIER_ENTERPRISE_FED,)'),
            'remove the chain/ carve-out': src.replace(
                ' and not head_ref.startswith(CHAIN_BRANCH_PREFIX)', ''),
            'ignore the base': src.replace(' and base_ref.startswith(CHAIN_BRANCH_PREFIX)', ''),
            'carve-out matches anywhere': src.replace(
                'not head_ref.startswith(CHAIN_BRANCH_PREFIX)', 'CHAIN_BRANCH_PREFIX not in head_ref'),
            'notice stops refusing a non-chain base': src.replace(
                'if not base_ref.startswith(CHAIN_BRANCH_PREFIX):', 'if False:'),
        }

    def workflow_mutants(self):
        ci = CI_YML.read_text()
        cargo_step = '      - ' + CARGO_SKIP_STEP_NAME + '\n'
        mutants = {
            'drop a leg from the matrix': ci.replace('          - leg: macos-fed,enterprise-fed\n', '          - leg: macos-fed,enterprise-fed-x\n', 1),
            'rename a leg': ci.replace('- leg: linux-fed,enterprise-fed', '- leg: linux-fed,enterprise', 1),
            'drop a step tier guard': ci.replace(' && ' + TIER_GUARD, '', 1),
            'plain runs-on': ci.replace(RUNS_ON, 'runs-on: ${{ fromJSON(matrix.runner) }}', 1),
            'drop the inactive-leg notice step': ci.replace(NOTICE_STEP_NAME, 'name: Renamed step', 1),
            'notice stops calling check_legs --notice': ci.replace(NOTICE_RUN_LINE, 'echo "::notice::inactive"', 1),
            'drop BASE_REF env from the legs step': ci.replace(
                '          BASE_REF: ${{ github.base_ref }}\n        run: python3 -I scripts/ci/check_legs.py --github-output',
                '        run: python3 -I scripts/ci/check_legs.py --github-output', 1),
            # #8174 security r1 F3: edits to the guard wiring and the injection rule.
            'guard joined with || instead of &&': ci.replace(
                "env.LEG_SKIP != 'true' && " + TIER_GUARD, "env.LEG_SKIP != 'true' || " + TIER_GUARD, 1),
            'negated tier guard on a step': ci.replace(
                "env.LEG_SKIP != 'true' && " + TIER_GUARD, "env.LEG_SKIP != 'true' && !" + TIER_GUARD, 1),
            'continue-on-error on the legs step': ci.replace(
                '        name: Decide the Check tiers (#8174)\n',
                '        name: Decide the Check tiers (#8174)\n        continue-on-error: true\n', 1),
            'if on the legs step': ci.replace(
                '        name: Decide the Check tiers (#8174)\n',
                "        name: Decide the Check tiers (#8174)\n        if: github.event_name == 'pull_request'\n", 1),
            'head_ref inlined in the legs run': ci.replace(
                'run: python3 -I scripts/ci/check_legs.py --github-output',
                'run: python3 -I scripts/ci/check_legs.py --head-ref ${{ github.head_ref }} --github-output', 1),
            'head_ref inlined in the notice run': ci.replace(
                'run: ' + NOTICE_RUN_LINE,
                'run: ' + NOTICE_RUN_LINE + ' --head-ref ${{ github.head_ref }}', 1),
            'drop HEAD_REF env': ci.replace('HEAD_REF: ${{ github.head_ref }}', 'HEAD_REF: ""', 1),
            # #8174 code r1 F2 (X1, X2, X4): a step with no tier guard at all must fail the pin.
            'X1 delete the whole if of Install Rust': ci.replace(
                INSTALL_RUST_STEP + INSTALL_RUST_IF, INSTALL_RUST_STEP, 1),
            'X2 new cargo build step with no if': ci.replace(
                '      - ' + NOTICE_STEP_NAME, STRAY_NO_IF + '      - ' + NOTICE_STEP_NAME, 1),
            'X4 new if-first step after a guarded step': ci.replace(
                '      - ' + FORK_REFUSAL_STEP_NAME, STRAY_IF_FIRST + '      - ' + FORK_REFUSAL_STEP_NAME, 1),
            # #8174 code r2 F1-F3: exact exempt names, comment-proof legs step, classify job.
            'E1 unguarded step named with an exempt prefix': ci.replace(
                '      - ' + NOTICE_STEP_NAME, STRAY_EXEMPT_PREFIX + '      - ' + NOTICE_STEP_NAME, 1),
            'L1 continue-on-error after a comment in the legs step': ci.replace(
                LEGS_RUN_LINE, LEGS_RUN_LINE + '      # probe comment\n        continue-on-error: true\n', 1),
            'J1 continue-on-error on the classify job': ci.replace(
                '    name: Classify changes\n', '    name: Classify changes\n    continue-on-error: true\n', 1),
            # #8174 code r3 F1-F2 (m2b, m2c, m7): duplicate exempt name, widened cargo_skip if, job-level
            # continue-on-error on `check`.
            'm2b second step with an exempt name and cargo': ci.replace(
                '      - ' + NOTICE_STEP_NAME, STRAY_EXEMPT_TWICE + '      - ' + NOTICE_STEP_NAME, 1),
            'm2c cargo_skip step if widened with always() and cargo': ci.replace(
                CARGO_SKIP_IF_LINE, CARGO_SKIP_WIDENED, 1),
            'm7 continue-on-error on the check job': ci.replace(
                '    name: Check (${{ matrix.leg }})\n',
                '    name: Check (${{ matrix.leg }})\n    continue-on-error: true\n', 1),
            # #8174 code r4 F1 (m8-m8d): a step-level continue-on-error inside a gate job.
            'm8 continue-on-error on the inactive-leg notice step': ci.replace(
                '      - ' + NOTICE_STEP_NAME + '\n',
                '      - ' + NOTICE_STEP_NAME + '\n        continue-on-error: true\n', 1),
            'm8b expression continue-on-error on Run tests': ci.replace(
                '      - name: Run tests (impact-aware)\n',
                '      - name: Run tests (impact-aware)\n        continue-on-error: ${{ true }}\n', 1),
            'm8c continue-on-error with no blank on a check step': ci.replace(
                cargo_step, cargo_step + '        continue-on-error:true\n', 1),
            'm8d continue-on-error on a classify step': ci.replace(
                '      - id: cls\n', '      - id: cls\n        continue-on-error: true\n', 1),
            # #8174 security r5 F1 (m9a-m9f): every other spelling of continue-on-error.
            'm9a step-first key on a check step': ci.replace(
                '      - name: Run tests (impact-aware)\n',
                '      - continue-on-error: true\n        name: Run tests (impact-aware)\n', 1),
            'm9b double-quoted key on a check step': ci.replace(
                cargo_step, cargo_step + '        "continue-on-error": true\n', 1),
            'm9c single-quoted key at job level on check': ci.replace(
                '    name: Check (${{ matrix.leg }})\n',
                "    name: Check (${{ matrix.leg }})\n    'continue-on-error': true\n", 1),
            'm9d step-first key on a classify unit-test step': ci.replace(
                '      - name: Shared test database reference gate unit tests (#7031)\n',
                '      - continue-on-error: true\n        name: Shared test database reference gate unit tests (#7031)\n', 1),
            'm9e explicit-key form': ci.replace(
                cargo_step, cargo_step + '        ? continue-on-error\n        : true\n', 1),
            'm9f escaped double-quoted key': ci.replace(
                cargo_step, cargo_step + '        "continue\\x2don-error": true\n', 1),
            # #8174 class (i) (m10a, m10b): a matrix cap edited away from its pin, either leg.
            'm10a linux-fed enterprise-fed timeout 300 edited back to 160': ci.replace(
                LINUX_FED_TIMEOUT_300, LINUX_FED_TIMEOUT_300.replace('300', '160'), 1),
            'm10b macos-fed enterprise-fed timeout 160 edited to 300': ci.replace(
                MACOS_FED_TIMEOUT_160, MACOS_FED_TIMEOUT_160.replace('160', '300'), 1),
        }
        mutants.update(scan_mutants(ci))
        return mutants

    def test_every_script_mutant_fails_the_behaviour_pins(self):
        for name, src in self.script_mutants().items():
            with self.subTest(name):
                self.assertTrue(src != SCRIPT.read_text(), 'mutation did not apply')
                self.assertNotEqual(behaviour_problems(load_module(src)), [], name)

    def test_every_workflow_mutant_fails_the_wiring_pins(self):
        for name, ci in self.workflow_mutants().items():
            with self.subTest(name):
                self.assertTrue(ci != CI_YML.read_text(), 'mutation did not apply')
                self.assertNotEqual(workflow_problems(ci), [], name)


if __name__ == '__main__':
    unittest.main()
