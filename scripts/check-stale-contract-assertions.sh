#!/usr/bin/env bash
# check-stale-contract-assertions.sh — #3688 gate 4.
#
# When a lane changes a string literal in src/ that some TEST asserts on — a wire
# string, an error message, a doctor fact key — and updates only its own tests,
# every OTHER test that pinned the old text goes red in the next full gate. Two
# five-hour cycles were lost this way in one day:
#   #3638  the reflect wire string changed; two reflect tests still pinned it
#   #3648  "Ollama pull failed (…)" became a bounded ProviderError; a test
#          elsewhere still asserted `.contains("Ollama pull failed")`
# Both were caught by the gate, not by review, because the asserting test lived
# outside the files the lane was looking at.
#
# The check is a cheap approximation of "did you update everyone's tests":
#   1. take the diff of a commit range (default HEAD~1..HEAD; --range A..B;
#      --staged for the index);
#   2. collect string literals that appear on REMOVED lines of non-test src/
#      files and do not survive on any ADDED line of the same file (i.e. the
#      text is gone or changed);
#   3. split each on format placeholders into fragments >= 8 chars;
#   4. find every test-side literal (tests/, src/**/tests*, `mod tests`
#      regions) that is a substring of a fragment or contains one;
#   5. FAIL on any such test file the diff does not also touch.
# Cargo-free, so the rehearsal lane can run it pre-merge over a merge range.
#
# KNOWN BLIND SPOT (documented, not hidden): a pin on a RENDERED fragment whose
# runtime values are substituted — #3638's `contains("depth 2")` and
# `contains("namespace='team/r-depth'")` — shares no verbatim text with the
# template it came from once the template is redacted around it. The
# shared-identifier rule below catches the `max_reflection_depth 1` shape only
# when the identifier disappears from production PROSE; #3638 kept it. Those
# pins are the rehearsal lane's to find (it runs the real tests' text guards).
set -u
cd "$(dirname "$0")/.." || exit 2
RANGE="HEAD~1..HEAD"; STAGED=0; SELF_TEST=0
while [ $# -gt 0 ]; do case "$1" in
  --range) RANGE=$2; shift 2;; --staged) STAGED=1; shift;; --self-test) SELF_TEST=1; shift;;
  *) echo "usage: $0 [--range A..B | --staged | --self-test]" >&2; exit 2;; esac; done

run_check() { # $1 = END revision (tests read there; or WORKTREE); $2 = START revision (old-side regions); diff on stdin
  # The diff goes through a project-local scratch file: `python3 -` takes its
  # SCRIPT from stdin, so the heredoc would otherwise swallow the piped diff.
  mkdir -p .local-runs; local df=.local-runs/stale-contract-diff.$$; cat > "$df"
  python3 -I - "$1" "$df" "$2" <<'PY'
import re, sys, subprocess
endrev = sys.argv[1]
diff = open(sys.argv[2], encoding='utf-8', errors='replace').read()
def inline_test_line_ranges(text):
    """Return sorted (start_line, end_line) 1-based inclusive ranges of inline test mod blocks.

    Skips out-of-line `#[cfg(test)] mod foo_tests;` declarations and `#[cfg(test)] use/fn` seams,
    and requires `#[cfg(test` / `#[cfg(all(test` above `mod *_tests {` or `pub(...) mod ... {`.
    """
    lines = text.splitlines(True)
    if not lines: return []
    ranges = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        stripped = ln.lstrip()
        if not re.match(r'(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*\b', stripped):
            i += 1
            continue
        # Look backwards up to 3 lines for #[cfg(test...)]
        cfg_line = None
        for j in range(i - 1, max(-1, i - 4), -1):
            sj = lines[j].strip()
            if sj.startswith(('#[cfg(test', '#[cfg(all(test')):
                cfg_line = j
                break
            if sj.startswith('#[') or sj == '' or sj.startswith('//'):
                continue
            break
        is_plain_mod_tests = bool(re.match(r'(?:pub[ \t]+)?mod[ \t]+tests\b', stripped))
        if cfg_line is None and not is_plain_mod_tests:
            i += 1
            continue
        # Scan forward until ';' (out-of-line) or '{' (inline block)
        k = i
        found_brace = False
        is_external = False
        while k < n and k <= i + 4:
            if ';' in lines[k] and ('{' not in lines[k] or lines[k].index(';') < lines[k].index('{')):
                is_external = True
                break
            if '{' in lines[k]:
                found_brace = True
                break
            k += 1
        if is_external or not found_brace:
            i += 1
            continue
        # Brace-balanced scan across lines: tracks line/block comments, normal strings,
        # raw strings (r#"..."# / br#"..."#), and char literals ('{' / '}').
        depth = 0
        opened = False
        in_str = False
        raw_hashes = None
        block_depth = 0
        end = k
        while end < n:
            s = lines[end]
            idx = 0
            slen = len(s)
            while idx < slen:
                ch = s[idx]
                if block_depth > 0:
                    if ch == '/' and idx + 1 < slen and s[idx + 1] == '*':
                        block_depth += 1; idx += 2; continue
                    if ch == '*' and idx + 1 < slen and s[idx + 1] == '/':
                        block_depth -= 1; idx += 2; continue
                    idx += 1; continue
                if raw_hashes is not None:
                    if ch == '"' and s[idx + 1:idx + 1 + raw_hashes] == '#' * raw_hashes:
                        idx += 1 + raw_hashes
                        raw_hashes = None
                        continue
                    idx += 1; continue
                if in_str:
                    if ch == '\\':
                        idx += 2; continue
                    if ch == '"':
                        in_str = False
                    idx += 1; continue
                if ch == '/' and idx + 1 < slen and s[idx + 1] == '/':
                    break
                if ch == '/' and idx + 1 < slen and s[idx + 1] == '*':
                    block_depth = 1; idx += 2; continue
                if ch == 'r' or (ch == 'b' and idx + 1 < slen and s[idx + 1] == 'r'):
                    prev = s[idx - 1] if idx > 0 else ' '
                    if not (prev.isalnum() or prev == '_'):
                        p = idx + (2 if ch == 'b' else 1)
                        h = 0
                        while p + h < slen and s[p + h] == '#':
                            h += 1
                        if p + h < slen and s[p + h] == '"':
                            raw_hashes = h
                            idx = p + h + 1
                            continue
                if ch == '"' :
                    in_str = True; idx += 1; continue
                if ch == "'":
                    if idx + 2 < slen and s[idx + 2] == "'":
                        idx += 3; continue
                    if idx + 3 < slen and s[idx + 1] == '\\' and s[idx + 3] == "'":
                        idx += 4; continue
                if ch == '{':
                    depth += 1; opened = True
                elif ch == '}':
                    depth -= 1
                idx += 1
            if opened and depth == 0:
                break
            end += 1
        start_idx = cfg_line if cfg_line is not None else i
        ranges.append((start_idx + 1, end + 1))
        i = end + 1
    return ranges
_batch = None
def read_at(path):
    """File text at endrev. One `git cat-file --batch` process serves every read."""
    global _batch
    if endrev == 'WORKTREE':
        try: return open(path, encoding='utf-8', errors='replace').read()
        except OSError: return ''
    if _batch is None:
        _batch = subprocess.Popen(['git','cat-file','--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    _batch.stdin.write(f'{endrev}:{path}\n'.encode()); _batch.stdin.flush()
    hdr = _batch.stdout.readline().decode().split()
    if len(hdr) < 3 or hdr[1] == 'missing': return ''
    n = int(hdr[2]); body = _batch.stdout.read(n); _batch.stdout.read(1)
    return body.decode('utf-8', errors='replace')
def is_crate_subpath(p, sub):
    if not p.startswith('crates/'): return False
    parts = p.split('/')
    return len(parts) >= 4 and bool(parts[1]) and parts[1] not in ('.', '..') and parts[2] == sub
def is_src_tree(p):
    return p.startswith('src/') or is_crate_subpath(p, 'src')
def is_test_path(p):
    intra = '/'.join(p.split('/')[2:]) if p.startswith('crates/') else p
    return (
        p.startswith('tests/')
        or is_crate_subpath(p, 'tests')
        or '/tests/' in intra
        or p.endswith(('/tests.rs', '_test.rs', '_tests.rs'))
    )
def is_prod_source_path(p):
    return p.endswith('.rs') and is_src_tree(p) and not is_test_path(p)
def is_eligible_path(p):
    return p.endswith('.rs') and (is_src_tree(p) or p.startswith('tests/') or is_crate_subpath(p, 'tests'))
def listing():
    if endrev == 'WORKTREE':
        raw = subprocess.run(['git','ls-files','--','tests','src','crates'], capture_output=True, text=True).stdout.splitlines()
    else:
        raw = subprocess.run(['git','ls-tree','-r','--name-only',endrev,'--','tests','src','crates'], capture_output=True, text=True).stdout.splitlines()
    return [p for p in raw if is_eligible_path(p)]
def split_regions(path, text):
    """(production_text, test_text) for a file at endrev."""
    if is_test_path(path): return '', text
    ranges = inline_test_line_ranges(text)
    if not ranges: return text, ''
    lines = text.splitlines(True)
    prod = []; test = []
    ri = 0
    for ln_no, ln in enumerate(lines, 1):
        while ri < len(ranges) and ln_no > ranges[ri][1]:
            ri += 1
        if ri < len(ranges) and ranges[ri][0] <= ln_no <= ranges[ri][1]:
            test.append(ln)
        else:
            prod.append(ln)
    return ''.join(prod), ''.join(test)
LIT = re.compile(r'"((?:[^"\\]|\\.){8,}?)"')
def fragments(lit):
    out = []
    for part in re.split(r'\{[^}]*\}', lit):
        part = part.replace('\\"', '"').replace('\\n', ' ').strip()
        if len(part) >= 8: out.append(part)
    return out
# 1. literals on REMOVED production lines of src/ in the diff
startrev = sys.argv[3]
def old_test_ranges(path):
    """1-based inclusive line ranges where the OLD file's inline test blocks live."""
    if startrev == 'WORKTREE': r = subprocess.run(['git','show',f'HEAD:{path}'], capture_output=True, text=True)
    else: r = subprocess.run(['git','show',f'{startrev}:{path}'], capture_output=True, text=True)
    if r.returncode != 0: return []
    return inline_test_line_ranges(r.stdout)
def in_ranges(line_no, ranges):
    return any(lo <= line_no <= hi for lo, hi in ranges)
cur = None; old_path = None; removed = {}; oldno = 0; test_ranges = []
HUNK = re.compile(r'^@@ -(\d+)(?:,\d+)? ')
for ln in diff.splitlines():
    if ln.startswith('--- a/'): old_path = ln[6:].rstrip('\t'); continue
    if ln.startswith('--- /dev/null'): old_path = None; continue
    if ln.startswith('+++ b/'): cur = ln[6:].rstrip('\t'); test_ranges = old_test_ranges(old_path or cur); continue
    if ln.startswith('+++ /dev/null'): cur = old_path; test_ranges = old_test_ranges(old_path) if old_path else []; continue
    m = HUNK.match(ln)
    if m: oldno = int(m.group(1)); continue
    if cur is None or ln.startswith('---'): continue
    if ln.startswith('-'):
        # a removed line at OLD line `oldno`: skip it if it sat in an inline test block
        if not (is_test_path(cur) or in_ranges(oldno, test_ranges)):
            removed.setdefault(cur, []).append(ln[1:])
        oldno += 1
    elif ln.startswith('+'):
        pass
    else:
        oldno += 1
frags = {}
for f, lines in removed.items():
    if not is_prod_source_path(f): continue
    keep = [ln for ln in lines if not (ln.strip().startswith('//') or ln.strip().startswith('#[') or 'assert' in ln)]
    # A `\`-continued string literal spans several physical lines; glue ONLY
    # those continuations back together so the literal is seen whole (the
    # #3638 REFLECTION_DEPTH_EXCEEDED message), then scan line by line.
    glued = []
    for ln in keep:
        if glued and glued[-1].rstrip().endswith('\\'):
            glued[-1] = glued[-1].rstrip()[:-1] + ln.lstrip()
        else:
            glued.append(ln)
    for ln in glued:
        for lit in LIT.findall(ln):
            for fr in fragments(lit): frags.setdefault(fr, f)
if not frags: sys.exit(0)
# 2. at the END revision: which fragments are gone from every PRODUCTION region,
#    yet still asserted in some TEST region?
files = [p for p in listing() if p.endswith('.rs')]
prod_text = []; test_regions = []
for p in files:
    t = read_at(p)
    if not t: continue
    prod, test = split_regions(p, t)
    if prod: prod_text.append(prod)
    if test: test_regions.append((p, test))
prod_all = '\n'.join(prod_text)
# Non-comment production text, for the prose-identifier rule below.
prod_code = '\n'.join(l for l in prod_all.splitlines() if not l.lstrip().startswith('//'))
gone = {fr: src for fr, src in frags.items() if fr not in prod_all}
if not gone: sys.exit(0)
# Rare identifier tokens inside the gone fragments (`max_reflection_depth`): a
# test that asserts a RENDERED fragment with runtime values substituted
# ("max_reflection_depth 1", the #3638 shape) shares no verbatim substring with
# the template, but it shares the identifier — and an identifier that long is
# not a coincidence.
IDENT = re.compile(r'[a-z][a-z0-9]*(?:_[a-z0-9]+)+')
def rare_idents(text): return {t for t in IDENT.findall(text) if len(t) >= 12}
def prose(t, text): return re.search(r'(^|\s)' + re.escape(t) + r'(\s|$)', text) is not None
# An identifier used as PROSE in the gone message (whitespace on both sides,
# unlike `field: value` / `name=3` code usages) with no prose usage left in
# non-comment production text.
gone_idents = {}
for fr, src in gone.items():
    for t in rare_idents(fr):
        if prose(t, fr) and not prose(t, prod_code): gone_idents[t] = (fr, src)
# `.expect("…")` is the test's OWN failure message, never a pin on production text.
ASSERT = re.compile(r'assert|contains\(|starts_with\(|ends_with\(|==|matches!')
def glue_lines(text):
    out = []
    for ln in text.splitlines():
        if out and out[-1].rstrip().endswith('\\'):
            out[-1] = out[-1].rstrip()[:-1] + ln.lstrip()
        else:
            out.append(ln)
    return out
_templates = None
def covers(parts, tl):
    """Can a format template (fixed `parts` around placeholders) render a string
    that CONTAINS `tl`? `tl` may start inside a placeholder or mid-part and end
    likewise, so the first and last fixed parts match as suffix / prefix. At
    least 8 literal characters must take part, or a `{a}{b}` template would
    cover everything."""
    n = len(parts)
    for a in range(n):
        if len(parts[a]) >= 8 and tl in parts[a]: return True
        for b in range(a + 1, n):
            suf = '(?P<s>' + '|'.join(re.escape(parts[a][i:]) for i in range(len(parts[a]) + 1)) + ')'
            mid = ''.join('(?P<m%d>%s).*?' % (k, re.escape(parts[k])) for k in range(a + 1, b))
            pre = '(?P<e>' + '|'.join(re.escape(parts[b][:j]) for j in range(len(parts[b]) + 1)) + ')'
            m = re.match('^' + suf + '.*?' + mid + pre + '$', tl, re.S)
            if m and sum(len(g) for g in m.groups() if g) >= 8: return True
    return False
def producible(tl):
    """Is `tl` still renderable by SOME production format template? Built lazily
    from per-line literals (continuations glued) — only candidates pay for it."""
    global _templates
    if _templates is None:
        _templates = []
        for ln in glue_lines(prod_all):
            for lit in LIT.findall(ln):
                if '{' not in lit: continue
                parts = re.split(r'\{[^}]*\}', lit.replace('\\"', '"'))
                if sum(len(x) for x in parts) >= 8: _templates.append(parts)
    # Prefilter: a template can only cover `tl` if some fixed part shares an
    # 8-character run with it. Cheap set lookups before the regex work.
    grams = {tl[i:i + 8] for i in range(len(tl) - 7)}
    def shares(parts):
        return any(pt[i:i + 8] in grams for pt in parts for i in range(len(pt) - 7))
    return any(covers(parts, tl) for parts in _templates if shares(parts))
def still_live(tl): return tl in prod_all or producible(tl)
seen = set()
for p, region in test_regions:
    for ln in region.splitlines():
        if not ASSERT.search(ln): continue
        for tl in LIT.findall(ln):
            tl = tl.replace('\\"', '"')
            for fr, src in gone.items():
                # fr in tl: the test pins the whole old text (placeholders aside).
                # tl in fr: the test pins a PHRASE of it — a phrase, not a single
                # token: single words ("observation") match everything.
                phrase = len(tl) >= 16 and ' ' in tl
                if (fr in tl or (phrase and tl in fr)) and (p, tl) not in seen:
                    # The pinned text itself still exists in production: not stale
                    # even though the message changed around it. (Checked lazily —
                    # prod_all is megabytes; only candidates pay for the scan.)
                    if still_live(tl): continue
                    seen.add((p, tl))
                    print(f'  {p} still asserts "{tl}" — {src} removed/changed "{fr[:60]}" and no production text carries it any more')
            for t in rare_idents(tl) & set(gone_idents):
                fr, src = gone_idents[t]
                if prose(t, tl) and (p, tl) not in seen and not still_live(tl):
                    seen.add((p, tl))
                    print(f'  {p} still asserts "{tl}" — {src} removed/changed "{fr[:60]}" (shares identifier `{t}`, gone from production)')
sys.exit(1 if seen else 0)
PY
  local rc=$?; rm -f "$df"; return $rc
}

if [ "$SELF_TEST" -eq 1 ]; then
  # SELF-CONTAINED FIXTURES. The previous self-test drove real chain-12
  # candidate commits (1fd7e29d5 #3648, 74c87d599 the repair). Neither is an
  # ancestor of release/v1.0.0, so on a clean CI clone those objects do not
  # exist and the self-test cannot run -- a gate whose self-test reds on the
  # published head cannot be a required context. Fixtures are synthesised here.
  T=.local-runs/stale-selftest; rm -rf "$T"; mkdir -p "$T" || { echo "self-test: cannot create $T"; exit 1; }
  (
    cd "$T" || exit 1
    git init -q . && git config user.name g && git config user.email g@x
    mkdir -p src tests
    printf 'pub fn e() -> String { "Ollama pull failed (boom)".into() }\n' > src/p.rs
    printf 'fn t() { assert!(e().contains("Ollama pull failed")); }\n'     > tests/p.rs
    git add -A && git commit -q -m "base"
    # (1) src literal changes, the asserting test is NOT touched -> MUST flag
    printf 'pub fn e() -> String { ProviderError::Pull.to_string() }\n' > src/p.rs
    git commit -q -am "fix: bounded ProviderError"
    # (2) the repair: src changes AND every asserting test changes -> MUST pass
    printf 'pub fn e() -> String { ProviderError::Pull2.to_string() }\n' > src/p.rs
    printf 'fn t() { assert!(e().contains("provider pull")); }\n'        > tests/p.rs
    git commit -q -am "fix: bounded ProviderError and its pins"
    # (3) out-of-line `#[cfg(test)] mod foo_tests;` above prod code MUST NOT blind stale-contract scan
    sdir=src
    printf '#[cfg(test)]\nmod foo_tests;\npub fn e2() -> String { "pinned server certificate mismatch detected".into() }\n' > "$sdir/q.rs"
    printf 'fn t2() { assert!(e2().contains("pinned server certificate mismatch detected")); }\n' > tests/q.rs
    git add -A && git commit -q -m "base with out-of-line mod decl"
    printf '#[cfg(test)]\nmod foo_tests;\npub fn e2() -> String { "completely renamed error wording".into() }\n' > "$sdir/q.rs"
    git commit -q -am "rename prod string below out-of-line test mod decl"
    # (4) mid-file inline `#[cfg(test)] mod helper_tests { ... }` MUST NOT blind trailing prod code
    printf '#[cfg(test)]\nmod helper_tests {\n    fn h() { let _ = "{"; }\n}\npub fn e3() -> String { "trailing contract wording after inline tests".into() }\n' > "$sdir/r.rs"
    printf 'fn t3() { assert!(e3().contains("trailing contract wording after inline tests")); }\n' > tests/r.rs
    git add -A && git commit -q -m "base with mid-file inline test mod"
    printf '#[cfg(test)]\nmod helper_tests {\n    fn h() { let _ = "{"; }\n}\npub fn e3() -> String { "different trailing error wording".into() }\n' > "$sdir/r.rs"
    git commit -q -am "rename prod string after mid-file inline test mod"
    # (5) `pub(crate) mod bar_tests { ... }` WITHOUT #[cfg(test)] stays production
    printf 'pub(crate) mod bar_tests {\n    pub fn e4() -> String { "non-test pub crate module contract".into() }\n}\n' > "$sdir/s.rs"
    printf 'fn t4() { assert!(e4().contains("non-test pub crate module contract")); }\n' > tests/s.rs
    git add -A && git commit -q -m "base with non-cfg-test pub(crate) mod"
    printf 'pub(crate) mod bar_tests {\n    pub fn e4() -> String { "renamed non-test pub crate module".into() }\n}\n' > "$sdir/s.rs"
    git commit -q -am "rename prod string in non-cfg-test pub(crate) mod"
  ) || { echo "stale-contract-assertions self-test: FAIL — fixture setup"; rm -rf "$T"; exit 1; }
  neg=$( cd "$T" && git diff HEAD~8..HEAD~7 | run_check HEAD~7 HEAD~8 ); nrc=$?
  if [ $nrc -ne 1 ] || ! printf '%s' "$neg" | grep -q 'Ollama pull failed'; then
    echo "stale-contract-assertions self-test: FAIL — did not flag the stale pin (rc=$nrc): $neg"; rm -rf "$T"; exit 1
  fi
  pos=$( cd "$T" && git diff HEAD~7..HEAD~6 | run_check HEAD~6 HEAD~7 ); prc=$?
  if [ $prc -ne 0 ]; then
    echo "stale-contract-assertions self-test: FAIL — flagged the repair commit: $pos"; rm -rf "$T"; exit 1
  fi
  ool=$( cd "$T" && git diff HEAD~5..HEAD~4 | run_check HEAD~4 HEAD~5 ); orc=$?
  if [ $orc -ne 1 ] || ! printf '%s' "$ool" | grep -q 'pinned server certificate mismatch detected'; then
    echo "stale-contract-assertions self-test: FAIL — out-of-line #[cfg(test)] mod foo_tests; blinded prod scan (rc=$orc): $ool"; rm -rf "$T"; exit 1
  fi
  mid=$( cd "$T" && git diff HEAD~3..HEAD~2 | run_check HEAD~2 HEAD~3 ); mrc=$?
  if [ $mrc -ne 1 ] || ! printf '%s' "$mid" | grep -q 'trailing contract wording after inline tests'; then
    echo "stale-contract-assertions self-test: FAIL — mid-file inline test mod blinded trailing prod scan (rc=$mrc): $mid"; rm -rf "$T"; exit 1
  fi
  pubc=$( cd "$T" && git diff HEAD~1..HEAD | run_check HEAD HEAD~1 ); crc=$?
  if [ $crc -ne 1 ] || ! printf '%s' "$pubc" | grep -q 'non-test pub crate module contract'; then
    echo "stale-contract-assertions self-test: FAIL — pub(crate) mod bar_tests without #[cfg(test)] was treated as test code (rc=$crc): $pubc"; rm -rf "$T"; exit 1
  fi
  rm -rf "$T"

  # Workspace crates/<crate>/{src,tests}/**/*.rs probes (#10749):
  #   (1) removed prod contract string in crates/ai-memory-core/src/err.rs still asserted in
  #       root tests/p.rs, crates/ai-memory-core/tests/p.rs, and crates/ai-memory-core/src/err_tests.rs -> CAUGHT
  #   (2) lockstep update of all asserting tests -> PASSES
  #   (3) dot-prefixed crate crates/.hidden/src/err.rs -> CAUGHT
  T2=.local-runs/stale-selftest-crates.$$; rm -rf "$T2"; mkdir -p "$T2" || { echo "self-test: cannot create $T2"; exit 1; }
  (
    cd "$T2" || exit 1
    git init -q . && git config user.name g && git config user.email g@x && git config commit.gpgsign false
    mkdir -p tests crates/ai-memory-core/src crates/ai-memory-core/tests crates/.hidden/src crates/.hidden/tests \
             crates/tests/src "crates/my crate/src" "crates/my crate/tests"
    printf 'pub fn e() -> String { "workspace core contract failure".into() }\n' > crates/ai-memory-core/src/err.rs
    printf 'fn t_root() { assert!(e().contains("workspace core contract failure")); }\n' > tests/p.rs
    printf 'fn t_crate() { assert!(e().contains("workspace core contract failure")); }\n' > crates/ai-memory-core/tests/p.rs
    printf 'fn t_inline_sibling() { assert!(e().contains("workspace core contract failure")); }\n' > crates/ai-memory-core/src/err_tests.rs
    printf 'pub fn h() -> String { "hidden crate contract failure".into() }\n' > crates/.hidden/src/err.rs
    printf 'fn t_hidden() { assert!(h().contains("hidden crate contract failure")); }\n' > crates/.hidden/tests/p.rs
    printf 'pub fn nt() -> String { "crate literally named tests contract".into() }\n' > crates/tests/src/err.rs
    printf 'fn t_named_tests() { assert!(nt().contains("crate literally named tests contract")); }\n' > tests/named_tests.rs
    printf 'pub fn sp() -> String { "space path crate contract failure".into() }\n' > "crates/my crate/src/err.rs"
    printf 'fn t_space() { assert!(sp().contains("space path crate contract failure")); }\n' > "crates/my crate/tests/p.rs"
    git add -A && git commit -q -m "base workspace"
    # Commit 1: change crates/ai-memory-core/src/err.rs without updating tests -> MUST catch all 3 tests
    printf 'pub fn e() -> String { "workspace core bounded error".into() }\n' > crates/ai-memory-core/src/err.rs
    git commit -q -am "change crate err without updating tests"
    # Commit 2: update all 3 tests in lockstep with a second wording change -> MUST pass
    printf 'pub fn e() -> String { "workspace core v2 bounded error".into() }\n' > crates/ai-memory-core/src/err.rs
    printf 'fn t_root() { assert!(e().contains("workspace core v2 bounded error")); }\n' > tests/p.rs
    printf 'fn t_crate() { assert!(e().contains("workspace core v2 bounded error")); }\n' > crates/ai-memory-core/tests/p.rs
    printf 'fn t_inline_sibling() { assert!(e().contains("workspace core v2 bounded error")); }\n' > crates/ai-memory-core/src/err_tests.rs
    git commit -q -am "update crate err and all asserting tests in lockstep"
    # Commit 3: change dot-prefixed crates/.hidden/src/err.rs without updating its test -> MUST catch
    printf 'pub fn h() -> String { "hidden crate renamed error".into() }\n' > crates/.hidden/src/err.rs
    git commit -q -am "change hidden crate err without updating test"
    # Commit 4: change crate literally named 'tests' (crates/tests/src/err.rs) -> MUST catch
    printf 'pub fn nt() -> String { "crate named tests renamed error".into() }\n' > crates/tests/src/err.rs
    git commit -q -am "change crates/tests/src/err.rs without updating test"
    # Commit 5: change space-containing path (git diff appends trailing tab) -> MUST catch
    printf 'pub fn sp() -> String { "space path crate renamed error".into() }\n' > "crates/my crate/src/err.rs"
    git commit -q -am "change spaced crate err without updating test"
  ) || { echo "stale-contract-assertions self-test: FAIL — crates fixture setup"; rm -rf "$T2"; exit 1; }
  cneg=$( cd "$T2" && git diff HEAD~5..HEAD~4 | run_check HEAD~4 HEAD~5 ); cnrc=$?
  if [ $cnrc -ne 1 ] \
     || ! printf '%s' "$cneg" | grep -q 'tests/p.rs' \
     || ! printf '%s' "$cneg" | grep -q 'crates/ai-memory-core/tests/p.rs' \
     || ! printf '%s' "$cneg" | grep -q 'crates/ai-memory-core/src/err_tests.rs'; then
    echo "stale-contract-assertions self-test: FAIL — did not flag all workspace stale pins (rc=$cnrc): $cneg"; rm -rf "$T2"; exit 1
  fi
  cpos=$( cd "$T2" && git diff HEAD~4..HEAD~3 | run_check HEAD~3 HEAD~4 ); cprc=$?
  if [ $cprc -ne 0 ]; then
    echo "stale-contract-assertions self-test: FAIL — flagged workspace lockstep repair (rc=$cprc): $cpos"; rm -rf "$T2"; exit 1
  fi
  chidden=$( cd "$T2" && git diff HEAD~3..HEAD~2 | run_check HEAD~2 HEAD~3 ); chrc=$?
  if [ $chrc -ne 1 ] || ! printf '%s' "$chidden" | grep -q 'crates/.hidden/tests/p.rs'; then
    echo "stale-contract-assertions self-test: FAIL — did not flag dot-prefixed crate stale pin (rc=$chrc): $chidden"; rm -rf "$T2"; exit 1
  fi
  cnamed=$( cd "$T2" && git diff HEAD~2..HEAD~1 | run_check HEAD~1 HEAD~2 ); cnamerc=$?
  if [ $cnamerc -ne 1 ] || ! printf '%s' "$cnamed" | grep -q 'tests/named_tests.rs'; then
    echo "stale-contract-assertions self-test: FAIL — crates/tests/src/err.rs was misclassified as test (rc=$cnamerc): $cnamed"; rm -rf "$T2"; exit 1
  fi
  cspace=$( cd "$T2" && git diff HEAD~1..HEAD | run_check HEAD HEAD~1 ); cspacerc=$?
  if [ $cspacerc -ne 1 ] || ! printf '%s' "$cspace" | grep -q 'crates/my crate/tests/p.rs'; then
    echo "stale-contract-assertions self-test: FAIL — space-containing path diff header trailing tab broke stale pin detection (rc=$cspacerc): $cspace"; rm -rf "$T2"; exit 1
  fi
  rm -rf "$T2"
  # REFUSAL LEGS (Conductor ruling, #3688 c5660422072): "clean" must mean examined-and-found-nothing,
  # never could-not-look. Re-invoke this script with (a) a range whose start does not resolve and
  # (b) GIT_DIR pointed at a non-repository (the git-less-export shape): both must REFUSE, exit 2,
  # and neither may print "clean".
  SELF_PATH=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  r_out=$(bash "$SELF_PATH" --range nosuch-3688..HEAD 2>&1); r_rc=$?
  g_out=$(GIT_DIR=/nonexistent-3688 bash "$SELF_PATH" 2>&1); g_rc=$?
  refuse_ok=1
  { [ "$r_rc" -eq 2 ] && printf '%s' "$r_out" | grep -q REFUSED && ! printf '%s' "$r_out" | grep -q ': clean'; } || refuse_ok=0
  { [ "$g_rc" -eq 2 ] && printf '%s' "$g_out" | grep -q REFUSED && ! printf '%s' "$g_out" | grep -q ': clean'; } || refuse_ok=0
  [ "$refuse_ok" -eq 1 ] || { echo "stale-contract-assertions self-test: FAIL — an uncomputable range or a non-repository did not REFUSE (rc=$r_rc/$g_rc): $r_out | $g_out"; exit 1; }
  echo "stale-contract-assertions self-test: PASS (flags a stale pin; passes its repair; fixtures synthesised, no history dependency; an uncomputable range or a non-repository is REFUSED, never clean)"; exit 0
fi

GATE=stale-contract-assertions
# CLEAN MUST MEAN EXAMINED AND FOUND NOTHING, NEVER "COULD NOT LOOK" (Conductor ruling, #3688
# c5660422072): outside a git checkout, or with a range whose ends do not resolve, `git diff` /
# `git rev-list` print an error and an EMPTY diff, and the gate used to print `clean` over it.
# Refuse instead, with a non-zero exit, before anything is examined.
refuse_unless_range_computable() { # $1 = A..B
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "$GATE: REFUSED — not inside a git checkout; the range $1 cannot be computed (run from the repo root, not an export)" >&2; exit 2; }
  case "$1" in *..*) ;; *) echo "$GATE: REFUSED — range '$1' is not of the form A..B" >&2; exit 2;; esac
  git rev-parse --verify --quiet "${1%%..*}^{commit}" >/dev/null || { echo "$GATE: REFUSED — range start '${1%%..*}' does not resolve to a commit" >&2; exit 2; }
  git rev-parse --verify --quiet "${1##*..}^{commit}" >/dev/null || { echo "$GATE: REFUSED — range end '${1##*..}' does not resolve to a commit" >&2; exit 2; }
}
if [ "$STAGED" -eq 1 ]; then git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "$GATE: REFUSED — not inside a git checkout; --staged has nothing to diff" >&2; exit 2; }; else refuse_unless_range_computable "$RANGE"; fi
if [ "$STAGED" -eq 1 ]; then out=$(git diff --cached | run_check WORKTREE WORKTREE); rc=$?
else out=$(git diff "$RANGE" | run_check "${RANGE##*..}" "${RANGE%%..*}"); rc=$?; fi
if [ $rc -ne 0 ]; then
  printf '%s\n' "$out"
  cat <<MSG

stale-contract-assertions gate (#3688/4): a string literal changed in src/ is still
asserted by a test the change did not touch (range: $( [ "$STAGED" -eq 1 ] && echo staged || echo "$RANGE" )).

Update every asserting test in the SAME change, or keep the old text. A lane that
updates only its own tests reds the next full gate for everyone (#3638, #3648).
MSG
  exit 1
fi
echo "stale-contract-assertions: clean ($( [ $STAGED -eq 1 ] && echo staged || echo "$RANGE"))"
