#!/usr/bin/env python3
"""Repeatable release-documentation drift checker and synchronizer.

Keeps GitHub Pages (docs/*.html), machine playbooks (docs/llms.txt,
docs/llms-full.txt), and README.md synchronized with the current released
version in Cargo.toml while strictly preserving historical release notes,
commit hashes, and dated benchmark tables.

Usage:
  python3 scripts/release/sync_release_docs.py --check
  python3 scripts/release/sync_release_docs.py --apply --version 1.0.3 --commit 95d65e029 --patch-label "Patch 3"
  python3 scripts/release/sync_release_docs.py --apply --docs-only --version 1.0.3 --commit 95d65e029 --patch-label "Patch 3"
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from dataclasses import dataclass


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


WA_PROG = "sync_release_docs"
WA_RELATIVE_PATH = "../ci/workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 3
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=sync_release_docs refused::sync_release_docs: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# Lines matching these historical markers are NEVER rewritten by --apply
# and are ignored by --check so historical records remain 100% truthful.
HISTORICAL_LINE_MARKERS = (
    "Published 2026-",
    "PUBLISHED (2026-",
    "PUBLISHED:",
    "bare-metal:",
    "p50 / p95",
    "92.72%",
    "708/708",
    "LongMemEval",
    "historical",
    "Archived release page",
    "carrying forward all",
    "drop-in over",
    "drop-in Patch",
    "Every release, newest first",
    "v1.0.0 / v1.0.1 / v1.0.2",
    "v1.0.2 &amp; v1.0.1",
    "v1.0.1 &amp; v1.0.0",
)

# Files whose body is mostly historical release/benchmark snapshots; we still
# check/sync their shared header/footer/title/Docker/install markers but skip
# arbitrary prose occurrences of older versions.
HISTORICAL_HEAVY_FILES = {
    "docs/whats-new-v10.html",
    "docs/benchmarks.html",
    "docs/evidence.html",
    "docs/reproducible-baselines.html",
    "docs/v110-asi-moonshot-architecture.html",
    "docs/whats-new-v09.html",
    "docs/whats-new-v08.html",
    "docs/whats-new-v07.html",
    "docs/whats-new-v064.html",
    "docs/whats-new-v063.html",
    "docs/v070-changelog.html",
    "docs/v070-architecture.html",
    "docs/release-v0.7.1.html",
}


@dataclass(frozen=True)
class DriftFinding:
    rel_path: str
    line_no: int
    rule: str
    snippet: str


def read_cargo_version(repo_root: pathlib.Path) -> str:
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"', cargo_toml)
    if not m:
        raise ValueError("Could not parse package version from Cargo.toml")
    return m.group(1)


def default_patch_label(version: str) -> str:
    m = SEMVER_RE.match(version)
    if not m:
        raise ValueError(f"Invalid SemVer: {version}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if patch == 0:
        return "GA"
    return f"Patch {patch}"


def is_historical_line(line: str) -> bool:
    return any(tok in line for tok in HISTORICAL_LINE_MARKERS)


def collect_target_files(repo_root: pathlib.Path, docs_only: bool) -> list[pathlib.Path]:
    out: list[pathlib.Path] = []
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        out.extend(sorted(docs_dir.glob("*.html")))
        for extra in ("llms.txt", "llms-full.txt"):
            p = docs_dir / extra
            if p.is_file():
                out.append(p)
    if not docs_only:
        readme = repo_root / "README.md"
        if readme.is_file():
            out.append(readme)
    return out


def build_replacement_rules(
    target_ver: str,
    patch_label: str,
    commit_sha: str | None,
) -> list[tuple[str, re.Pattern[str], str]]:
    """Ordered regex replacement rules targeting ONLY current-release markers."""
    label_paren = f"({patch_label})"
    rules: list[tuple[str, re.Pattern[str], str]] = [
        # Badges & hero pills
        (
            "readme-release-badge",
            re.compile(r"img\.shields\.io/badge/release-v1\.0\.\d+-2ea043"),
            f"img.shields.io/badge/release-v{target_ver}-2ea043",
        ),
        (
            "hero-pill-released",
            re.compile(
                r'(<a class="pill-top" href="https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+(".*?Open Source &middot; Apache License 2\.0 &middot; v)1\.0\.\d+ \((?:Patch \d+|GA)\)( RELEASED</a>)'
            ),
            rf"\g<1>{target_ver}\g<2>{target_ver} {label_paren}\g<3>",
        ),
        # Nav brand, 404 note, titles, eyebrows, pills with explicit Patch N
        (
            "brand-version-patch",
            re.compile(r"(ai-memory\s+v)1\.0\.\d+\s+\(Patch \d+\)"),
            rf"\g<1>{target_ver} {label_paren}",
        ),
        (
            "title-version-patch-plain",
            re.compile(r"(v)1\.0\.\d+\s+Patch \d+\)"),
            rf"\g<1>{target_ver} {patch_label})",
        ),
        (
            "eyebrow-version-patch",
            re.compile(r"(>|&middot;\s*)v1\.0\.\d+\s+\(Patch \d+\)"),
            rf"\g<1>v{target_ver} {label_paren}",
        ),
        (
            "note-404-version",
            re.compile(r"(ai-memory &middot; v)1\.0\.\d+ \(Patch \d+\)"),
            rf"\g<1>{target_ver} {label_paren}",
        ),
        # Install CTAs and headings
        (
            "install-cta",
            re.compile(r"(Install\s+v)1\.0\.\d+(</a>)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "install-heading",
            re.compile(r"(Official Install Commands \(v)1\.0\.\d+(\))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "install-official-binary",
            re.compile(r"(Install the Official v)1\.0\.\d+ \(Patch \d+\)"),
            rf"\g<1>{target_ver} {label_paren}",
        ),
        (
            "expect-version-cli",
            re.compile(r"(Expect: ai-memory )1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        # Docker image tags & attestations
        (
            "docker-ghcr-tag",
            re.compile(r"(ghcr\.io/alphaonedev/ai-memory:)1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        # Shared footers across docs/*.html
        (
            "shared-footer-version",
            re.compile(r"(ai-memory-mcp\s+·\s+Apache 2\.0\s+·\s+v)1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        # Rigor strip headers
        (
            "rigor-strip-header",
            re.compile(r"(Verified `?v)1\.0\.\d+(`? Engineering Rigor)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        # Machine-readable llms.txt / llms-full.txt / index.html current binary claims
        (
            "single-binary-version",
            re.compile(r"(Ships one Rust binary \(`v)1\.0\.\d+(`, schema `v109`\))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "operate-ai-memory-version",
            re.compile(r"(operate (?:<b>|`)ai-memory v)1\.0\.\d+((?:</b>|`))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "current-release-heading",
            re.compile(r"(<h2>v)1\.0\.\d+( is the current release\.</h2>)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "current-release-cell",
            re.compile(r'(<td>Current release</td><td class="num">v)1\.0\.\d+(</td>)'),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "current-release-ships-today",
            re.compile(r"(Public release sequence\. v)1\.0\.\d+( is what ships today)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        # Tier pills & current build claims
        (
            "tier-ships-in",
            re.compile(r"(Tier [1-5] · ships in v)1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        (
            "in-the-build",
            re.compile(r"(in the v)1\.0\.\d+( build)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "fresh-install-version",
            re.compile(r"(A fresh v)1\.0\.\d+( install)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "ships-forms-version",
            re.compile(r'(<p class="tagline">v)1\.0\.\d+( ships )'),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "schema-version-label",
            re.compile(r"(Schema version \(v)1\.0\.\d+(\))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "config-complete-label",
            re.compile(r"(Complete v)1\.0\.\d+( config)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "atlas-nav-label",
            re.compile(r"(Full v)1\.0\.\d+( architecture)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "atlas-short-link",
            re.compile(r'(<a href="\./at-a-glance\.html">v)1\.0\.\d+( Atlas</a>)'),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "tool-count-version",
            re.compile(r"(tool count: 106 at --profile full / 7 at --profile core \(v)1\.0\.\d+(\))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "live-channels-line",
            re.compile(
                r"(Live <code>v)1\.0\.\d+(</code> channels: Homebrew, crates\.io \(<code>)1\.0\.\d+(</code>\), GHCR \(<code>:)1\.0\.\d+(</code>\), Fedora/EPEL COPR \(<code>)1\.0\.\d+(-1</code>)"
            ),
            rf"\g<1>{target_ver}\g<2>{target_ver}\g<3>{target_ver}\g<4>{target_ver}\g<5>",
        ),
        (
            "github-releases-link-text",
            re.compile(
                r'(href="https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+(">GitHub Releases v)1\.0\.\d+(</a>)'
            ),
            rf"\g<1>{target_ver}\g<2>{target_ver}\g<3>",
        ),
        (
            "shipping-code-audit",
            re.compile(r"(audited against the shipping v)1\.0\.\d+( code)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "roadmap-llms-link",
            re.compile(r"(\[Roadmap \(v)1\.0\.\d+( & v1\.1\.0\)\])"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "evidence-frozen-title",
            re.compile(r"(Evidence — frozen public claims for v)1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        (
            "evidence-frozen-badge",
            re.compile(r"(FROZEN · v)1\.0\.\d+( · release/v)1\.0\.\d+"),
            rf"\g<1>{target_ver}\g<2>{target_ver}",
        ),
        (
            "evidence-eyebrow",
            re.compile(r"(Frozen facts · v)1\.0\.\d+"),
            rf"\g<1>{target_ver}",
        ),
        (
            "evidence-counted-from",
            re.compile(r"(counted directly from the v)1\.0\.\d+( source tree)"),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "release-tag-link-readme",
            re.compile(
                r"(Annotated SSH-signed tag \[`v)1\.0\.\d+(`\]\(https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+(\) \(Patch )\d+( on the `v1\.0\.0` GA)"
            ),
            rf"\g<1>{target_ver}\g<2>{target_ver}\g<3>{patch_label.replace('Patch ', '')}\g<4>",
        ),
        (
            "readme-release-badge-link",
            re.compile(
                r"(\[!\[Release\]\(https://img\.shields\.io/badge/release-v"
                + re.escape(target_ver)
                + r"-2ea043\?logo=github\)\]\(https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+(\))"
            ),
            rf"\g<1>{target_ver}\g<2>",
        ),
        (
            "llms-release-binaries-tag",
            re.compile(
                r"(Release binaries \(.*?SBOM\): https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+"
            ),
            rf"\g<1>{target_ver}",
        ),
        (
            "llms-github-release-url",
            re.compile(r"(GitHub Release \(v)1\.0\.\d+(\))"),
            rf"\g<1>{target_ver}\g<2>",
        ),
    ]

    if commit_sha:
        short_sha = commit_sha[:9]
        rules.append(
            (
                "index-rigor-signed-tag",
                re.compile(
                    r'(Signed tag <a href="https://github\.com/alphaonedev/ai-memory-mcp/releases/tag/v)1\.0\.\d+("><code>v)1\.0\.\d+(</code></a> \(<code>)[0-9a-f]{7,12}(</code>)'
                ),
                rf"\g<1>{target_ver}\g<2>{target_ver}\g<3>{short_sha}\g<4>",
            )
        )
    return rules


def sync_file_text(
    rel_path: str,
    text: str,
    target_ver: str,
    patch_label: str,
    commit_sha: str | None,
) -> tuple[str, list[DriftFinding]]:
    rules = build_replacement_rules(target_ver, patch_label, commit_sha)
    findings: list[DriftFinding] = []
    out_lines: list[str] = []

    for line_no, line in enumerate(text.splitlines(keepends=True), 1):
        if is_historical_line(line):
            out_lines.append(line)
            continue
        new_line = line
        for rule_name, rx, repl in rules:
            # Skip prose-only rules in historical-heavy files except headers/footers/docker/install/evidence
            if rel_path in HISTORICAL_HEAVY_FILES and rule_name in (
                "in-the-build",
                "fresh-install-version",
                "ships-forms-version",
            ):
                continue
            updated = rx.sub(repl, new_line)
            if updated != new_line:
                findings.append(
                    DriftFinding(
                        rel_path=rel_path,
                        line_no=line_no,
                        rule=rule_name,
                        snippet=new_line.strip()[:120],
                    )
                )
                new_line = updated
        out_lines.append(new_line)

    return "".join(out_lines), findings


def check_whats_new_has_version(repo_root: pathlib.Path, target_ver: str) -> list[DriftFinding]:
    wn = repo_root / "docs" / "whats-new-v10.html"
    if not wn.is_file():
        return []
    txt = wn.read_text(encoding="utf-8")
    if f"v{target_ver}" not in txt:
        return [
            DriftFinding(
                rel_path="docs/whats-new-v10.html",
                line_no=1,
                rule="whats-new-missing-release-section",
                snippet=f"docs/whats-new-v10.html has no section for v{target_ver}",
            )
        ]
    return []


def run(
    repo_root: pathlib.Path,
    target_ver: str,
    patch_label: str,
    commit_sha: str | None,
    apply: bool,
    docs_only: bool,
) -> tuple[list[DriftFinding], int]:
    all_findings: list[DriftFinding] = []
    changed_files = 0

    for path in collect_target_files(repo_root, docs_only=docs_only):
        rel = path.relative_to(repo_root).as_posix()
        # docs/whats-new-v10.html contains dated per-release sections; never
        # regex-rewrite its body — enforce presence of v{target_ver} via
        # check_whats_new_has_version() instead.
        if rel == "docs/whats-new-v10.html":
            continue
        orig = path.read_text(encoding="utf-8")
        updated, findings = sync_file_text(rel, orig, target_ver, patch_label, commit_sha)
        if findings:
            all_findings.extend(findings)
            if apply and updated != orig:
                path.write_text(updated, encoding="utf-8")
                changed_files += 1

    all_findings.extend(check_whats_new_has_version(repo_root, target_ver))
    return all_findings, changed_files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Fail non-zero if any current-release docs drift exists")
    mode.add_argument("--apply", action="store_true", help="Synchronize current-release markers in place")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--version", default=None, help="Target SemVer (defaults to Cargo.toml package version)")
    parser.add_argument("--patch-label", default=None, help='Human label, e.g. "Patch 3" or "GA"')
    parser.add_argument("--commit", default=None, help="Release commit SHA (7-40 hex chars) for rigor strip")
    parser.add_argument("--docs-only", action="store_true", help="Only scan/update docs/** (skip README.md)")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    target_ver = args.version or read_cargo_version(repo_root)
    if not SEMVER_RE.match(target_ver):
        wa.err(f"ERROR: invalid --version {target_ver!r}")
        return 2
    patch_label = args.patch_label or default_patch_label(target_ver)

    findings, changed = run(
        repo_root=repo_root,
        target_ver=target_ver,
        patch_label=patch_label,
        commit_sha=args.commit,
        apply=args.apply,
        docs_only=args.docs_only,
    )

    if args.apply:
        wa.out(f"sync_release_docs: updated {changed} file(s) ({len(findings)} marker(s)) for v{target_ver} ({patch_label})")
        # Re-run check immediately to report any remaining manual items (e.g. whats-new section)
        remaining, _ = run(
            repo_root=repo_root,
            target_ver=target_ver,
            patch_label=patch_label,
            commit_sha=args.commit,
            apply=False,
            docs_only=args.docs_only,
        )
        if remaining:
            wa.out(f"Remaining manual drift items ({len(remaining)}):")
            for f in remaining:
                wa.out(f"  {f.rel_path}:{f.line_no} [{f.rule}] {f.snippet}")
            return 1
        wa.out(f"PASS: 0 current-release docs drift items remaining for v{target_ver}")
        return 0

    if findings:
        wa.out(f"FAIL: {len(findings)} release-docs drift item(s) found for v{target_ver} ({patch_label}):")
        for f in findings:
            wa.out(f"  {f.rel_path}:{f.line_no} [{f.rule}] {f.snippet}")
        return 1

    wa.out(f"PASS: 0 release-docs drift items for v{target_ver} ({patch_label})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
