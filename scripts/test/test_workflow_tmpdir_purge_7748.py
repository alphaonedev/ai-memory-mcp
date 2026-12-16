#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Pin the #7748 runner-TMPDIR purge wiring in the self-hosted CI jobs.

Read from the workflow text (stdlib only, Python 3.9+; PyYAML is not
guaranteed on every node), mirroring test_workflow_sweep_7160.py. For each
job that can run on a self-hosted runner (ci.yml ``check``, cert-postgres-age,
postgres-ignored, session-boot-lifetime ``lifetime-tests``):

  (a) exactly one pre-job purge step exists and it is the step right after
      ``actions/checkout``; its ``if:`` is the self-hosted + same-repo guard;
  (b) exactly one post-job purge step exists, it is the LAST step of the job,
      and its ``if:`` is ``always() &&`` plus the same guard (plus the
      docs-only clause where the job carries the classify gate);
  (c) both run ``python3 scripts/ci/clean_job_tmpdir.py --apply`` and neither
      may fail silently (no ``continue-on-error``);
  (d) no other workflow carries a self-hosted job without the pair.

Run: python3 scripts/test/test_workflow_tmpdir_purge_7748.py
"""
import os
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# TMPDIR_PURGE_WORKFLOWS points the pins at another copy of the workflows (reviewer RED runs).
WORKFLOWS = Path(os.environ.get("TMPDIR_PURGE_WORKFLOWS") or str(REPO / ".github" / "workflows"))
PRE_NAME = "Purge runner TMPDIR leftovers (#7748)"
POST_NAME = PRE_NAME + " (post-job)"
RUN = "python3 -I scripts/ci/clean_job_tmpdir.py --apply"
GUARD = (
    "runner.environment == 'self-hosted' && (github.event_name != 'pull_request' || "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)
CI_PREFIX = "needs.classify.outputs.cargo_skip != 'true' && env.LEG_SKIP != 'true' && "
TIER_SUFFIX = " && contains(needs.classify.outputs.check_tiers, matrix.tier)"
DOCS_SUFFIX = " && steps.docs.outputs.docs_only != 'true'"
# (workflow file, job id, pre-step expected if, post-step expected if, preceding step label)
JOBS = (
    ("ci.yml", "check", CI_PREFIX + GUARD + TIER_SUFFIX, "always() && " + CI_PREFIX + GUARD + TIER_SUFFIX,
     "Prune stale runner TMPDIR (#8634)"),
    ("cert-postgres-age.yml", "cert-postgres-age", GUARD + DOCS_SUFFIX, "always() && " + GUARD, "Docs-only short-circuit (#9683)"),
    ("coverage.yml", "coverage-shard", GUARD, "always() && " + GUARD, "Prune stale runner TMPDIR (#8634)"),
    ("coverage.yml", "per-module-thresholds", GUARD, "always() && " + GUARD, "Prune stale runner TMPDIR (#8634)"),
    ("postgres-ignored.yml", "postgres-ignored", GUARD + DOCS_SUFFIX, "always() && " + GUARD, "Docs-only short-circuit (#9683)"),
    ("rust-cache-warm.yml", "coverage", GUARD, "always() && " + GUARD, "Prune stale runner TMPDIR (#8634)"),
    ("session-boot-lifetime.yml", "lifetime-tests", GUARD, "always() && " + GUARD, "actions/checkout"),
)
SELF_HOSTED_RE = re.compile(r"^\s*(?:runs-on:.*|runner:.*)(self-hosted|linux-fed|macos-fed)")


def read(path):
    return path.read_text(encoding="utf-8")


def job_lines(text, job):
    """Lines of the top-level ``job:`` from its header to the next job."""
    lines = text.splitlines()
    start = lines.index("  %s:" % job)
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i]):
            end = i
            break
    return lines[start:end]


def steps(job):
    """Split the job's ``steps:`` list into one line list per step."""
    out = []
    in_steps = False
    for ln in job:
        if re.match(r"^    steps:\s*$", ln):
            in_steps = True
            continue
        if not in_steps:
            continue
        if re.match(r"^      - ", ln):
            out.append([ln])
        elif out:
            out[-1].append(ln)
    return out


def field(step, key):
    for ln in step:
        m = re.match(r"^\s+(?:- )?%s:\s*(.*)$" % re.escape(key), ln)
        if m:
            return m.group(1).strip()
    return ""


def named(all_steps, name):
    return [s for s in all_steps if field(s, "name") == name]


class PurgeSteps(unittest.TestCase):
    def each_job(self):
        for wf, job, pre_if, post_if, after_label in JOBS:
            all_steps = steps(job_lines(read(WORKFLOWS / wf), job))
            self.assertTrue(all_steps, "%s %s: no steps parsed" % (wf, job))
            yield wf, job, pre_if, post_if, after_label, all_steps

    def test_pre_and_post_steps_exist_once_7748(self):
        for wf, job, _, _, _, all_steps in self.each_job():
            self.assertEqual(len(named(all_steps, PRE_NAME)), 1, "%s %s pre" % (wf, job))
            self.assertEqual(len(named(all_steps, POST_NAME)), 1, "%s %s post" % (wf, job))

    def test_pre_step_is_first_after_checkout_with_exact_guard_7748(self):
        for wf, job, pre_if, _, after_label, all_steps in self.each_job():
            if after_label == "actions/checkout":
                anchor = [i for i, s in enumerate(all_steps) if "uses: actions/checkout@" in s[0]]
            else:
                anchor = [i for i, s in enumerate(all_steps) if field(s, "name") == after_label]
            self.assertEqual(len(anchor), 1, "%s %s anchor %s" % (wf, job, after_label))
            pre = named(all_steps, PRE_NAME)[0]
            self.assertIs(all_steps[anchor[0] + 1], pre, "%s %s pre not right after %s" % (wf, job, after_label))
            self.assertEqual(field(pre, "if"), pre_if, "%s %s" % (wf, job))

    def test_post_step_is_last_with_always_guard_7748(self):
        for wf, job, _, post_if, _, all_steps in self.each_job():
            post = named(all_steps, POST_NAME)[0]
            self.assertIs(all_steps[-1], post, "%s %s post is not the last step" % (wf, job))
            self.assertEqual(field(post, "if"), post_if, "%s %s" % (wf, job))

    def test_steps_run_the_script_and_cannot_fail_silently_7748(self):
        for wf, job, _, _, _, all_steps in self.each_job():
            for name in (PRE_NAME, POST_NAME):
                step = named(all_steps, name)[0]
                self.assertEqual(field(step, "run"), RUN, "%s %s %s" % (wf, job, name))
                self.assertEqual(field(step, "continue-on-error"), "")

    def test_this_pin_runs_in_ci_7748(self):
        """Exactly one unconditional, fail-loud ``classify`` step runs this file (the SweepTestsRunInCi shape, #7160)."""
        me = "scripts/test/test_workflow_tmpdir_purge_7748.py"
        classify = steps(job_lines(read(WORKFLOWS / "ci.yml"), "classify"))
        found = [s for s in classify if "python3 -I" in field(s, "run") and me in field(s, "run")]
        self.assertEqual(len(found), 1, "no single classify step runs %s" % me)
        self.assertEqual(field(found[0], "if"), "", "the pin must run on every event")
        self.assertEqual(field(found[0], "continue-on-error"), "")

    def test_no_other_workflow_has_an_unpaired_self_hosted_job_7748(self):
        covered = set(wf for wf, *_ in JOBS)
        for path in sorted(WORKFLOWS.glob("*.yml")):
            if path.name in covered:
                continue
            for ln in read(path).splitlines():
                if ln.lstrip().startswith("#"):
                    continue
                self.assertIsNone(SELF_HOSTED_RE.match(ln), "%s: self-hosted job without the purge pair: %s" % (path.name, ln))


if __name__ == "__main__":
    unittest.main()
