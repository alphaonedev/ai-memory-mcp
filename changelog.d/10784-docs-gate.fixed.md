- **A CI gate now keeps the A2A documentation complete (#10784).**
  `scripts/check_a2a_docs_coverage.py` derives MCP tools, HTTP routes, CLI
  verbs and nested subcommands, environment variables and configuration keys
  from source; each one is either documented in `docs/a2a/` (listed in
  `MANIFEST.txt`) or excluded with a class and a reason in `EXCLUSIONS.txt`,
  and an unclassified, stale or reasonless item fails the gate. A `#[cfg]`
  condition is evaluated as a boolean expression, and an item counts as
  test-only only when every build that compiles it is a test build; a
  condition the gate cannot read counts as production. Names built with
  `concat!`, `serde(alias)` configuration keys and clap `env = "..."` are
  derived. A form the gate cannot read, such as a bare clap `env` or a
  `concat!` with a non-literal argument, is a finding. An exclusion reason
  must be prose with at least four distinct words. A section counts only
  when a reader sees it: a rendered heading, every required label filled, a
  source reference at an existing line and a matching HTML anchor.
  `scripts/render-a2a-docs.py --check` fails when a committed page differs
  from a fresh render of its markdown source, when a markdown source has no
  page, and when a page under `docs/a2a/` has no markdown source.
