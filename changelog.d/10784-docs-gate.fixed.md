- **A CI gate now keeps the A2A documentation complete (#10784).**
  `scripts/check_a2a_docs_coverage.py` derives MCP tools, HTTP routes, CLI
  verbs and nested subcommands, environment variables and configuration keys
  from source; each one is either documented in `docs/a2a/` (listed in
  `MANIFEST.txt`) or excluded with a class and a reason in `EXCLUSIONS.txt`,
  and an unclassified, stale or reasonless item fails the gate. A section
  counts only when a reader sees it: a rendered heading, every required label
  filled, a source reference at an existing line and a matching HTML anchor.
  `scripts/render-a2a-docs.py --check` fails when a committed page differs
  from a fresh render of its markdown source.
