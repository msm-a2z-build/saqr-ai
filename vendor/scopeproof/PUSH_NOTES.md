# PUSH_NOTES

Generated from the tracked tree at its head on 2026-12-09 22:23 UTC.
The newest commit in the list below is the head this archive was built from.
Every number below was read off a run, not written by hand.

## Commits in this archive, oldest first

```
b321fdd report: counts and plan counts on their own lines, labels first, so no viewer can reorder them; console: show why a plan was declined; serve --data-dir finds evidence.db at the dir root
1acad4b recon: map the surface inside the scope (hosts, tech, endpoints, forms, js, secrets) with passive sources gated by the engagement; intel: local CVE index from KEV, NVD and GitHub advisories with FTS matching
54c987c browser: gated Playwright loop with flow mapping, two-session replay, anonymous baseline control, and findings stored against evidence
3c9ffa1 docs: the user's 29-section offensive spec verbatim with provenance, plus a requirement-by-requirement status file; killswitch: stop switch read on every request, CLI stop/resume/stats
0c01699 mcp: MCP client (streamable http, sse, stdio) with per-tool permissions, and a Burp provider that gates every send through the scope and the stop switch; README rewritten to state what works, what is specified, and which tools are not integrated
8a35e90 readme: cite the commit that added the MCP client
52fe9dd docs: push notes for whoever vendors this tree
2080f22 verify: independent verification engine with the five verdict classes; one agent may not approve its own finding
c7c375e docs: record the verification engine in the README and in SPEC_STATUS section 20
3eb34fd tools: tool registry with per-tool permissions, discovery, real version probes, scope gate, parsers for six output formats, limits and a run history
d224ccd readme: cite the commit that added the tool registry
29bf107 bounty: HackerOne and Bugcrowd report shape with a computed CVSS score, duplicate detection, a sensitive-data gate and redaction
9648533 readme: cite the commit that added the bounty report gate
906eafe docs: regenerate push notes from this head
6e01eac docs: regenerate push notes from this head
```

## Tests

```bash
python3 -m unittest discover -s tests      # 196 tests
```

Two of them (`tests/test_browser.py`) drive a real Chrome through Playwright and skip
themselves when Playwright or a Chrome binary is missing. Nothing else needs a network.

## Runtime requirements

- Python 3.10 or newer. Standard library only for the engine, the evidence store, the CVE
  index and the report writer.
- `playwright` (pip) for the browser loop, plus any Chrome or Chromium binary, passed to
  Playwright as `executable_path` so no browser download is needed.
- Outbound HTTPS for `scopeproof intel update` and for recon or scan runs against an
  authorized target.
- `node` and `npx` only for a Node-based MCP server. The reference server used in the tests
  is `@modelcontextprotocol/server-everything`.
- No root, no docker, no maven, no Gradle. Tested on 1 vCPU and 2 GB of RAM.

## Merge notes

- The package imports as `scopeproof`; keep the directory name when vendoring under
  `vendor/scopeproof` or the imports in the tests need rewriting.
- `engagement.json` and `engagement-recon.json` in the repo root are sample engagements for
  the owner's own demo host. They are not credentials.
- The stop switch is the file `STOP` in the run directory (`<data-dir>/STOP`). Anything that
  sends traffic must consult `scopeproof.killswitch` before it does.
- The Burp provider has never been run against a real Burp installation, and it reports
  `verified_against_real_burp: false` about itself.
