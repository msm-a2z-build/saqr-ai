# PUSH_NOTES

Generated from the tracked tree at its head on 2026-12-09 22:32 UTC.
The newest commit in the list below is the head this archive was built from.
Every number below was read off a run, not written by hand.

## Commits in this archive, oldest first

```
e435302 docs: regenerate push notes from this head
a65cc0e console: numbers, verification verdicts and tool runs read from the evidence database; stats reports verdicts, tool runs and the intel index
59f0299 readme: cite the commit that added the console panels
af7692b docs: regenerate push notes from this head
6eebb44 intel: query the index at run time from the planner; every retrieved record travels as a lead and never as a finding
f84b244 docs: cite the commit that wired the index into the planner
a2f14f5 docs: regenerate push notes from this head
7a0ff88 catalogue: load CWE and CAPEC into their own tables and label every finding with its weakness and the patterns that target it
a08be4d readme: cite the commit that loaded the weakness catalogue
3015455 docs: regenerate push notes from this head
4afe657 assets: build the inventory from a recorded surface and the site's own files, with provenance, discovery date and a compare, and refuse to read a page as a file
eb91c7d docs: cite the commit behind the asset inventory rows
b8a6756 docs: regenerate push notes from this head
9eea61d recon: record products and versions and where the ways in are, and bind each product to the advisories that mention it as a lead
f1ed419 docs: cite the commit behind the fingerprint rows
```

## Tests

```bash
python3 -m unittest discover -s tests      # 240 tests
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
