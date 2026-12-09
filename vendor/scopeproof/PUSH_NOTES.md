# PUSH_NOTES

Generated from the tracked tree at its head on 2026-12-09 22:58 UTC.
The newest commit in the list below is the head this archive was built from.
Every number below was read off a run, not written by hand.

## Commits in this archive, oldest first

```
f185034 docs: cite the commit
263b9e2 docs: regenerate push notes from this head
6ae4df9 recon dispatches to the external tools and records what did not run
0258cb3 docs: cite the recon tool dispatch
0c51e0a docs: regenerate push notes from this head
e6c1ee5 endpoint inventory: canonical identity, exchange-time provenance, stored history
389752a docs: cite the endpoint inventory, its provenance and its stored history
9d5c03f docs: regenerate push notes from this head
d8a3617 program intelligence: read a bug bounty policy and hold the work to it
a73ca71 docs: section 2 rows and the program policy section cite d8a3617
d1c0f11 docs: regenerate push notes from this head
f6d768a research planning: coverage gaps, paths from what was found, priority and a plan
a5b432d docs: section 2 planning rows and the research section cite f6d768a
5093c54 docs: regenerate push notes from this head
a553831 findings state the impact they observed, or they are refused at creation
```

## Tests

```bash
python3 -m unittest discover -s tests      # 350 tests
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
