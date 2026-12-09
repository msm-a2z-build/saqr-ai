# PUSH_NOTES

Generated from the tracked tree at its head on 2026-12-09 22:41 UTC.
The newest commit in the list below is the head this archive was built from.
Every number below was read off a run, not written by hand.

## Commits in this archive, oldest first

```
aa4daf6 tools: print a capability manifest a control plane can register, and pin a call to a declared worker with the refusal recorded
693720a docs: cite the commit behind the capability and worker rows
4c4d12c docs: regenerate push notes from this head
cc09e3c docs: write the Burp note plainly, with the install steps, the cost and the artifacts that would prove it
8451bd8 docs: regenerate push notes from this head
50f2674 recon: three passive subdomain sources, each parsed on its own and only when the engagement names it, with a failure recorded as a failure
ddb62a2 docs: cite the commit behind the subdomain rows
f08f896 docs: regenerate push notes from this head
0d9c4dd assets: write the asset graph with named relations and a priority per asset, with the reasons kept
12959ad docs: cite the commit behind the graph and priority rows
c67bd18 docs: regenerate push notes from this head
d8287c4 ports: connect-scan only the ports the engagement named, gated per host and port, capped by its own attempt budget, with a recorded refusal instead of a silent stop
fa51a44 docs: cite the commit behind the ports row
7b9a53f docs: regenerate push notes from this head
a69db56 ports: cross-check scan_ports against the scope entry and take the narrower list, refusing the rest with its reason
```

## Tests

```bash
python3 -m unittest discover -s tests      # 278 tests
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
