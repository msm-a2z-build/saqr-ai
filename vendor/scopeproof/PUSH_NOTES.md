# PUSH_NOTES

This archive is the tracked tree of `scopeproof` at the commit named below. It is the
replacement for a direct push: the web uploader route returns HTTP 400 on commit for this
repository, so the tree travels as a zip and someone with working credentials vendors it.

## Commits in this archive, oldest first

| Commit | What it does |
| --- | --- |
| `1c733b3` | export: one command for the client deliverable; declines keep their reason in both languages |
| `b321fdd` | report: counts and plan counts on their own lines, labels first; console: show why a plan was declined; `serve --data-dir` finds `evidence.db` at the dir root |
| `1acad4b` | recon: map the surface inside the scope (hosts, tech, endpoints, forms, js, secrets) with passive sources gated by the engagement; intel: local CVE index from KEV, NVD and GitHub advisories with FTS matching |
| `54c987c` | browser: gated Playwright loop with flow mapping, two-session replay, anonymous baseline control, and findings stored against evidence |
| `3c9ffa1` | docs: the user's 29-section offensive spec verbatim with provenance, plus a requirement-by-requirement status file; killswitch: stop switch read on every request, CLI `stop`/`resume`/`stats` |
| `0c01699` | mcp: MCP client (streamable http, sse, stdio) with per-tool permissions, and a Burp provider that gates every send through the scope and the stop switch; README rewritten |
| `8a35e90` | readme: cite the commit that added the MCP client |
| (this commit) | docs: push notes for whoever vendors this tree |

The remote `msm-a2z-build/scopeproof` is at `580b887`. Everything above it is new.

## What is in the tree that was not in 580b887

New modules: `scopeproof/recon.py`, `scopeproof/intel.py`, `scopeproof/browser.py`,
`scopeproof/mcp.py`, `scopeproof/burp.py`, `scopeproof/killswitch.py`.
Changed: `scopeproof/config.py` (passive sources), `scopeproof/httpclient.py` (stop switch),
`scopeproof/__main__.py` (recon, hunt, intel, stop, resume, stats), `scopeproof/report.py`
and `scopeproof/i18n.py` (per-line counts), `scopeproof/server.py` and `scopeproof/ui/index.html`
(decline reason), `README.md`.
New tests: `tests/test_recon.py`, `tests/test_intel.py`, `tests/test_browser.py`,
`tests/test_killswitch.py`, `tests/test_mcp.py`, and the fixture app `tests/fixture_app.py`.
New docs: `docs/SPEC_OFFENSIVE.md`, `docs/SPEC_STATUS.md`, this file.

## How to run the tests

```bash
python3 -m unittest discover -s tests      # 114 tests, ~8 s
```

Two of them (`tests/test_browser.py`) drive a real Chrome through Playwright and skip
themselves when Playwright or a Chrome binary is missing. Nothing else needs a network
connection.

## Runtime requirements

- Python 3.10 or newer. Standard library only for the engine, the evidence store, the CVE
  index and the report writer.
- `playwright` (pip) for the browser loop, plus any Chrome or Chromium binary. On the machine
  this was built on: `pip install playwright` and the system Chrome at `/usr/bin/google-chrome`,
  passed to Playwright as `executable_path` so no browser download is needed.
- Outbound HTTPS for `scopeproof intel update` (CISA KEV, NVD, GitHub advisories) and for any
  recon or scan run against an authorized target.
- `node` and `npx` only if you want to drive the MCP client against a Node-based MCP server.
  The reference server used for the MCP tests is `@modelcontextprotocol/server-everything`.
- No root, no docker, no maven, no Gradle. Tested on 1 vCPU and 2 GB of RAM.

## Notes for whoever merges this into `saqr-ai`

- The package imports as `scopeproof`; keep the directory name when vendoring under
  `vendor/scopeproof` or the imports in the tests need rewriting.
- `engagement.json` and `engagement-recon.json` in the repo root are sample engagements for
  the owner's own demo host. They are not credentials.
- The stop switch is the file `STOP` in the run directory (`<data-dir>/STOP`). Anything that
  sends traffic must consult `scopeproof.killswitch` before it does.
- The Burp provider has never been run against a real Burp installation. `docs/SPEC_STATUS.md`
  says so, and the provider reports `verified_against_real_burp: false` about itself.
