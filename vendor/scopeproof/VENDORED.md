# Vendored: ScopeProof

- Source: `msm-a2z-build/scopeproof`, tree at commit `d224ccd` (the archive `scopeproof-d224ccd.zip`).
- Supersedes the earlier vendored copies at `52fe9dd` and `580b887` in one step.
- Vendored: 10 December 2026.
- Method: the tracked tree copied whole. No history rewritten, no file dropped, the package directory
  keeps the name `scopeproof` and the test command is unchanged:
  `python3 -m unittest discover -s tests` (166 tests).

ScopeProof is the security module of Saqr AI. This repository is the only repository for it now; the old
`scopeproof` repository is not pushed to and is not a second product.

What this tree adds over the last copy: an independent verification engine (five verdict classes, scope
and quote re-checked, a live re-run compared byte for byte, alternative explanations named, a verifier
that may not approve its own finding, and a report set refused while any finding is unreportable); a tool
registry (one entry per tool with category, traffic flag, permission, parser, arguments, install hint and
timeout, deny by default, a `tool_runs` row for every run including refused ones, output caps and a
process-group timeout); and parsers for nmap XML, nuclei jsonl, httpx jsonl, subfinder lines, semgrep
json and trivy json, each tested on recorded output.

Unverified, and stated by the module itself: none of those external binaries is installed on this
machine, so no parser has been run against a live tool; discovery reports what is present and absent on
PATH and refuses to count `/usr/local/bin/httpx` as projectdiscovery httpx. The Burp provider has never
been driven against a real Burp installation and reports `verified_against_real_burp: false`.

Its tests run inside this repository's suite (`tests/test_vendored_scopeproof.py`), so a platform change
that breaks the security module fails the platform build. Two sample engagement files
(`engagement.json`, `engagement-recon.json`) are demo data, not credentials. The stop switch is the file
`STOP` in the run directory, and anything that sends traffic consults `scopeproof.killswitch` first.

To update: unzip a newer tree over this directory, update the commit and date above, run the suite.
