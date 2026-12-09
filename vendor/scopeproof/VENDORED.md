# Vendored: ScopeProof

- Source: `msm-a2z-build/scopeproof`, tree at commit `52fe9dd` (the commit named "docs: push notes for
  whoever vendors this tree"; the commits it contains are listed in `PUSH_NOTES.md`).
- Delivered as `scopeproof-52fe9dd.zip`, 200 KB, 82 entries, unzipped into this directory.
- Vendored: 10 December 2026.
- Method: the tracked tree copied whole. No history rewritten, no file dropped, the package directory
  keeps the name `scopeproof` so its imports and tests work unchanged.

ScopeProof is the security module of Saqr AI. This repository is the only repository for it now; the
old `scopeproof` repository is not pushed to and is not a second product.

Its tests run inside this repository's suite (`tests/test_vendored_scopeproof.py`), so a platform
change that breaks the security module fails the platform build.

Two sample engagement files in this tree (`engagement.json`, `engagement-recon.json`) are demo data for
the owner's own host, not credentials. The stop switch is the file `STOP` in the run directory, and
anything that sends traffic consults `scopeproof.killswitch` first. The Burp provider has never been
driven against a real Burp installation and reports `verified_against_real_burp: false` about itself.

To update: unzip a newer tree over this directory, update the commit and date above, run the suite.
