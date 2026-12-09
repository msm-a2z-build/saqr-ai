# Vendored: ScopeProof

- Source repository: https://github.com/msm-a2z-build/scopeproof (private)
- Source commit: `580b88719ae5fc2162c748cf8683686a6cd48625`
- Source commit subject: README: export command and decline reasons
- Copied: 10 December 2026, from a fresh clone of that commit
- Method: `cp -a` of the tree at that commit, with `.git` removed. No history was rewritten and no
  file was dropped. The two repositories are now one product in one repository; ScopeProof's history
  stays in its original repository, and this directory is the current tree.

ScopeProof is the security module of Saqr AI. Its tests run inside this repository's suite
(`tests/test_vendored_scopeproof.py` runs `vendor/scopeproof/tests`), so a change that breaks them
fails the platform build.

To update it: copy the newer tree over this directory, update the commit sha and date above, and run
the suite.
