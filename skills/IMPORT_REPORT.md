# Skill catalog import

All 2006 rows of the catalog are present in this repository.

## State

- imported and hash-verified: 2006
- enabled by default (permissive licences): 1550
- present but disabled: 456
- hash mismatch against the catalog: 0
- missing upstream: 0

The switch is `skills/skills_policy.json` -> `allow_restrictive_licences` (default false). Off, a restrictive skill cannot be enabled, by the gate and not by a comment. On, the licence check passes and the skill still needs declared tools, a passing eval and a signature before it runs.

## Why each disabled group is disabled

- 409 skills: repo carries CC BY-NC (HackTricks) content inside an Apache-2.0 header, so the non-commercial part is not ours to ship enabled
- 33 skills: CC BY-SA 4.0: share-alike would require the derivative to carry the same licence
- 14 skills: AGPL-3.0: network use of a modified copy would force source disclosure, which would reach the product he sells

## What the numbers do not claim

- Declared tools across the whole catalog: 1 of 2006.
- So the permissive set is usable as reference text today, and none of it can call a tool until someone declares its tools, writes its eval and signs it.
- Duplicates were imported as they appear in the catalog; the catalog's own `duplicate_of` column is preserved in each manifest.
