# The skill catalog

A skill in ScopeProof is a short methodology note: when to look, what to check,
what counts as proof, and when to stop. It is text. It never executes, and the
runtime that loads it cannot create or edit one.

## Why we write our own

The market catalogs we studied carry licence traps for a product that will be
sold: ARTEX is AGPL-3.0, so building on it would force source disclosure for a
networked product; Cybermes ships HackTricks content under CC BY-NC 4.0 inside
an Apache-2.0 repository, so the content is not usable commercially; and some
skill files in circulation are byte-identical copies of each other, which makes
provenance impossible to state to a buyer.

So the catalog here is authored in this repository, licensed proprietary, and
reviewed like code. The design borrows ideas, never text.

## File format

```
skills/<name>/SKILL.md
```

Front matter is `key: value`, lists are `[a, b]`:

```
name: headers                       # must match the folder name
description: <= 60 chars for the index
version: 1.0.0                      # semver
license: proprietary                # only this value passes
source: scopeproof:authored
owner: scopeproof maintainers
capabilities: [http]                # http or none; shell and files are refused
allowed_tools: [http.get, http.head, evidence.read]
scope: required                     # the skill cannot be used off-scope
evidence: required                  # a finding must cite the exchange
proof_level: recorded_activity
verify: what proves the finding, in one sentence
checks: [csp-missing, hsts-missing]
```

The body has four required sections: `## Use when`, `## Steps`, `## Evidence`,
`## Stop`. Bodies are capped at 4000 characters, and code blocks are refused.

## Trust tiers

| Tier | Meaning | Loads by default |
| --- | --- | --- |
| core | authored here, reviewed at merge | yes |
| verified | authored here, second reviewer named | yes |
| community | imported text | no, needs `--allow-community` |
| agent-created | written by an agent | never |

`agent-created` is refused unconditionally. A tool that lets the model write the
instructions it then follows has changed what the buyer approved, and no audit
line fixes that.

## Pinning

`skills/manifest.json` holds a SHA-256 for every skill. On load:

- a file whose hash does not match its pin is quarantined, not loaded;
- a file with no pin is quarantined;
- a skill that fails the static review is quarantined;
- `assert_unchanged()` re-hashes before a skill is used, so a file swapped
  mid-run is caught.

Pins are written by a person:

```
python3 -m scopeproof skills catalog --tier headers=verified
python3 -m scopeproof skills verify      # CI: 0 issues or fail
python3 -m scopeproof skills list
python3 -m scopeproof skills show headers
```

## Static review

`skilllint.py` runs pattern checks for the things that turn a note into an
instruction: payload and exploitation vocabulary, offensive tool names, shell
composition characters, code execution calls, credential-looking strings,
prompt-redirection phrases, unfinished markers, and any request for capability
this product does not have.

The scan is pattern based and therefore incomplete. It is the cheap gate before
a human reads the file, and the pin is what makes the review binding: text that
changes after review stops loading.

## What the agent can see

The model gets the index only: name and a description of at most 60 characters.
Full text is loaded when a check maps to a skill, and that is the whole surface.
There is no tool, CLI action or API route that writes a skill; a test asserts the
loader module has no write path.
