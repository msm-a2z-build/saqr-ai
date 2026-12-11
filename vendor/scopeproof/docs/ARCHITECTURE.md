# Architecture

## Shape

One Python process, no dependencies outside the standard library, no service to
run. An engagement is a JSON file plus a data directory:

```
engagement.json            client, authorization reference, scope, limits
data/<engagement-id>/
  evidence.db              SQLite: exchanges, findings, plans, proposals, inventory
  audit.log                hash-chained JSONL, one line per decision
report.html / report.json  generated artifacts
```

The console (`serve`) is optional and binds to loopback only.

## Request path

```
url ──► ScopeGate.check ──► decision {allowed, reason, ip}
              │ denied                     │ allowed
              ▼                            ▼
        audit + Blocked            GatedClient._one(pinned ip)
                                           │
                                     store.add_exchange
                                           │
                                     audit "request"
                                           │
                                  checks.run_checks(exchange)
                                           │
                                   store.add_finding(evidence)
```

An active test takes a second path through the same chokepoint:

```
recorded page ──► planner.plan ──► proposal (nothing sent)
                                       │ person approves: name + reference
                                       ▼
                          frozen request list (sha256)
                                       ▼
                            plans.run_approved
                                       ▼
                          GatedClient.fetch ──► ScopeGate.check ──► network
                                       ▼
                     active.analyze ──► finding (carries plan_id)
```

`plans.run_approved` is the only caller that turns a proposal into a request, and
it only reads plans in status `approved`. It re-hashes the request list first, so
a proposal edited after approval does not run.

Nothing else in the codebase opens a socket to a target. `GatedClient` is the
single chokepoint, which is what makes the scope claim checkable by reading one
file.

## Gate rules, in order

1. URL parses and has scheme and host; embedded credentials are refused.
2. Path is decoded twice, then refused if it contains `..`, a backslash or a
   NUL byte.
3. Host matches a scope entry exactly, or is a subdomain of a `*.host` entry.
   The apex never matches a wildcard entry.
4. Scheme and port are both listed on the matching entry.
5. Path sits under one of the entry's prefixes.
6. Method is in the engagement's passive list (GET, HEAD, OPTIONS).
7. The host resolves, and every resolved address is public, unless that entry
   sets `allow_private_ip` (needed for internal engagements, opt-in per entry).
8. The validated IP is returned and the client connects to it directly, with
   the real hostname kept for SNI and the Host header.

Step 8 closes the DNS-rebinding window that a check-then-connect design leaves
open.

## Evidence model

An exchange row is immutable in practice: the store only inserts. It holds the
redacted request, the response status and headers, the body (capped by
`max_body_bytes`) and the body SHA-256. Findings reference exchange ids and the
store refuses a finding whose evidence list is empty. The report prints the
exchange inline, so a client can re-send the same request and compare.

Redaction happens before storage: `Authorization`, `Cookie`, `Set-Cookie`,
`X-Api-Key` and similar values become `<redacted>`. `Set-Cookie` keeps its
attribute names so the cookie checks can still judge Secure, HttpOnly and
SameSite.

## Audit chain

Each line carries `seq`, `prev` and `hash = sha256(prev + canonical(line))`.
Verification walks the file and recomputes. The head hash is printed in the
report next to a digest over scope, findings, exchange hashes and the head, so
a re-issued report can be compared with the copy the client holds.

## Trust boundaries

| Boundary | What crosses it | Control |
| --- | --- | --- |
| Process → target | HTTP requests | scope gate, method list, budget, pacing |
| Target → process | responses, redirects | size cap, manual redirect re-check, no script execution |
| Process → model | finding text, URLs, redacted excerpts | loopback endpoint enforced in `ModelClient` |
| Process → report | findings, evidence, audit head | HTML escaping, digest |
| Console → process | API calls | loopback bind, per-run bearer token, file mode 0600 |

## Limits and where they are enforced

- Request budget and pacing live on the engagement, enforced in `GatedClient`.
- Body cap and truncation are recorded on the exchange (`body_bytes`, note).
- The narrative falls back to templates when no model is reachable, so the
  report never blocks on a model.

## Skill catalog and evidence versions (v0.2)

Two subsystems sit beside the request path and change nothing about it: the
gate is untouched by both.

**Skills.** `skills/<name>/SKILL.md` is a methodology note with mandatory front
matter (scope required, evidence required, verify, checks, capabilities limited
to http). `skills/manifest.json` pins each file by SHA-256. `Catalog.load()`
verifies pins, runs the static review, and quarantines anything that changed,
failed review, asked for shell or file capability, or claims a non-commercial
licence. Trust tiers decide what may load at all: `agent-created` never does.
The model sees the index (name plus a 60-character description); full text is
used only when a check maps to a skill. No module in the runtime can write a
skill file.

**Evidence versions.** Findings are stored twice: a projection table for
reading and `finding_versions`, which is insert-only. `revise_finding` appends
the next version and refuses a caller that is behind (`StaleVersion`), so the
history of a finding survives every re-test. Evidence rows carry a role
(baseline, proof, verification, supporting). `integrity()` resolves every link,
and `report.assert_reportable()` refuses to render a report with a missing
quote, missing evidence, unknown proof level or broken link.

**Languages.** `i18n.py` holds the report furniture and the Arabic text of every
check (fact, inference, recommendation), so `--lang ar` produces an Arabic
report rather than a translated header over English body text. Evidence quotes
are never translated: a translated quote is not evidence.

## Extension points

- New check: a function over one exchange in `checks.py`; it must cite the
  exchange it was given, produce a literal quote and a proof level, and map to a
  skill through that skill's `checks` list.
- New evidence source: an importer in `inventory.py` that returns items the gate
  can check; imported URLs are filtered by the same gate as live requests.
- New report section: `report.py`, keeping the digest inputs explicit.
