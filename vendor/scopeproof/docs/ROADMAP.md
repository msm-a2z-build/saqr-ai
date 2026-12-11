# Roadmap

Ordered by what a buyer asks for first.

## Shipped in v0.2

- Planning layer: reads a recorded page, models its inputs, and decides which
  tests it justifies, with a written reason, the exact requests and the risk.
- Five active tests (reflected input, database error text, redirect destination,
  CORS origin, well-known paths), each of which runs only after a named person
  approves that proposal against a reference, with the request list frozen at
  approval and re-checked before execution.
- Appendix D in both reports: every test, who approved it, the reference, and
  the result, including the tests that were declined or are still waiting.
- Skill catalog with mandatory front matter, SHA-256 pins, trust tiers, static
  review and quarantine. Agent-written skills never load.
- Evidence model: fact separated from inference, literal quote checked against
  the record, source and proof level on every finding, evidence roles, and
  append-only finding versions that refuse a stale write.
- Report gate: refuses to render a finding without evidence, a quote or a proof
  level, and refuses while any evidence link is broken.
- Arabic client report, RTL, with every check's fact, meaning and recommendation
  written in Arabic rather than machine-translated at render time.

## Next (v0.3)

- Approval queue for scope changes: a new host added mid-engagement needs a
  signed-off change recorded in the audit chain before the gate will allow it.
- More approved tests, each still read-only and single-request: HTTP method
  handling, cache deception, and a bounded check for directory listing on a
  discovered directory rather than a guessed one.
- TrafficLab import bridge: read the capture app's export directly, map each
  recorded request to an endpoint and its parameters, and mark which ones a
  human should review first.
- Authenticated passive review: accept a session cookie or token at scan time,
  use it only in memory, and never write it to the evidence store.
- Per-skill evaluation harness: the same page set with a skill enabled and
  disabled, so a catalogue entry earns its place with a number.

## Then (v0.3)

- Coverage view: endpoints seen vs endpoints reviewed, per host.
- SARIF and CSV export alongside the HTML and JSON report.
- Report templates per client, with the digest block fixed in place.
- Certificate and DNS change monitoring for the engagement's hosts, so a
  re-test shows what moved.

## Later

- Multi-engagement workspace with a client portal for report delivery.
- SSO and role separation (tester, reviewer, client viewer).
- Signed PDF export with a timestamp authority.

## Explicitly out of scope

- Autonomous exploitation, payload fuzzing and credential attacks. A buyer who
  wants those is buying a different product with a different legal posture.
