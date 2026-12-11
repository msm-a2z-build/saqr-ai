# The evidence model

The report makes four claims to a client. Each one is enforced in code.

## 1. A finding exists only with evidence

`Store.add_finding` refuses a finding with no evidence unless the finding states
`no_traffic_reason`, for example a page behind a login the client did not
provide. The report prints that reason instead of evidence, so a reader can see
what was not checked.

## 2. Fact is separate from inference

Every finding has:

- **fact**: what was recorded. "The response carried no Content-Security-Policy
  header."
- **inference**: what it means. "A page with no policy gives injected script
  full run of the origin."

The report prints them under different headings, and the Arabic report
translates both. A reader can disagree with the inference without disputing the
fact.

## 3. Every finding quotes the response

A finding carries a `quote` of at least 12 characters, and the store checks that
the quote appears verbatim in at least one cited exchange (request line, recorded
headers, recorded body). A finding that describes something the record does not
contain is refused at write time, not caught later in review.

Absence findings quote the recorded header block: it is literally what the
server sent, and what it did not.

## 4. Every fact names its source and proof level

- `source`: `check:<id>`, and the skill that owns the check.
- `proof_level`:
  - `recorded_activity`: the claim is about bytes that were received;
  - `operator_input`: the claim rests on what the tester was told;
  - `unverified`: recorded for a reviewer, not for the client.

Nothing in the report claims more than `recorded_activity`, because this product
does not exploit anything.

## Evidence roles

Each piece of evidence attached to a finding carries a role: `baseline`,
`proof`, `verification` or `supporting`. A re-test after a fix attaches a
`verification` exchange to the same finding instead of overwriting the proof.

## Append-only versions

`finding_versions` is insert-only. `add_finding` writes version 1;
`revise_finding(finding_id, expected_version, changes)` appends the next version
and refuses with `StaleVersion` when the caller is working from an older read.
The first version stays in the file forever, so a client can see what the
tester thought before the fix and what changed after.

## Integrity and the report gate

`Store.integrity(engagement_id)` resolves every evidence link. The report refuses
to render when a link is broken, when a finding has neither evidence nor a
reason, when a quote is missing, or when a proof level is unknown. A report that
cannot be defended is not produced at all.
