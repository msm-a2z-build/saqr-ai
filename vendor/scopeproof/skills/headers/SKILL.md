---
name: headers
description: Check response security headers and what each one protects
version: 1.0.0
license: proprietary
source: scopeproof:authored
owner: scopeproof maintainers
capabilities: [http]
allowed_tools: [http.get, http.head, evidence.read]
scope: required
evidence: required
proof_level: recorded_activity
verify: The recorded response headers either contain the header or do not; the report quotes the header block.
checks: [csp-missing, hsts-missing, nosniff-missing, frame-options-missing, referrer-policy-missing]
reviewed_by: maintainer review at merge
---

## Use when

A page response is recorded and the reviewer needs to know which defensive
headers are missing, and what each missing header actually allows.

## Steps

1. Read the recorded response headers for the page under review.
2. For each header in the checks list, note present or absent. Do not infer a
   header from a different page: judge this response only.
3. For each absent header, state the concrete thing it would have prevented on
   this page, in one sentence, in the client's language.
4. If a header is present, record its value. A header with a weak value is a
   different finding from a missing header, and it needs its own line.

## Evidence

The finding quotes the recorded header block, so the client can compare it with
a response of their own. Proof level is recorded_activity: the claim is about
bytes that were received, not about what an attacker could achieve.

## Stop

Stop and record nothing if the response status is not a real answer from the
target, or if the response came from a redirect that left the authorized scope.
