---
name: disclosure
description: Banners, error pages, directory listings and CORS trust
version: 1.0.0
license: proprietary
source: scopeproof:authored
owner: scopeproof maintainers
capabilities: [http]
allowed_tools: [http.get, http.head, evidence.read]
scope: required
evidence: required
proof_level: recorded_activity
verify: The recorded body or header contains the exact string quoted in the finding.
checks: [version-banner, stack-trace, directory-listing, cors-wildcard, cors-wildcard-credentials, cors-reflected-origin]
---

## Use when

A response advertises its stack, leaks internals in an error page, lists a
directory, or answers a cross-origin request more generously than it should.

## Steps

1. Read the recorded body and headers. Quote the exact line that shows the
   problem; never paraphrase a stack trace or a header value.
2. For a CORS finding, record whether credentials are allowed. A wildcard alone
   and a wildcard with credentials are different findings with different weight.
3. For an error page, state what the leaked text reveals: framework, file path,
   query shape. Do not paste more of the trace than that.
4. Keep the quote short. Twelve characters that prove the point beat a page of
   log.

## Evidence

Each finding carries a literal quote from the recorded response and the body
hash of the exchange, so the client can prove the quote came from their server.

## Stop

Stop if the quote cannot be found verbatim in the record. A finding without a
literal quote is not a finding in this product.
