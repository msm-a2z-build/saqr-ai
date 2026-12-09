---
name: cookies
description: Judge cookie attributes Secure, HttpOnly and SameSite
version: 1.0.0
license: proprietary
source: scopeproof:authored
owner: scopeproof maintainers
capabilities: [http]
allowed_tools: [http.get, http.head, evidence.read]
scope: required
evidence: required
proof_level: recorded_activity
verify: The recorded Set-Cookie line shows the attribute names, with the value redacted.
checks: [cookie-no-secure, cookie-no-httponly, cookie-no-samesite]
reviewed_by: maintainer review at merge
---

## Use when

A response sets a cookie and the reviewer needs to know whether that cookie can
be read by script, sent over plain HTTP, or attached to a cross-site request.

## Steps

1. Read each recorded Set-Cookie line. Values are redacted on purpose; judge the
   attribute names only.
2. Mark Secure, HttpOnly and SameSite as present or absent for each cookie.
3. Name the cookie in the finding. A session cookie and a preference cookie do
   not carry the same weight, and the client will read the name first.
4. If SameSite is present, record its value. Lax and None are different answers.

## Evidence

The finding quotes the recorded Set-Cookie line. Nothing in the report shows a
cookie value, and the quote is enough for the client to find the same line in
their own logs.

## Stop

Stop if the cookie line is truncated in the record, or if the response came from
a host that is not in the authorized scope.
