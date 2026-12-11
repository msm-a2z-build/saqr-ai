---
name: transport
description: TLS settings and whether the site enforces HTTPS
version: 1.0.0
license: proprietary
source: scopeproof:authored
owner: scopeproof maintainers
capabilities: [http]
allowed_tools: [http.get, http.head, evidence.read]
scope: required
evidence: required
proof_level: recorded_activity
verify: The recorded connection shows the certificate subject, issuer and days to expiry, or the plain HTTP response.
checks: [tls-expiring, tls-self-signed, plain-http-served]
---

## Use when

The engagement includes an HTTPS target whose certificate was observed, or a
target that answered on plain HTTP.

## Steps

1. Read the certificate facts recorded with the exchange: subject, issuer and
   days to expiry.
2. Flag a certificate that expires within thirty days, and one signed by itself.
3. If the URL answered on plain HTTP without a redirect to HTTPS, record that as
   its own finding and say what a network observer could read or change.
4. Do not rate a certificate issue by how alarming it sounds. Rate it by what
   breaks for a real visitor: an expired certificate stops the site.

## Evidence

The finding quotes the recorded status line and the certificate fields. Proof
level is recorded_activity.

## Stop

Stop if the certificate could not be read during the connection. A missing
certificate fact is not a finding; it is a gap in the record.
