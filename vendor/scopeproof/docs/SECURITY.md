# Security model and responsible use

## What this tool protects against

- **Scope drift.** A request cannot leave the authorized targets, even through a
  redirect, a DNS answer that points inward, or a URL that smuggles credentials.
- **Evidence tampering.** Exchanges are hashed, findings must cite an exchange,
  and the audit log is hash-chained.
- **Data leaving the machine.** The model adapter refuses non-loopback
  endpoints unless a caller explicitly overrides it, and the report is a static
  file.
- **Secret spillage into reports.** Auth headers and cookie values are redacted
  before storage, not at render time.

## What it does not protect against

- A tester who edits the source to bypass the gate. The gate is a product
  control, not a sandbox against the person running it.
- A target that attacks the scanning host through a malicious response. The
  client parses nothing beyond headers and a capped body; it never executes
  target content.
- Authorized-but-wrong scope. If the client's authorization covers less than the
  scope file says, the tool will do what the file says.

## Rules of use

- Written authorization first. The engagement refuses to save without an
  authorization reference, and the report prints it.
- Passive only: no payloads, no authentication attempts, no load testing.
- Test accounts belong to the client, and credentials are never stored in the
  engagement file.
- Stop on any sign that the target is not the intended one: an unexpected
  certificate, a redirect to a third party, a login page that does not belong to
  the client.

## Reporting a problem

Security issues in ScopeProof itself go to the repository owner privately, not
in a public issue.
