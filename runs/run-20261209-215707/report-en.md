# Security review report

**Run:** run-20261209-215707  
**Scope:** Acme staging review (127.0.0.1)  
**Generated:** 2026-12-09 21:57 EET  
**Decision maker:** scripted demo brain (no model)  
**Cost:** 1.2 US cents  
**Chain head:** sha256:04cf4616ee689f5a6c47f7d7db816981bfe195515fb13a530229c07492daf386

## Summary

Goal: Review the security headers of the Acme staging page and report findings.

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 1 |
| Info | 0 |

Findings: 1 · facts: 1 · captured exchanges: 1

## Findings

### Missing X-Content-Type-Options

**Severity:** Low  
**Why it matters:** Browsers may sniff a response as a different content type.

- The staging host does not send X-Content-Type-Options.  
  - type: fact (observed, confidence high)
  - evidence (proof): GET http://127.0.0.1:43889/ -> 200, body sha256:b464592ddea2f...
    > X-Content-Type-Options is missing on this host

## Requests the boundary refused

None in this run.


## Verification

Every fact above points at a captured exchange stored with a SHA-256 body hash.
The evidence chain head is sha256:04cf4616ee689f5a6c47f7d7db816981bfe195515fb13a530229c07492daf386.
Re-check it with `nawa verify --store <path>`; the first broken link is reported with its index.
