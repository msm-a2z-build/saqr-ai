# Q4 2026 vendor invoice review

Run: run-docs-001. Documents read: 8. Invoices: 7. Total invoiced: 21990.00. Findings: 5.

Every figure below came from a file that is hashed in `evidence.json`. The extraction is a parser and the checks are arithmetic, so a person can redo each one by hand and get the same answer.

## What needs attention

| # | Finding | Severity | The document says |
| --- | --- | --- | --- |
| 1 | INV-2026-002 is dated outside Q4 2026 | high | `DATE: 2026-09-28` |
| 2 | INV-2026-003 line items do not sum to the stated total | high | `TOTAL: 4230.00` |
| 3 | INV-2026-005 has no purchase order | medium | `INVOICE: INV-2026-005` |
| 4 | INV-2026-006 is from an unapproved vendor | medium | `VENDOR: Cairo Office Depot` |
| 5 | INV-2026-004 appears twice | high | `INVOICE: INV-2026-004` |

Why each one was raised:
- INV-2026-002 is dated outside Q4 2026: 2026-09-28 is outside 2026-10-01 to 2026-12-31 (fact f-0004)
- INV-2026-003 line items do not sum to the stated total: line items sum to 4320.00, the document states 4230.00 (fact f-0006)
- INV-2026-005 has no purchase order: the agreement requires a purchase order on every invoice (fact f-0012)
- INV-2026-006 is from an unapproved vendor: Cairo Office Depot is not in the approved vendor list (fact f-0014)
- INV-2026-004 appears twice: the same invoice number is in inv-004-a-delta-paper.pdf and inv-004-b-delta-paper-copy.pdf; the two files are byte-identical, so one is a copy (fact f-0010)

## The invoices

| File | Invoice | Vendor | Date | PO | Line items | Stated total |
| --- | --- | --- | --- | --- | --- | --- |
| inv-001-nile-delta.pdf | INV-2026-001 | Nile Delta Supplies | 2026-10-05 | PO-4471 | 3730.00 | 3730.00 |
| inv-002-nile-delta.pdf | INV-2026-002 | Nile Delta Supplies | 2026-09-28 | PO-4482 | 2530.00 | 2530.00 |
| inv-003-delta-paper.pdf | INV-2026-003 | Delta Paper Co. | 2026-10-19 | PO-4490 | 4320.00 | 4230.00 (mismatch) |
| inv-004-a-delta-paper.pdf | INV-2026-004 | Delta Paper Co. | 2026-11-03 | PO-4512 | 1800.00 | 1800.00 |
| inv-004-b-delta-paper-copy.pdf | INV-2026-004 | Delta Paper Co. | 2026-11-03 | PO-4512 | 1800.00 | 1800.00 |
| inv-005-nile-delta.pdf | INV-2026-005 | Nile Delta Supplies | 2026-11-21 | none | 2200.00 | 2200.00 |
| inv-006-office-depot.pdf | INV-2026-006 | Cairo Office Depot | 2026-12-02 | PO-4560 | 5700.00 | 5700.00 |

## The rule they were checked against

From `master-supply-agreement.pdf`: approved vendors Nile Delta Supplies, Delta Paper Co.; quarter Q4 2026 (2026-10-01 to 2026-12-31); a purchase order is required on every invoice.

## How this was produced

- Brain: deterministic parser and arithmetic; no model used for any figure.
- Each document read is an exchange in the evidence store, keyed by the file's sha256.
- Each invoice statement is a fact bound to the exact line it was read from.
- Each finding cites the fact it rests on. A finding with no fact cannot be created; the store refuses it.
- Evidence chain verified: True. Audit chain verified: True.
- Nothing was sent anywhere and no network tool was loaded for this run.
