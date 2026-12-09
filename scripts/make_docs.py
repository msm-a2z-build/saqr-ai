"""Generate a realistic pile of vendor documents to work on: 7 invoice PDFs and one
master agreement, with five problems planted so the run has something true to find."""
from __future__ import annotations

import json
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

APPROVED = ["Nile Delta Supplies", "Delta Paper Co."]

INVOICES = [
    dict(file="inv-001-nile-delta.pdf", vendor="Nile Delta Supplies", number="INV-2026-001",
         date="2026-10-05", po="PO-4471",
         items=[("Thermal paper, 20 boxes", "1200.00"), ("Toner cartridges, 8 units", "2350.00"),
                ("Courier", "180.00")]),
    dict(file="inv-002-nile-delta.pdf", vendor="Nile Delta Supplies", number="INV-2026-002",
         date="2026-09-28", po="PO-4482",
         items=[("Archive boxes, 40", "880.00"), ("Storage shelving", "1650.00")]),
    dict(file="inv-003-delta-paper.pdf", vendor="Delta Paper Co.", number="INV-2026-003",
         date="2026-10-19", po="PO-4490",
         items=[("A4 paper, 100 reams", "3900.00"), ("Delivery", "420.00")]),
    dict(file="inv-004-a-delta-paper.pdf", vendor="Delta Paper Co.", number="INV-2026-004",
         date="2026-11-03", po="PO-4512",
         items=[("A3 paper, 30 reams", "1560.00"), ("Envelopes, 500", "240.00")]),
    dict(file="inv-004-b-delta-paper-copy.pdf", vendor="Delta Paper Co.", number="INV-2026-004",
         date="2026-11-03", po="PO-4512",
         items=[("A3 paper, 30 reams", "1560.00"), ("Envelopes, 500", "240.00")]),
    dict(file="inv-005-nile-delta.pdf", vendor="Nile Delta Supplies", number="INV-2026-005",
         date="2026-11-21", po="",
         items=[("Printer maintenance", "2200.00")]),
    dict(file="inv-006-office-depot.pdf", vendor="Cairo Office Depot", number="INV-2026-006",
         date="2026-12-02", po="PO-4560",
         items=[("Desk chairs, 6", "5400.00"), ("Assembly", "300.00")]),
]
# the two planted arithmetic errors: stated total differs from the line items
STATED_TOTAL_OVERRIDE = {"INV-2026-003": "4230.00"}


def money(values: list[str]) -> str:
    return f"{sum(float(v.replace(',', '')) for v in values):.2f}"


def write_invoice(out: Path, inv: dict) -> dict:
    stated = STATED_TOTAL_OVERRIDE.get(inv["number"]) or money([v for _, v in inv["items"]])
    path = out / inv["file"]
    c = canvas.Canvas(str(path), pagesize=A4)
    y = 780
    lines = [inv["vendor"], "VENDOR: " + inv["vendor"], "INVOICE: " + inv["number"],
             "DATE: " + inv["date"]]
    if inv["po"]:
        lines.append("PO: " + inv["po"])
    lines.append("")
    lines += ["ITEM|" + desc + "|" + amount for desc, amount in inv["items"]]
    lines += ["", "TOTAL: " + stated, "", "Payment terms: 30 days. Thank you for your business."]
    for line in lines:
        c.drawString(60, y, line)
        y -= 18
    c.showPage()
    c.save()
    return dict(inv, stated_total=stated, items_total=money([v for _, v in inv["items"]]),
                path=str(path))


def write_contract(out: Path) -> str:
    path = out / "master-supply-agreement.pdf"
    c = canvas.Canvas(str(path), pagesize=A4)
    y = 780
    for line in ["MASTER SUPPLY AGREEMENT", "",
                 "Buyer: Al Nasr Trading Company", "Effective: 2026-01-01", "",
                 "Approved vendors: " + "; ".join(APPROVED),
                 "Quarter under review: Q4 2026 (2026-10-01 to 2026-12-31)",
                 "Purchase order required on every invoice: yes",
                 "Payment terms: 30 days from invoice date",
                 "Line items must sum to the stated total"]:
        c.drawString(60, y, line)
        y -= 18
    c.showPage()
    c.save()
    return str(path)


def build(out: Path) -> dict:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.pdf"):
        old.unlink()
    written = [write_invoice(out, inv) for inv in INVOICES]
    contract = write_contract(out)
    truth = {
        "approved_vendors": APPROVED,
        "quarter": {"start": "2026-10-01", "end": "2026-12-31"},
        "contract": contract,
        "invoices": written,
        "expected_findings": [
            "INV-2026-002 is dated outside Q4 2026",
            "INV-2026-003 line items do not sum to the stated total",
            "INV-2026-004 appears twice",
            "INV-2026-005 has no purchase order",
            "INV-2026-006 is from an unapproved vendor",
        ],
    }
    (out / "ground-truth.json").write_text(json.dumps(truth, indent=1, ensure_ascii=False))
    return truth


def main() -> int:
    out = Path.home() / "nawa" / "demo-docs"
    truth = build(out)
    print("wrote", len(truth["invoices"]) + 1, "documents to", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
