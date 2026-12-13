"""Parser for X12 835 (Health Care Claim Payment/Advice) remittance files.

Handles the segments needed for denial work: BPR, TRN, N1, CLP, CAS, NM1,
DTM, SVC, LQ and MOA. Delimiters are read from the ISA header, so files
using non-default separators parse correctly.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

CLAIM_STATUS = {
    "1": "Processed as Primary",
    "2": "Processed as Secondary",
    "3": "Processed as Tertiary",
    "4": "Denied",
    "19": "Processed as Primary, Forwarded",
    "20": "Processed as Secondary, Forwarded",
    "21": "Processed as Tertiary, Forwarded",
    "22": "Reversal of Previous Payment",
    "23": "Not Our Claim, Forwarded",
}


class X12ParseError(ValueError):
    pass


@dataclass
class Adjustment:
    group: str          # CO, PR, OA, PI, CR
    reason: str         # CARC code
    amount: float
    quantity: float | None = None


@dataclass
class ServiceLine:
    procedure: str
    modifiers: list[str]
    charge: float
    paid: float
    units: float | None = None
    service_date: date | None = None
    adjustments: list[Adjustment] = field(default_factory=list)
    remarks: list[str] = field(default_factory=list)


@dataclass
class Claim:
    claim_id: str
    status_code: str
    charge: float
    paid: float
    patient_responsibility: float
    payer_claim_control: str = ""
    patient_last: str = ""
    patient_first: str = ""
    member_id: str = ""
    service_date_from: date | None = None
    service_date_to: date | None = None
    received_date: date | None = None
    adjustments: list[Adjustment] = field(default_factory=list)
    service_lines: list[ServiceLine] = field(default_factory=list)
    remarks: list[str] = field(default_factory=list)

    @property
    def status_label(self) -> str:
        return CLAIM_STATUS.get(self.status_code, f"Unknown ({self.status_code})")

    def all_adjustments(self) -> list[Adjustment]:
        out = list(self.adjustments)
        for line in self.service_lines:
            out.extend(line.adjustments)
        return out

    def all_remarks(self) -> list[str]:
        out = list(self.remarks)
        for line in self.service_lines:
            out.extend(line.remarks)
        return list(dict.fromkeys(out))  # de-dupe, keep order

    @property
    def first_service_date(self) -> date | None:
        if self.service_date_from:
            return self.service_date_from
        dates = [l.service_date for l in self.service_lines if l.service_date]
        return min(dates) if dates else None


@dataclass
class Remittance:
    payer_name: str = ""
    payer_id: str = ""
    payee_name: str = ""
    payee_npi: str = ""
    check_number: str = ""
    payment_date: date | None = None
    total_paid: float = 0.0
    claims: list[Claim] = field(default_factory=list)


def _d(value: str) -> date | None:
    value = (value or "").strip()
    if len(value) == 8 and value.isdigit():
        return datetime.strptime(value, "%Y%m%d").date()
    return None


def _f(value: str) -> float:
    try:
        return float(value) if value not in (None, "") else 0.0
    except ValueError:
        return 0.0


def _get(elems: list[str], i: int) -> str:
    return elems[i] if i < len(elems) else ""


def detect_delimiters(text: str) -> tuple[str, str, str]:
    """Return (element, component, segment) separators from the ISA header."""
    if not text.startswith("ISA") or len(text) < 106:
        raise X12ParseError("File does not start with a valid ISA header")
    elem = text[3]
    # ISA has exactly 16 elements; ISA16 is the component separator and the
    # character right after it terminates the segment. Counting separators is
    # more forgiving than relying on fixed-width padding.
    count, idx = 0, 0
    for idx, ch in enumerate(text):
        if ch == elem:
            count += 1
            if count == 16:
                break
    if count < 16:
        raise X12ParseError("Malformed ISA header")
    return elem, text[idx + 1], text[idx + 2]


def parse_835(text: str) -> Remittance:
    text = text.lstrip("﻿").strip()
    elem, comp, seg_term = detect_delimiters(text)
    segments = [s.strip() for s in text.split(seg_term) if s.strip()]

    if not any(s.startswith(f"ST{elem}835") for s in segments):
        raise X12ParseError("No ST*835 transaction set found")

    remit = Remittance()
    claim: Claim | None = None
    line: ServiceLine | None = None
    last_n1 = ""

    for seg in segments:
        e = seg.split(elem)
        tag = e[0]

        if tag == "BPR":
            remit.total_paid = _f(_get(e, 2))
            remit.payment_date = _d(_get(e, 16))
        elif tag == "TRN":
            remit.check_number = _get(e, 2)
        elif tag == "N1":
            last_n1 = _get(e, 1)
            if last_n1 == "PR":
                remit.payer_name = _get(e, 2)
            elif last_n1 == "PE":
                remit.payee_name = _get(e, 2)
                remit.payee_npi = _get(e, 4)
        elif tag == "REF" and _get(e, 1) == "2U" and last_n1 == "PR":
            remit.payer_id = _get(e, 2)
        elif tag == "CLP":
            claim = Claim(
                claim_id=_get(e, 1),
                status_code=_get(e, 2),
                charge=_f(_get(e, 3)),
                paid=_f(_get(e, 4)),
                patient_responsibility=_f(_get(e, 5)),
                payer_claim_control=_get(e, 7),
            )
            remit.claims.append(claim)
            line = None
        elif claim is None:
            continue
        elif tag == "CAS":
            group = _get(e, 1)
            target = line.adjustments if line else claim.adjustments
            # Up to six reason/amount/quantity triples per CAS segment.
            for i in range(2, min(len(e), 20), 3):
                reason = _get(e, i)
                if reason:
                    qty = _get(e, i + 2)
                    target.append(Adjustment(group, reason, _f(_get(e, i + 1)),
                                             _f(qty) if qty else None))
        elif tag == "NM1" and _get(e, 1) == "QC":
            claim.patient_last = _get(e, 3)
            claim.patient_first = _get(e, 4)
            claim.member_id = _get(e, 9)
        elif tag == "DTM":
            qual, val = _get(e, 1), _get(e, 2)
            if qual == "472" and line:
                line.service_date = _d(val)
            elif qual == "232":
                claim.service_date_from = _d(val)
            elif qual == "233":
                claim.service_date_to = _d(val)
            elif qual == "050":
                claim.received_date = _d(val)
        elif tag == "SVC":
            parts = _get(e, 1).split(comp)
            units = _get(e, 5)
            line = ServiceLine(
                procedure=parts[1] if len(parts) > 1 else parts[0],
                modifiers=[m for m in parts[2:] if m],
                charge=_f(_get(e, 2)),
                paid=_f(_get(e, 3)),
                units=_f(units) if units else None,
            )
            claim.service_lines.append(line)
        elif tag == "LQ" and _get(e, 1) == "HE":
            (line.remarks if line else claim.remarks).append(_get(e, 2))
        elif tag in ("MOA", "MIA"):
            # MOA03-MOA07 carry claim-level remark codes.
            for code in e[3:8]:
                if code and not code.replace(".", "").isdigit():
                    claim.remarks.append(code)

    return remit
