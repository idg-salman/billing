"""PHI protection layer.

Nothing that leaves the trust boundary (LLM calls, webhook responses,
notifications, audit log) may contain Protected Health Information.

Three mechanisms:
1. Tokenization: structured identifiers (name, member ID, claim numbers,
   service dates) are swapped for opaque tokens like [PATIENT_1]. The
   token map lives only in memory for the current run.
2. Date shifting: dates tied to a patient are replaced with relative
   intervals ("days since service") so the model can still reason about
   filing limits and appeal windows.
3. Leak detection: every outbound payload is scanned for known raw values
   and for PHI-shaped patterns (SSN, phone, email, dates). A hit raises
   PHILeakError and the call is blocked, never sent.
"""
from __future__ import annotations

import json
import re
from datetime import date

from .x12_835 import Claim, Remittance


class PHILeakError(RuntimeError):
    """Raised when an outbound payload would contain PHI."""


TOKEN_RE = re.compile(r"\[[A-Z_]+_\d+\]")

PATTERNS = {
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "PHONE": re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"),
    "EMAIL": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "DATE": re.compile(r"\b(?:\d{1,2}/\d{1,2}/\d{2,4}|(?:19|20)\d{2}-\d{2}-\d{2}|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))\b"),
}


class PHIVault:
    """In-memory, per-run token map. Never persisted, never logged."""

    def __init__(self) -> None:
        self._fwd: dict[tuple[str, str], str] = {}
        self._rev: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self.version = 0  # bumps whenever a new identifier is added

    def tokenize(self, value: str, kind: str) -> str:
        value = (value or "").strip()
        if not value:
            return ""
        key = (kind, value)
        if key not in self._fwd:
            self._counters[kind] = self._counters.get(kind, 0) + 1
            token = f"[{kind}_{self._counters[kind]}]"
            self._fwd[key] = token
            self._rev[token] = value
            self.version += 1
        return self._fwd[key]

    def resolve(self, token: str) -> str | None:
        return self._rev.get(token)

    def reidentify(self, text: str) -> str:
        """Swap tokens back to real values. Only call inside the secure zone."""
        return TOKEN_RE.sub(lambda m: self._rev.get(m.group(0), m.group(0)), text)

    def raw_values(self) -> list[str]:
        return [v for v in self._rev.values() if len(v) >= 3]


class PHIGuard:
    def __init__(self, vault: PHIVault) -> None:
        self.vault = vault
        self._cache_version = -1
        self._known: re.Pattern | None = None
        self._lookup: dict[str, str] = {}

    def _known_pattern(self) -> re.Pattern | None:
        """One compiled alternation of every known identifier, longest first,
        rebuilt only when the vault changes. Keeps checks fast on large files.

        Values match as whole words only. v1 used substring matching, which
        flagged a patient named "Uma" inside the word "HUMAN_REVIEW"."""
        if self._cache_version != self.vault.version:
            items = sorted(((v, t) for (k, v), t in self.vault._fwd.items() if len(v) >= 3),
                           key=lambda vt: -len(vt[0]))
            self._lookup = {v.lower(): t for v, t in items}
            self._known = (re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v, _ in items)
                                      + r")(?![A-Za-z0-9])", re.IGNORECASE) if items else None)
            self._cache_version = self.vault.version
        return self._known

    def redact_text(self, text: str) -> str:
        """Redact free text: known identifiers first, then pattern matches."""
        pat = self._known_pattern()
        out = pat.sub(lambda m: self._lookup.get(m.group(0).lower(), m.group(0)), text) if pat else text
        for kind, rx in PATTERNS.items():
            out = rx.sub(lambda m, k=kind: self.vault.tokenize(m.group(0), k), out)
        return out

    def find_leaks(self, payload) -> list[str]:
        text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
        leaks = []
        pat = self._known_pattern()
        if pat and pat.search(text):
            leaks.append("known identifier")
        for kind, pat in PATTERNS.items():
            if pat.search(text):
                leaks.append(kind)
        return leaks

    def assert_clean(self, payload, where: str = "outbound payload") -> None:
        leaks = self.find_leaks(payload)
        if leaks:
            # Never include the matched value in the error itself.
            raise PHILeakError(f"Blocked {where}: possible PHI detected ({', '.join(sorted(set(leaks)))})")


def _days(a: date | None, b: date | None) -> int | None:
    return (b - a).days if a and b else None


def deidentify_claim(claim: Claim, remit: Remittance, vault: PHIVault, as_of: date) -> dict:
    """Build the minimum-necessary, de-identified view of a claim for the LLM."""
    dos = claim.first_service_date
    patient = f"{claim.patient_first} {claim.patient_last}".strip()
    # Register name parts separately so the leak scanner also catches a
    # surname appearing on its own.
    for part in (claim.patient_first, claim.patient_last):
        if len(part or "") >= 3:
            vault.tokenize(part, "NAME_PART")

    def adj(a):
        return {"group": a.group, "carc": a.reason, "amount": round(a.amount, 2)}

    return {
        "claim_ref": vault.tokenize(claim.claim_id, "CLAIM"),
        "payer_claim_ref": vault.tokenize(claim.payer_claim_control, "PAYER_CLAIM"),
        "patient_ref": vault.tokenize(patient, "PATIENT"),
        "member_ref": vault.tokenize(claim.member_id, "MEMBER_ID"),
        "service_date_ref": vault.tokenize(dos.isoformat() if dos else "", "SERVICE_DATE"),
        "payer": remit.payer_name,
        "status": claim.status_label,
        "billed": round(claim.charge, 2),
        "paid": round(claim.paid, 2),
        "patient_responsibility": round(claim.patient_responsibility, 2),
        "days_since_service": _days(dos, as_of),
        "days_service_to_payer_receipt": _days(dos, claim.received_date),
        "days_since_remittance": _days(remit.payment_date, as_of),
        "claim_adjustments": [adj(a) for a in claim.adjustments],
        "claim_remarks": claim.remarks,
        "service_lines": [
            {
                "procedure": l.procedure,
                "modifiers": l.modifiers,
                "units": l.units,
                "billed": round(l.charge, 2),
                "paid": round(l.paid, 2),
                "adjustments": [adj(a) for a in l.adjustments],
                "remarks": l.remarks,
            }
            for l in claim.service_lines
        ],
    }
