"""Tools the denial agent can call.

Design rules:
* The model only ever sees tokens ([MEMBER_ID_1]); tools resolve tokens to
  real values inside the trust boundary and return de-identified results.
* Every tool validates its arguments against an allowlist / schema.
* route_claim is the only terminal tool and enforces business guardrails
  (high-dollar human approval, appeal requires a drafted letter, etc.).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import codes
from .phi import PHIGuard, PHIVault
from .x12_835 import Claim, Remittance

DATA_DIR = Path(__file__).parent / "data"

QUEUES = {
    "APPEAL": "Submit a level 1 appeal",
    "CORRECT_AND_RESUBMIT": "Fix claim data and send a corrected claim",
    "ELIGIBILITY_REVIEW": "Front desk / patient access re-verifies coverage",
    "BILL_OTHER_PAYER": "Bill the correct primary payer",
    "CODING_REVIEW": "Certified coder reviews CPT/ICD/modifiers",
    "PATIENT_RESPONSIBILITY": "Transfer balance to patient after ABN check",
    "WRITE_OFF_REVIEW": "Supervisor reviews for adjustment/write-off",
    "HUMAN_REVIEW": "Specialist reviews; agent could not decide safely",
}


class ToolError(ValueError):
    pass


class DataSources:
    """Reference data the tools read. In production each of these is an API
    (clearinghouse 270/271, PM-system auth log, payer contract database).

    Built-in demo data is always loaded; an extra directory (for example one
    written by the synthetic data generator) can add or override entries.
    """

    FILES = {"eligibility": "eligibility_mock.json", "auth": "auth_mock.json",
             "policies": "payer_policies.json"}

    def __init__(self, extra_dir: str | Path | None = None) -> None:
        for attr, fname in self.FILES.items():
            data = {}
            for folder in (DATA_DIR, Path(extra_dir) if extra_dir else None):
                if folder and (folder / fname).exists():
                    with open(folder / fname) as fh:
                        data.update(json.load(fh))
            setattr(self, attr, data)

    def policy_for(self, payer: str) -> dict:
        return self.policies.get(payer, self.policies["_default"])


_DEFAULT_DATA: DataSources | None = None


def default_data() -> DataSources:
    global _DEFAULT_DATA
    if _DEFAULT_DATA is None:
        _DEFAULT_DATA = DataSources()
    return _DEFAULT_DATA


@dataclass
class ToolContext:
    claim: Claim
    remit: Remittance
    vault: PHIVault
    guard: PHIGuard
    deid: dict
    high_dollar_threshold: float = 5000.0
    min_confidence: float = 0.7
    data: DataSources = field(default_factory=default_data)
    appeal_draft: str | None = None
    decision: dict | None = None
    tool_log: list[str] = field(default_factory=list)

    @property
    def denied_amount(self) -> float:
        return round(sum(a.amount for a in self.claim.all_adjustments()
                         if codes.is_denial_code(a.reason)), 2)


# ---------------------------------------------------------------- tools

def lookup_denial_code(ctx: ToolContext, code: str, code_type: str = "CARC") -> dict:
    code = str(code).strip().upper()
    if code_type == "RARC":
        return codes.describe_rarc(code)
    return codes.describe_carc(code)


def check_eligibility(ctx: ToolContext, member_ref: str) -> dict:
    if member_ref != ctx.deid["member_ref"]:
        raise ToolError("member_ref does not belong to the claim being processed")
    member_id = ctx.vault.resolve(member_ref)
    record = ctx.data.eligibility.get(member_id)
    if record is None:
        return {"found": False, "note": "No eligibility response; verify demographics"}
    return {"found": True, **record}


def check_prior_authorization(ctx: ToolContext, procedure: str) -> dict:
    procs = {l.procedure for l in ctx.claim.service_lines}
    if procedure not in procs:
        raise ToolError(f"procedure {procedure} is not on this claim")
    member_id = ctx.claim.member_id
    rec = ctx.data.auth.get(f"{member_id}|{procedure}")
    if not rec:
        return {"found": False, "procedure": procedure}
    return {"found": True, "procedure": procedure, **rec}


def get_payer_policy(ctx: ToolContext) -> dict:
    policy = ctx.data.policy_for(ctx.remit.payer_name)
    out = {"payer": ctx.remit.payer_name, **policy}
    since = ctx.deid.get("days_since_remittance")
    if since is not None:
        out["appeal_days_remaining"] = policy["appeal_window_days"] - since
    return out


APPEAL_TEMPLATE = """{provider}
NPI: {npi}

{payer} - Appeals Department
Submitted via: {channel}

RE: Level 1 Appeal - Request for Reconsideration
Patient: {patient}
Member ID: {member}
Claim #: {claim}   Payer Claim #: {payer_claim}
Date of Service: {dos}
Denial reason: CARC {code} - {code_desc}
Amount in dispute: ${amount:,.2f}

To the Appeals Reviewer,

We are requesting reconsideration of the above claim.

{argument}

Enclosed supporting documentation:
{evidence}

We ask that the claim be reprocessed and paid according to the member's
benefits and our participation agreement. Please contact our billing
office with any questions.

Sincerely,
Revenue Cycle Department
{provider}
"""


def draft_appeal(ctx: ToolContext, denial_code: str, argument: str, evidence: list[str]) -> dict:
    if not argument or len(argument) < 40:
        raise ToolError("argument must be a substantive paragraph (>= 40 chars)")
    if not evidence:
        raise ToolError("at least one evidence item is required")
    # The model writes in token-space; redact anyway in case it echoed PHI.
    argument = ctx.guard.redact_text(argument.strip())
    evidence = [ctx.guard.redact_text(str(e)) for e in evidence][:10]
    policy = get_payer_policy(ctx)
    d = ctx.deid
    ctx.appeal_draft = APPEAL_TEMPLATE.format(
        provider=ctx.remit.payee_name, npi=ctx.remit.payee_npi, payer=ctx.remit.payer_name,
        channel=policy["appeal_channel"], patient=d["patient_ref"], member=d["member_ref"],
        claim=d["claim_ref"], payer_claim=d["payer_claim_ref"], dos=d["service_date_ref"],
        code=denial_code, code_desc=codes.describe_carc(denial_code)["description"],
        amount=ctx.denied_amount, argument=argument,
        evidence="\n".join(f"  - {e}" for e in evidence),
    )
    return {"status": "drafted", "characters": len(ctx.appeal_draft),
            "note": "Letter stored. Identifiers are filled in locally after the decision."}


def route_claim(ctx: ToolContext, queue: str, priority: str, rationale: str,
                confidence: float, next_steps: list[str]) -> dict:
    queue = str(queue).upper()
    if queue not in QUEUES:
        raise ToolError(f"queue must be one of {sorted(QUEUES)}")
    if priority not in ("high", "medium", "low"):
        raise ToolError("priority must be high, medium or low")
    if queue == "APPEAL" and not ctx.appeal_draft:
        raise ToolError("call draft_appeal before routing to APPEAL")
    confidence = max(0.0, min(1.0, float(confidence)))

    reasons = []
    if ctx.denied_amount >= ctx.high_dollar_threshold:
        reasons.append(f"denied amount >= ${ctx.high_dollar_threshold:,.0f}")
    if confidence < ctx.min_confidence:
        reasons.append(f"model confidence {confidence:.2f} below {ctx.min_confidence}")
    if queue in ("WRITE_OFF_REVIEW", "PATIENT_RESPONSIBILITY"):
        reasons.append("financial adjustment requires staff sign-off")

    ctx.decision = {
        "queue": queue,
        "priority": priority,
        "rationale": ctx.guard.redact_text(rationale),
        "confidence": round(confidence, 2),
        "next_steps": [ctx.guard.redact_text(s) for s in next_steps][:8],
        "requires_human_approval": bool(reasons),
        "approval_reasons": reasons,
    }
    return {"status": "routed", "queue": queue, "requires_human_approval": bool(reasons)}


# ------------------------------------------------------------- registry

@dataclass
class Tool:
    name: str
    description: str
    schema: dict
    fn: Callable[..., dict]


TOOLS = [
    Tool("lookup_denial_code",
         "Look up a CARC or RARC code: meaning, denial category and the standard playbook.",
         {"type": "object", "properties": {
             "code": {"type": "string"},
             "code_type": {"type": "string", "enum": ["CARC", "RARC"]}},
          "required": ["code"]},
         lookup_denial_code),
    Tool("check_eligibility",
         "Run an eligibility check (X12 270/271) for the claim's member on the date of service.",
         {"type": "object", "properties": {"member_ref": {"type": "string"}}, "required": ["member_ref"]},
         check_eligibility),
    Tool("check_prior_authorization",
         "Look up whether a prior authorization is on file for a procedure on this claim.",
         {"type": "object", "properties": {"procedure": {"type": "string"}}, "required": ["procedure"]},
         check_prior_authorization),
    Tool("get_payer_policy",
         "Get the payer's timely filing limit, appeal window, days remaining and appeal channel.",
         {"type": "object", "properties": {}},
         get_payer_policy),
    Tool("draft_appeal",
         "Draft an appeal letter. Write the argument using the claim's reference tokens only.",
         {"type": "object", "properties": {
             "denial_code": {"type": "string"},
             "argument": {"type": "string"},
             "evidence": {"type": "array", "items": {"type": "string"}}},
          "required": ["denial_code", "argument", "evidence"]},
         draft_appeal),
    Tool("route_claim",
         "FINAL STEP. Route the claim to a work queue with rationale and next steps.",
         {"type": "object", "properties": {
             "queue": {"type": "string", "enum": sorted(QUEUES)},
             "priority": {"type": "string", "enum": ["high", "medium", "low"]},
             "rationale": {"type": "string"},
             "confidence": {"type": "number", "minimum": 0, "maximum": 1},
             "next_steps": {"type": "array", "items": {"type": "string"}}},
          "required": ["queue", "priority", "rationale", "confidence", "next_steps"]},
         route_claim),
]

REGISTRY = {t.name: t for t in TOOLS}


def tool_schemas() -> list[dict]:
    return [{"name": t.name, "description": t.description, "input_schema": t.schema} for t in TOOLS]


def execute(name: str, args: dict[str, Any], ctx: ToolContext) -> dict:
    tool = REGISTRY.get(name)
    if tool is None:
        raise ToolError(f"unknown tool {name}")
    if not isinstance(args, dict):
        raise ToolError("tool input must be an object")
    allowed = set(tool.schema.get("properties", {}))
    unknown = set(args) - allowed
    if unknown:
        raise ToolError(f"unexpected arguments: {sorted(unknown)}")
    missing = set(tool.schema.get("required", [])) - set(args)
    if missing:
        raise ToolError(f"missing arguments: {sorted(missing)}")
    ctx.tool_log.append(name)
    return tool.fn(ctx, **args)
