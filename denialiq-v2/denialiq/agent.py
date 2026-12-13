"""The denial triage agent: an LLM tool-calling loop with guardrails."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from . import codes, tools
from .audit import AuditLog
from .llm import LLMError
from .phi import PHIGuard, PHILeakError, PHIVault, deidentify_claim
from .x12_835 import Claim, Remittance, parse_835

SYSTEM_PROMPT = """You are DenialIQ, a revenue cycle specialist agent for a medical practice.
You triage denied insurance claims from an 835 remittance and decide the next action.

Rules:
- Patient identifiers appear only as tokens like [PATIENT_1] or [MEMBER_ID_1]. Use the tokens
  as-is. Never invent, guess or request real names, IDs or dates.
- Start by looking up the primary denial code (largest denied amount) with lookup_denial_code.
- Gather facts with tools before deciding: check_prior_authorization for auth denials,
  check_eligibility for eligibility/COB denials, get_payer_policy for appeal windows and
  timely filing limits.
- Only route to APPEAL when the facts support it, and call draft_appeal first. Appeal
  arguments must be factual and cite the evidence that will be attached.
- Correctable data errors go to CORRECT_AND_RESUBMIT, not appeal.
- Finish by calling route_claim exactly once. Give an honest confidence between 0 and 1;
  if you are unsure, choose HUMAN_REVIEW.
"""


@dataclass
class AgentConfig:
    max_steps: int = 10
    high_dollar_threshold: float = 5000.0
    min_confidence: float = 0.7


class DenialAgent:
    def __init__(self, provider, audit: AuditLog | None = None, config: AgentConfig | None = None,
                 data: tools.DataSources | None = None):
        self.provider = provider
        self.audit = audit
        self.config = config or AgentConfig()
        self.data = data or tools.default_data()

    def _audit(self, event, **fields):
        if self.audit:
            self.audit.log(event, **fields)

    # ------------------------------------------------------------------
    def process_claim(self, claim: Claim, remit: Remittance, vault: PHIVault, as_of: date) -> dict:
        guard = PHIGuard(vault)
        deid = deidentify_claim(claim, remit, vault, as_of)
        ctx = tools.ToolContext(claim=claim, remit=remit, vault=vault, guard=guard, deid=deid,
                                high_dollar_threshold=self.config.high_dollar_threshold,
                                min_confidence=self.config.min_confidence, data=self.data)
        ref = deid["claim_ref"]
        metrics = {"agent_steps": 0, "llm_calls": 0, "tokens_in": 0, "tokens_out": 0}
        started = time.perf_counter()
        self._audit("claim.triage_started", claim_ref=ref, provider=self.provider.name,
                    denied_amount=ctx.denied_amount)

        user_msg = ("Triage this denied claim and route it. De-identified claim data:\n"
                    + json.dumps(deid, indent=2))
        error = None
        try:
            guard.assert_clean(user_msg, "LLM prompt")
            messages = [{"role": "user", "content": user_msg}]
            schemas = tools.tool_schemas()

            for step in range(1, self.config.max_steps + 1):
                resp = self.provider.complete(SYSTEM_PROMPT, messages, schemas)
                usage = resp.get("usage") or {}
                metrics["agent_steps"] = step
                metrics["llm_calls"] += 1
                metrics["tokens_in"] += int(usage.get("input_tokens", 0)) + int(usage.get("cache_read_input_tokens", 0) or 0)
                metrics["tokens_out"] += int(usage.get("output_tokens", 0))
                content = resp.get("content", [])
                messages.append({"role": "assistant", "content": content})
                uses = [b for b in content if b.get("type") == "tool_use"]
                if not uses:
                    messages.append({"role": "user", "content": "You must finish by calling route_claim."})
                    continue

                results = []
                for use in uses:
                    try:
                        out = tools.execute(use["name"], use.get("input", {}), ctx)
                        payload, is_err = json.dumps(out), False
                        guard.assert_clean(payload, f"tool result ({use['name']})")
                    except tools.ToolError as exc:
                        payload, is_err = json.dumps({"error": str(exc)}), True
                    self._audit("agent.tool_call", claim_ref=ref, step=step,
                                tool=use["name"], ok=not is_err)
                    results.append({"type": "tool_result", "tool_use_id": use["id"],
                                    "content": payload, "is_error": is_err})
                messages.append({"role": "user", "content": results})
                if ctx.decision:
                    break
        except PHILeakError as exc:
            error = str(exc)
            self._audit("security.phi_blocked", claim_ref=ref, detail=error)
        except LLMError as exc:
            error = str(exc)
            self._audit("agent.llm_error", claim_ref=ref, detail=error)

        decision = ctx.decision or {
            "queue": "HUMAN_REVIEW", "priority": "medium",
            "rationale": f"Agent did not reach a decision ({error or 'step limit reached'}). Failing safe.",
            "confidence": 0.0, "next_steps": ["Manual triage"],
            "requires_human_approval": True, "approval_reasons": ["agent fallback"],
        }
        primary = max((a for a in claim.all_adjustments() if codes.is_denial_code(a.reason)),
                      key=lambda a: a.amount, default=None)
        result = {
            "claim_ref": ref,
            "payer": remit.payer_name,
            "billed": claim.charge,
            "paid": claim.paid,
            "denied_amount": ctx.denied_amount,
            "primary_carc": primary.reason if primary else None,
            "primary_group": primary.group if primary else None,
            **decision,
            "tools_used": ctx.tool_log,
            "has_appeal_draft": ctx.appeal_draft is not None,
            **metrics,
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        }
        try:
            guard.assert_clean(result, "decision record")
        except PHILeakError as exc:
            # Last line of defence: never let one claim stop the whole file.
            self._audit("security.phi_blocked", claim_ref=ref, detail=str(exc))
            result.update(queue="HUMAN_REVIEW", priority="medium", confidence=0.0,
                          rationale="Decision withheld: PHI check failed on agent output.",
                          next_steps=["Manual triage"], requires_human_approval=True,
                          approval_reasons=["agent fallback", "phi check"])
            decision = result
        self._audit("claim.routed", claim_ref=ref, queue=decision["queue"],
                    requires_human_approval=decision["requires_human_approval"],
                    confidence=decision["confidence"])
        result["_appeal_draft_tokenized"] = ctx.appeal_draft  # stripped before leaving
        return result

    # ------------------------------------------------------------------
    def process_remittance(self, edi_text: str, as_of: date | None = None,
                           appeals_dir: Path | None = None) -> tuple[dict, list[dict]]:
        """Process an 835. Returns (de-identified report, internal worklist rows).

        The report is safe to send to other systems. The worklist rows and
        appeal letters contain real identifiers and stay in the secure zone.
        """
        as_of = as_of or date.today()
        remit = parse_835(edi_text)
        vault = PHIVault()
        self._audit("remittance.received", payer=remit.payer_name, claims=len(remit.claims),
                    total_paid=remit.total_paid)

        decisions, worklist = [], []
        skipped = 0
        for claim in remit.claims:
            if not any(codes.is_denial_code(a.reason) for a in claim.all_adjustments()):
                skipped += 1
                continue
            res = self.process_claim(claim, remit, vault, as_of)
            draft = res.pop("_appeal_draft_tokenized")
            appeal_file = None
            if draft and appeals_dir:
                appeals_dir.mkdir(parents=True, exist_ok=True)
                # File name uses the token, not the claim number, because the
                # name travels in the de-identified report. (The PHI guard
                # caught this during development.)
                path = appeals_dir / f"appeal_{res['claim_ref'].strip('[]')}.txt"
                path.write_text(vault.reidentify(draft))  # secure zone only
                appeal_file = path.name
                res["appeal_file"] = appeal_file
            decisions.append(res)
            policy = self.data.policy_for(remit.payer_name)
            deadline = (remit.payment_date + timedelta(days=policy["appeal_window_days"])
                        if remit.payment_date else None)
            worklist.append({
                "claim_id": claim.claim_id,
                "patient": f"{claim.patient_last}, {claim.patient_first}",
                "member_id": claim.member_id,
                "service_date": str(claim.first_service_date or ""),
                "payer": remit.payer_name,
                "billed": claim.charge,
                "paid": claim.paid,
                "denied_amount": res["denied_amount"],
                "group_code": res["primary_group"],
                "carc": res["primary_carc"],
                "queue": res["queue"],
                "priority": res["priority"],
                "confidence": res["confidence"],
                "needs_approval": res["requires_human_approval"],
                "approval_reasons": res["approval_reasons"],
                "rationale": vault.reidentify(res["rationale"]),
                "next_steps": [vault.reidentify(s) for s in res["next_steps"]],
                "appeal_deadline": str(deadline or ""),
                "appeal_letter": vault.reidentify(draft) if draft else "",
                "appeal_file": appeal_file or "",
                "tools_used": res["tools_used"],
                "provider": self.provider.name,
                "llm_calls": res["llm_calls"],
                "tokens_in": res["tokens_in"],
                "tokens_out": res["tokens_out"],
                "latency_ms": res["latency_ms"],
            })

        by_queue: dict[str, dict] = {}
        for d in decisions:
            q = by_queue.setdefault(d["queue"], {"claims": 0, "denied_amount": 0.0})
            q["claims"] += 1
            q["denied_amount"] = round(q["denied_amount"] + d["denied_amount"], 2)

        report = {
            "payer": remit.payer_name,
            "check_number": remit.check_number,
            "claims_in_file": len(remit.claims),
            "denials_triaged": len(decisions),
            "paid_claims_skipped": skipped,
            "total_denied": round(sum(d["denied_amount"] for d in decisions), 2),
            "needs_human_approval": sum(d["requires_human_approval"] for d in decisions),
            "by_queue": by_queue,
            "decisions": decisions,
        }
        PHIGuard(vault).assert_clean(report, "remittance report")
        return report, worklist
