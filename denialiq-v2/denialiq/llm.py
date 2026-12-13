"""LLM providers.

AnthropicProvider talks to the Claude Messages API with tool use, using only
the standard library (no SDK needed). RuleBasedPlanner is a deterministic
stand-in that speaks the same tool-calling protocol; it lets the whole
pipeline run offline, in CI, or when the API is unavailable.

Both return a response shaped like the Messages API:
    {"content": [{"type": "text", ...}, {"type": "tool_use", "id", "name", "input"}],
     "stop_reason": "tool_use" | "end_turn"}
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from itertools import count


class LLMError(RuntimeError):
    pass


class AnthropicProvider:
    name = "anthropic"
    URL = "https://api.anthropic.com/v1/messages"

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 max_tokens: int = 1500, timeout: int = 60, retries: int = 3) -> None:
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise LLMError("ANTHROPIC_API_KEY is not set")
        self.model = model or os.environ.get("DENIALIQ_MODEL", "claude-sonnet-5-5")
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.retries = retries

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> dict:
        # Prompt caching: the system prompt and tool schemas are identical for
        # every claim, so mark them cacheable. After the first claim they are
        # billed at the cached rate, which cuts input cost on large files.
        cached_tools = [dict(t) for t in tools]
        if cached_tools:
            cached_tools[-1]["cache_control"] = {"type": "ephemeral"}
        body = json.dumps({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": messages,
            "tools": cached_tools,
            "temperature": 0,
        }).encode()
        req = urllib.request.Request(self.URL, data=body, method="POST", headers={
            "content-type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        })
        delay = 2.0
        for attempt in range(1, self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 529) and attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                # Do not echo the request body (it is de-identified, but keep logs lean).
                raise LLMError(f"Claude API error {exc.code}") from None
            except urllib.error.URLError as exc:
                if attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(f"Claude API unreachable: {exc.reason}") from None
        raise LLMError("Claude API retries exhausted")


class RuleBasedPlanner:
    """Deterministic planner that follows the denial playbook.

    It reads the de-identified claim from the first user message and the
    tool results so far, then emits the next tool call, exactly like an LLM
    would. Useful as an offline mode and as a test double.
    """

    name = "rules"

    def __init__(self) -> None:
        self._ids = count(1)

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _claim(messages):
        text = messages[0]["content"]
        return json.loads(text[text.index("{"):])

    @staticmethod
    def _history(messages):
        calls, results = {}, {}
        for m in messages:
            if isinstance(m["content"], list):
                for b in m["content"]:
                    if b.get("type") == "tool_use":
                        calls[b["id"]] = (b["name"], b["input"])
                    elif b.get("type") == "tool_result":
                        results[b["tool_use_id"]] = (json.loads(b["content"]), b.get("is_error", False))
        return [(calls[i][0], calls[i][1], *results[i]) for i in calls if i in results]

    def _call(self, name, args, thought):
        return {"stop_reason": "tool_use", "usage": {"input_tokens": 0, "output_tokens": 0}, "content": [
            {"type": "text", "text": thought},
            {"type": "tool_use", "id": f"rule_{next(self._ids)}", "name": name, "input": args},
        ]}

    @staticmethod
    def _primary(claim):
        from .codes import is_denial_code
        adjs = list(claim["claim_adjustments"])
        for line in claim["service_lines"]:
            adjs += [dict(a, procedure=line["procedure"]) for a in line["adjustments"]]
        denials = [a for a in adjs if is_denial_code(a["carc"])]
        return max(denials, key=lambda a: a["amount"]) if denials else None

    # -- main ------------------------------------------------------------
    def complete(self, system, messages, tools):
        claim = self._claim(messages)
        hist = self._history(messages)
        done: dict = {}
        for name, _args, result, is_err in hist:
            if not is_err:
                done.setdefault(name, result)  # first successful result per tool
        primary = self._primary(claim)
        denied = sum(a["amount"] for a in [primary] if a) if primary else 0
        prio = "high" if claim["billed"] - claim["paid"] >= 1000 else "medium" if denied >= 250 else "low"
        remarks = list(dict.fromkeys(claim["claim_remarks"] + [r for l in claim["service_lines"] for r in l["remarks"]]))

        if primary is None:
            return self._call("route_claim", {"queue": "HUMAN_REVIEW", "priority": "low",
                              "rationale": "No denial adjustment found on the claim.", "confidence": 0.5,
                              "next_steps": ["Confirm whether this claim needs work"]}, "Nothing to triage.")

        code = primary["carc"]
        if "lookup_denial_code" not in done:
            return self._call("lookup_denial_code", {"code": code, "code_type": "CARC"},
                              f"Primary denial is CARC {code}; looking it up.")
        cat = done["lookup_denial_code"]["category"]
        proc = primary.get("procedure") or claim["service_lines"][0]["procedure"]

        def route(queue, rationale, conf, steps, p=prio):
            return self._call("route_claim", {"queue": queue, "priority": p, "rationale": rationale,
                              "confidence": conf, "next_steps": steps}, f"Routing to {queue}.")

        if cat == "authorization":
            if "check_prior_authorization" not in done:
                return self._call("check_prior_authorization", {"procedure": proc}, "Checking the auth log.")
            auth = done["check_prior_authorization"]
            if not auth["found"]:
                return route("HUMAN_REVIEW", f"No authorization on file for {proc}.", 0.8,
                             ["Request retro-authorization from the payer", "Review with ordering provider"])
            if "get_payer_policy" not in done:
                return self._call("get_payer_policy", {}, "Auth found; checking appeal window.")
            if "draft_appeal" not in done:
                return self._call("draft_appeal", {"denial_code": code, "evidence": [
                    f"Prior authorization approval {auth['auth_number']}", "Order and clinical notes for the service"],
                    "argument": (f"The payer denied this service for missing authorization (CARC {code}). "
                                 f"Authorization {auth['auth_number']} was obtained and approved before the "
                                 f"service for procedure {proc}, as shown in the enclosed approval. The denial "
                                 f"appears to be a payer processing error.")}, "Drafting appeal.")
            return route("APPEAL", f"Approved auth {auth['auth_number']} exists for {proc}; denial is a payer error.",
                         0.92, ["Attach auth approval", "Submit appeal via payer portal",
                                f"Deadline: {done['get_payer_policy'].get('appeal_days_remaining')} days left"])

        if cat in ("eligibility", "coordination_of_benefits"):
            if "check_eligibility" not in done:
                return self._call("check_eligibility", {"member_ref": claim["member_ref"]}, "Re-verifying coverage.")
            elig = done["check_eligibility"]
            if elig.get("other_coverage"):
                return route("BILL_OTHER_PAYER", f"Coverage inactive; other coverage found ({elig['other_coverage']}).",
                             0.9, [f"Update patient insurance to {elig['other_coverage']}",
                                   "Submit claim to the new primary payer", "Confirm coverage with patient"])
            if elig.get("active_on_service_date"):
                if "draft_appeal" not in done:
                    return self._call("draft_appeal", {"denial_code": code,
                        "evidence": ["Eligibility response showing active coverage on the date of service"],
                        "argument": ("Our eligibility verification shows the member's coverage was active on the "
                                     "date of service. The denial for inactive coverage appears to be in error.")},
                        "Coverage was active; drafting appeal.")
                return route("APPEAL", "Eligibility shows active coverage on DOS; payer error.", 0.85,
                             ["Attach 271 response", "Submit appeal"])
            return route("ELIGIBILITY_REVIEW", "No active coverage found.", 0.8,
                         ["Contact patient for current insurance", "Re-run eligibility"])

        if cat == "medical_necessity":
            if "get_payer_policy" not in done:
                return self._call("get_payer_policy", {}, "Checking appeal requirements.")
            if "draft_appeal" not in done:
                return self._call("draft_appeal", {"denial_code": code, "evidence": [
                    "Progress notes documenting symptoms, exam findings and failed conservative care",
                    "Treatment plan with measurable goals", "Payer medical policy criteria met"],
                    "argument": (f"The payer determined procedure {proc} was not medically necessary (CARC {code}). "
                                 "The enclosed clinical documentation shows the patient's condition, prior "
                                 "treatment and the clinical rationale for this service, which meet the payer's "
                                 "published medical policy criteria.")}, "Drafting necessity appeal.")
            steps = ["Pull clinical notes from the EHR", "Have provider review and sign appeal",
                     f"Deadline: {done['get_payer_policy'].get('appeal_days_remaining')} days left"]
            if "M127" in remarks:
                steps.insert(0, "Payer flagged missing medical records (M127): include full records")
            return route("APPEAL", f"Medical necessity denial on {proc}; documentation supports appeal.", 0.8, steps)

        if cat == "missing_info":
            for r in remarks:
                if ("lookup_denial_code", r) not in {(h[0], h[1].get("code")) for h in hist}:
                    return self._call("lookup_denial_code", {"code": r, "code_type": "RARC"}, f"Checking remark {r}.")
            looked = [h[2] for h in hist if h[1].get("code_type") == "RARC"]
            return route("CORRECT_AND_RESUBMIT", "Claim rejected for missing or invalid data; correctable.", 0.9,
                         [f"Fix: {r['description']} ({r['code']})" for r in looked] +
                         ["Resubmit as corrected claim (frequency code 7)"])

        if cat == "coding":
            mods = {m for l in claim["service_lines"] for m in l["modifiers"]}
            return route("CODING_REVIEW", f"CARC {code} on {proc}: bundling/modifier issue.", 0.85,
                         [f"Review whether {proc} is separately reportable",
                          "Check NCCI edits and modifier 59/XS documentation",
                          f"Modifiers on claim: {', '.join(sorted(mods)) or 'none'}"])

        if cat == "timely_filing":
            if "get_payer_policy" not in done:
                return self._call("get_payer_policy", {}, "Checking filing limit.")
            limit = done["get_payer_policy"]["timely_filing_days"]
            took = claim.get("days_service_to_payer_receipt")
            if took is not None and took <= limit:
                if "draft_appeal" not in done:
                    return self._call("draft_appeal", {"denial_code": code,
                        "evidence": ["Clearinghouse acceptance report (999/277CA) with submission date"],
                        "argument": (f"The claim was received {took} days after service, within the payer's "
                                     f"{limit}-day filing limit. The enclosed clearinghouse report proves timely submission.")},
                        "Within limit; drafting appeal.")
                return route("APPEAL", f"Received in {took} days, within {limit}-day limit.", 0.85,
                             ["Attach clearinghouse acceptance report", "Submit appeal"])
            return route("WRITE_OFF_REVIEW", f"Payer received claim {took} days after service; limit is {limit}.", 0.88,
                         ["Search clearinghouse for earlier submission proof",
                          "If none, adjust off as timely filing write-off", "Log root cause for front-end fix"], "low")

        if cat == "duplicate":
            return route("WRITE_OFF_REVIEW", "Duplicate claim denial.", 0.8,
                         ["Confirm original claim was paid", "Close duplicate"], "low")

        if cat == "non_covered":
            return route("PATIENT_RESPONSIBILITY", f"CARC {code}: service not covered under plan.", 0.8,
                         ["Check for signed ABN/waiver", "Transfer to patient balance if ABN on file"])

        return route("HUMAN_REVIEW", f"Unrecognized denial code {code}.", 0.4, ["Specialist review"])


def get_provider(kind: str = "auto"):
    if kind == "rules":
        return RuleBasedPlanner()
    if kind == "anthropic":
        return AnthropicProvider()
    # auto: use Claude when a key is configured, otherwise run offline.
    return AnthropicProvider() if os.environ.get("ANTHROPIC_API_KEY") else RuleBasedPlanner()
