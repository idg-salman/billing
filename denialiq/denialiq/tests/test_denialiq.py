import json
import threading
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

import pytest

from denialiq import audit, tools
from denialiq.agent import DenialAgent
from denialiq.llm import RuleBasedPlanner
from denialiq.phi import PHIGuard, PHILeakError, PHIVault, deidentify_claim
from denialiq.server import make_handler, sign
from denialiq.x12_835 import X12ParseError, parse_835

ROOT = Path(__file__).resolve().parents[1]
EDI = (ROOT / "samples" / "sample_835.edi").read_text()
AS_OF = date(2026, 12, 1)
RAW_PHI = ["RIVERA", "MARISOL", "SHP448812", "CLM1001", "SHP26110001", "2026-10-02", "20261002"]


@pytest.fixture
def remit():
    return parse_835(EDI)


# ---------------------------------------------------------------- parser
def test_parses_header_and_claims(remit):
    assert remit.payer_name == "SUNRISE HEALTH PLAN"
    assert remit.payee_npi == "1234567893"
    assert remit.total_paid == 410.0
    assert len(remit.claims) == 9


def test_parses_service_lines_and_adjustments(remit):
    c5 = remit.claims[4]
    assert [l.procedure for l in c5.service_lines] == ["99213", "20610"]
    assert c5.service_lines[0].modifiers == ["25"]
    assert c5.service_lines[1].adjustments[0].reason == "97"
    assert c5.service_lines[1].remarks == ["N20"]


def test_custom_delimiters():
    alt = EDI.replace("*", "|").replace("~", "\n").replace(":", ">")
    r = parse_835(alt)
    assert len(r.claims) == 9
    assert r.claims[1].service_lines[0].modifiers == ["GP"]


def test_rejects_non_835():
    with pytest.raises(X12ParseError):
        parse_835("hello world")


# ------------------------------------------------------------------- PHI
def test_deidentified_view_has_no_raw_phi(remit):
    vault = PHIVault()
    deid = deidentify_claim(remit.claims[0], remit, vault, AS_OF)
    text = json.dumps(deid)
    for value in RAW_PHI:
        assert value not in text
    assert deid["patient_ref"] == "[PATIENT_1]"
    assert deid["days_since_service"] == 60


def test_guard_blocks_leaks(remit):
    vault = PHIVault()
    deidentify_claim(remit.claims[0], remit, vault, AS_OF)
    guard = PHIGuard(vault)
    with pytest.raises(PHILeakError):
        guard.assert_clean({"note": "patient Rivera called"})
    with pytest.raises(PHILeakError):
        guard.assert_clean("SSN 123-45-6789")
    guard.assert_clean({"note": "[PATIENT_1] called"})


def test_redact_and_reidentify_roundtrip(remit):
    vault = PHIVault()
    deidentify_claim(remit.claims[0], remit, vault, AS_OF)
    guard = PHIGuard(vault)
    red = guard.redact_text("Call MARISOL RIVERA at 555-201-3344 re SHP448812")
    assert "RIVERA" not in red and "555-201-3344" not in red and "SHP448812" not in red
    assert "SHP448812" in vault.reidentify(red)


class SpyProvider(RuleBasedPlanner):
    """Records every payload that would be sent to the LLM."""
    def __init__(self):
        super().__init__()
        self.sent = []

    def complete(self, system, messages, tools_):
        self.sent.append(json.dumps(messages))
        return super().complete(system, messages, tools_)


def test_nothing_sent_to_llm_contains_phi(tmp_path):
    spy = SpyProvider()
    DenialAgent(spy).process_remittance(EDI, as_of=AS_OF, appeals_dir=tmp_path)
    blob = "\n".join(spy.sent)
    for c in parse_835(EDI).claims:
        for value in (c.patient_last, c.patient_first, c.member_id, c.claim_id, c.payer_claim_control):
            assert value not in blob, value
    assert "2026-10-02" not in blob


# ----------------------------------------------------------------- agent
@pytest.fixture(scope="module")
def run(tmp_path_factory):
    out = tmp_path_factory.mktemp("run")
    log = audit.AuditLog(out / "audit.jsonl")
    report, worklist = DenialAgent(RuleBasedPlanner(), audit=log).process_remittance(
        EDI, as_of=AS_OF, appeals_dir=out / "appeals")
    return out, report, worklist


def test_expected_routing(run):
    _, report, _ = run
    queues = [d["queue"] for d in report["decisions"]]
    assert queues == ["APPEAL", "APPEAL", "BILL_OTHER_PAYER", "CORRECT_AND_RESUBMIT",
                      "CODING_REVIEW", "WRITE_OFF_REVIEW", "APPEAL", "HUMAN_REVIEW"]
    assert report["paid_claims_skipped"] == 1
    assert report["total_denied"] == 11055.0


def test_high_dollar_requires_approval(run):
    _, report, _ = run
    big = next(d for d in report["decisions"] if d["denied_amount"] == 6200)
    assert big["requires_human_approval"]
    assert any("denied amount" in r for r in big["approval_reasons"])


def test_report_is_deidentified_but_appeal_is_complete(run):
    out, report, worklist = run
    text = json.dumps(report)
    for value in RAW_PHI:
        assert value not in text
    letter = (out / "appeals" / "appeal_CLAIM_1.txt").read_text()
    assert "MARISOL RIVERA" in letter and "SHP448812" in letter and "2026-10-02" in letter
    assert "AUTH-77120" in letter
    assert worklist[0]["claim_id"] == "CLM1001"


def test_audit_chain_detects_tampering(run):
    out, _, _ = run
    path = out / "audit.jsonl"
    ok, n, _ = audit.verify(path)
    assert ok and n > 10
    lines = path.read_text().splitlines()
    lines[3] = lines[3].replace('"ok": true', '"ok": false')
    tampered = out / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n")
    ok, _, bad = audit.verify(tampered)
    assert not ok and bad == 4


def test_tool_guardrails(remit):
    vault = PHIVault()
    claim = remit.claims[0]
    ctx = tools.ToolContext(claim=claim, remit=remit, vault=vault, guard=PHIGuard(vault),
                            deid=deidentify_claim(claim, remit, vault, AS_OF))
    with pytest.raises(tools.ToolError):
        tools.execute("route_claim", {"queue": "APPEAL", "priority": "high", "rationale": "x",
                                      "confidence": 0.9, "next_steps": []}, ctx)  # no draft yet
    with pytest.raises(tools.ToolError):
        tools.execute("check_eligibility", {"member_ref": "[MEMBER_ID_99]"}, ctx)
    with pytest.raises(tools.ToolError):
        tools.execute("delete_claim", {}, ctx)
    with pytest.raises(tools.ToolError):
        tools.execute("get_payer_policy", {"payer": "x"}, ctx)


class BrokenProvider:
    name = "broken"
    def complete(self, *a):
        from denialiq.llm import LLMError
        raise LLMError("Claude API error 503")


def test_llm_failure_fails_safe(tmp_path):
    report, _ = DenialAgent(BrokenProvider()).process_remittance(EDI, as_of=AS_OF, appeals_dir=tmp_path)
    assert all(d["queue"] == "HUMAN_REVIEW" and d["requires_human_approval"] for d in report["decisions"])


class LeakyProvider(RuleBasedPlanner):
    """Simulates a model that tries to put a real name into an appeal."""
    def complete(self, system, messages, tools_):
        resp = super().complete(system, messages, tools_)
        for b in resp["content"]:
            if b.get("type") == "tool_use" and b["name"] == "route_claim":
                b["input"]["rationale"] = "Patient Marisol Rivera, SSN 123-45-6789"
        return resp


def test_model_output_is_redacted(tmp_path):
    report, _ = DenialAgent(LeakyProvider()).process_remittance(EDI, as_of=AS_OF, appeals_dir=tmp_path)
    text = json.dumps(report)
    assert "Rivera" not in text and "123-45-6789" not in text


# ---------------------------------------------------------------- server
@pytest.fixture
def server(tmp_path):
    from http.server import ThreadingHTTPServer
    agent = DenialAgent(RuleBasedPlanner(), audit=audit.AuditLog(tmp_path / "audit.jsonl"))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent, "s3cret", tmp_path))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _post(url, body: bytes, sig: str | None):
    headers = {"X-As-Of": "2026-12-01"}
    if sig:
        headers["X-DenialIQ-Signature"] = sig
    req = urllib.request.Request(url + "/webhook/835", data=body, headers=headers, method="POST")
    return urllib.request.urlopen(req, timeout=30)


def test_webhook_rejects_bad_signature(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        _post(server, EDI.encode(), "sha256=deadbeef")
    assert e.value.code == 401


def test_webhook_processes_signed_835(server):
    body = EDI.encode()
    resp = json.loads(_post(server, body, sign(body, "s3cret")).read())
    assert resp["denials_triaged"] == 8
    for value in RAW_PHI:
        assert value not in json.dumps(resp)
    health = json.loads(urllib.request.urlopen(server + "/audit/verify").read())
    assert health["chain_valid"]
