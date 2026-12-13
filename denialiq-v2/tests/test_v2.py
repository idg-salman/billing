"""Tests for v2 features: persistence, approvals, API, generator, eval, watcher."""
import json
import threading
import urllib.error
import urllib.request
from datetime import date
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from denialiq import audit
from denialiq.agent import DenialAgent
from denialiq.cli import main as cli
from denialiq.evaluate import evaluate
from denialiq.generator import generate
from denialiq.llm import RuleBasedPlanner
from denialiq.phi import PHIGuard, PHIVault
from denialiq.server import App, make_handler, sign
from denialiq.service import ingest
from denialiq.store import Store, TransitionError
from denialiq.tools import DataSources

ROOT = Path(__file__).resolve().parents[1]
EDI = (ROOT / "samples" / "sample_835.edi").read_text()
FOLLOWUP = (ROOT / "samples" / "sample_835_followup.edi").read_text()
AS_OF = date(2026, 12, 1)
TOKEN = "test-token-123456"


@pytest.fixture
def stack(tmp_path):
    agent = DenialAgent(RuleBasedPlanner(), audit=audit.AuditLog(tmp_path / "audit.jsonl"))
    return agent, Store(tmp_path / "t.db")


# ------------------------------------------------------------ store
def test_ingest_is_idempotent(stack):
    agent, store = stack
    first = ingest(EDI, agent, store, as_of=AS_OF)
    again = ingest(EDI, agent, store, as_of=AS_OF)
    assert not first["duplicate"] and again["duplicate"]
    assert len(store.list()) == 8


def test_approval_workflow(stack):
    agent, store = stack
    ingest(EDI, agent, store, as_of=AS_OF)
    big = next(r for r in store.list() if r["denied_amount"] == 6200)
    assert big["status"] == "pending_approval"
    with pytest.raises(TransitionError):
        store.transition(big["id"], "submit", "Ann")       # must approve first
    with pytest.raises(TransitionError):
        store.transition(big["id"], "approve", "  ")       # reviewer required
    assert store.transition(big["id"], "approve", "Ann", "ok")["status"] == "approved"
    assert store.transition(big["id"], "submit", "Ann")["status"] == "submitted"
    assert store.transition(big["id"], "resolve", "Ann")["status"] == "resolved"
    ready = next(r for r in store.list() if r["status"] == "ready")
    assert store.transition(ready["id"], "submit", "Ann")["status"] == "submitted"


def test_repeat_denials_detected(stack):
    agent, store = stack
    ingest(EDI, agent, store, as_of=AS_OF)
    ingest(FOLLOWUP, agent, store, as_of=AS_OF)
    repeats = {r["claim_id"]: r["repeat_denials"] for r in store.list() if r["repeat_denials"]}
    assert repeats == {"CLM1101": 1, "CLM1102": 1}


def test_summary_deadlines_and_recoverable(stack):
    agent, store = stack
    ingest(EDI, agent, store, as_of=AS_OF)
    s = store.summary(as_of=date(2027, 5, 1))     # appeal window ends 2027-05-19
    assert s["decisions"] == 8
    assert len(s["deadlines_due"]) == 3 and s["deadlines_due"][0]["days_left"] == 18
    assert s["recoverable_open_amount"] == 9405.0


# ----------------------------------------------------------- phi v2
def test_name_inside_word_is_not_a_leak():
    vault = PHIVault()
    vault.tokenize("UMA", "NAME_PART")
    guard = PHIGuard(vault)
    guard.assert_clean({"queue": "HUMAN_REVIEW"})                    # v1 false positive
    assert guard.redact_text("human review for Uma") == "human review for [NAME_PART_1]"


# ------------------------------------------------- generator + eval
def test_generator_and_eval(tmp_path):
    g = generate(150, seed=5, payment_date=AS_OF, out_dir=tmp_path)
    gold = json.loads(Path(g["gold"]).read_text())
    assert len(gold) == g["denials"] > 100
    agent = DenialAgent(RuleBasedPlanner(), data=DataSources(g["data_dir"]))
    rep = evaluate(agent, Path(g["edi"]).read_text(), gold, as_of=AS_OF)
    assert rep["claims_scored"] == len(gold)
    assert rep["accuracy"] == 1.0 and rep["unsafe_errors"] == 0


def test_generated_file_has_no_phi_in_llm_payloads(tmp_path):
    g = generate(60, seed=9, payment_date=AS_OF, out_dir=tmp_path)
    sent = []

    class Spy(RuleBasedPlanner):
        def complete(self, system, messages, tools_):
            sent.append(json.dumps(messages))
            return super().complete(system, messages, tools_)

    agent = DenialAgent(Spy(), data=DataSources(g["data_dir"]))
    _, rows = agent.process_remittance(Path(g["edi"]).read_text(), as_of=AS_OF)
    blob = "\n".join(sent)
    for r in rows:
        assert r["member_id"] not in blob and r["claim_id"] not in blob
        assert r["patient"].split(", ")[0] not in blob


# ---------------------------------------------------------- watcher
def test_watch_once(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "good.835").write_text(EDI)
    (inbox / "bad.835").write_text("not an 835")
    assert cli(["watch", "--out", str(tmp_path), "--once", "--provider", "rules"]) == 0
    assert (tmp_path / "processed" / "good.835").exists()
    assert (tmp_path / "failed" / "bad.835").exists()
    assert len(Store(tmp_path / "denialiq.db").list()) == 8


# -------------------------------------------------------------- API
@pytest.fixture
def server(tmp_path, stack):
    agent, store = stack
    app = App(agent=agent, store=store, webhook_secret="s3cret", api_token=TOKEN, out_dir=tmp_path)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", agent
    srv.shutdown()


def call(url, method="GET", body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


AUTH = {"Authorization": f"Bearer {TOKEN}", "X-User": "Ann Biller"}


def test_webhook_signature_and_dedupe(server):
    base, _ = server
    body = EDI.encode()
    assert call(base + "/webhook/835", "POST", body, {"X-DenialIQ-Signature": "sha256=00"})[0] == 401
    hdr = {"X-DenialIQ-Signature": sign(body, "s3cret"), "X-As-Of": "2026-12-01"}
    code, raw = call(base + "/webhook/835", "POST", body, hdr)
    res = json.loads(raw)
    assert code == 200 and res["denials_triaged"] == 8
    for phi in ("RIVERA", "SHP448812", "CLM1001"):
        assert phi not in raw.decode()
    assert json.loads(call(base + "/webhook/835", "POST", body, hdr)[1])["duplicate"] is True


def test_api_requires_token(server):
    base, _ = server
    assert call(base + "/api/summary")[0] == 401
    assert call(base + "/api/summary", headers={"Authorization": "Bearer wrong-token-xx"})[0] == 401
    assert call(base + "/")[0] == 200                          # dashboard page itself loads


def test_api_approval_flow_is_audited(server):
    base, agent = server
    body = EDI.encode()
    call(base + "/webhook/835", "POST", body, {"X-DenialIQ-Signature": sign(body, "s3cret")})
    rows = json.loads(call(base + "/api/decisions?status=pending_approval", headers=AUTH)[1])
    assert {r["claim_id"] for r in rows} == {"CLM1007", "CLM1008"}
    rid = next(r["id"] for r in rows if r["claim_id"] == "CLM1008")
    detail = json.loads(call(base + f"/api/decisions/{rid}", headers=AUTH)[1])
    assert "MENDES" in detail["appeal_letter"]                 # staff see the real letter
    code, raw = call(base + f"/api/decisions/{rid}/approve", "POST", json.dumps({"note": "ok"}).encode(), AUTH)
    assert code == 200 and json.loads(raw)["status"] == "approved"
    assert call(base + f"/api/decisions/{rid}/approve", "POST", b"{}", AUTH)[0] == 409
    log = (agent.audit.path).read_text()
    assert '"event": "phi.record_viewed"' in log and '"event": "decision.approve"' in log
    assert "MENDES" not in log                                 # audit log stays PHI-free
    assert json.loads(call(base + "/api/audit/verify", headers=AUTH)[1])["chain_valid"]
