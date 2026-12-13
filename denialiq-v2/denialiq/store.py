"""SQLite persistence for remittances, decisions and the approval workflow.

This database sits inside the secure zone and holds real identifiers so
staff can work the claims. In production: encrypt at rest (SQLCipher or an
encrypted volume), restrict file permissions, and back it up.

Decision lifecycle:
    pending_approval -> approved -> submitted -> resolved
    ready ------------------------> submitted -> resolved
    pending_approval -> rejected   (sent back for manual handling)
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import date, datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS remittances (
    id INTEGER PRIMARY KEY,
    file_sha256 TEXT UNIQUE NOT NULL,
    source TEXT,
    payer TEXT,
    check_number TEXT,
    claims_in_file INTEGER,
    denials INTEGER,
    total_denied REAL,
    provider TEXT,
    processed_at TEXT
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY,
    remittance_id INTEGER REFERENCES remittances(id),
    claim_id TEXT, patient TEXT, member_id TEXT, service_date TEXT, payer TEXT,
    billed REAL, paid REAL, denied_amount REAL,
    group_code TEXT, carc TEXT, queue TEXT, priority TEXT, confidence REAL,
    rationale TEXT, next_steps TEXT, approval_reasons TEXT,
    needs_approval INTEGER, appeal_deadline TEXT, appeal_letter TEXT,
    tools_used TEXT, provider TEXT, llm_calls INTEGER, tokens_in INTEGER,
    tokens_out INTEGER, latency_ms REAL,
    repeat_denials INTEGER DEFAULT 0,
    status TEXT,
    reviewer TEXT, review_note TEXT, reviewed_at TEXT,
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_dec_status ON decisions(status);
CREATE INDEX IF NOT EXISTS ix_dec_member ON decisions(member_id, carc);
"""

LIST_FIELDS = ("next_steps", "approval_reasons", "tools_used")
OPEN_STATUSES = ("pending_approval", "ready", "approved")

TRANSITIONS = {
    "approve": ({"pending_approval"}, "approved"),
    "reject": ({"pending_approval", "ready", "approved"}, "rejected"),
    "submit": ({"ready", "approved"}, "submitted"),
    "resolve": ({"submitted"}, "resolved"),
}


class TransitionError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ writes
    def find_remittance(self, sha: str) -> dict | None:
        row = self.db.execute("SELECT * FROM remittances WHERE file_sha256=?", (sha,)).fetchone()
        return dict(row) if row else None

    def save_run(self, sha: str, source: str, report: dict, worklist: list[dict], provider: str) -> int:
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO remittances (file_sha256, source, payer, check_number, claims_in_file,"
                " denials, total_denied, provider, processed_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (sha, source, report["payer"], report["check_number"], report["claims_in_file"],
                 report["denials_triaged"], report["total_denied"], provider, _now()))
            rid = cur.lastrowid
            for row in worklist:
                prior = self.db.execute(
                    "SELECT COUNT(*) FROM decisions WHERE member_id=? AND carc=?",
                    (row["member_id"], row["carc"])).fetchone()[0]
                rec = {k: v for k, v in row.items() if k != "appeal_file"}
                for f in LIST_FIELDS:
                    rec[f] = json.dumps(rec.get(f) or [])
                rec["needs_approval"] = int(bool(rec["needs_approval"]))
                rec.update(remittance_id=rid, repeat_denials=prior, created_at=_now(),
                           status="pending_approval" if rec["needs_approval"] else "ready")
                cols = ",".join(rec)
                self.db.execute(f"INSERT INTO decisions ({cols}) VALUES ({','.join('?' * len(rec))})",
                                list(rec.values()))
        return rid

    def transition(self, decision_id: int, action: str, reviewer: str, note: str = "") -> dict:
        if action not in TRANSITIONS:
            raise TransitionError(f"unknown action {action}")
        if not reviewer.strip():
            raise TransitionError("reviewer name is required")
        allowed, new_status = TRANSITIONS[action]
        with self._lock, self.db:
            row = self.db.execute("SELECT status FROM decisions WHERE id=?", (decision_id,)).fetchone()
            if row is None:
                raise KeyError(decision_id)
            if row["status"] not in allowed:
                raise TransitionError(f"cannot {action} a decision that is {row['status']}")
            self.db.execute("UPDATE decisions SET status=?, reviewer=?, review_note=?, reviewed_at=? WHERE id=?",
                            (new_status, reviewer.strip()[:80], note[:500], _now(), decision_id))
        return self.get(decision_id)

    # ------------------------------------------------------------- reads
    @staticmethod
    def _row(row) -> dict:
        d = dict(row)
        for f in LIST_FIELDS:
            d[f] = json.loads(d.get(f) or "[]")
        d["needs_approval"] = bool(d["needs_approval"])
        return d

    def get(self, decision_id: int) -> dict | None:
        row = self.db.execute("SELECT * FROM decisions WHERE id=?", (decision_id,)).fetchone()
        return self._row(row) if row else None

    def list(self, status: str | None = None, queue: str | None = None, limit: int = 500) -> list[dict]:
        sql, args = "SELECT * FROM decisions WHERE 1=1", []
        if status:
            sql += " AND status=?"
            args.append(status)
        if queue:
            sql += " AND queue=?"
            args.append(queue)
        sql += (" ORDER BY CASE status WHEN 'pending_approval' THEN 0 WHEN 'ready' THEN 1"
                " WHEN 'approved' THEN 2 ELSE 3 END, CASE priority WHEN 'high' THEN 0"
                " WHEN 'medium' THEN 1 ELSE 2 END, denied_amount DESC LIMIT ?")
        args.append(limit)
        rows = [self._row(r) for r in self.db.execute(sql, args)]
        for r in rows:  # list view does not need the full letter
            r["has_appeal"] = bool(r.pop("appeal_letter"))
        return rows

    def summary(self, as_of: date | None = None, deadline_window: int = 30) -> dict:
        as_of = as_of or date.today()
        q = lambda sql, *a: self.db.execute(sql, a).fetchall()
        open_marks = ",".join("?" * len(OPEN_STATUSES))
        tot = q("SELECT COUNT(*) n, COALESCE(SUM(denied_amount),0) amt FROM decisions")[0]
        open_ = q(f"SELECT COUNT(*) n, COALESCE(SUM(denied_amount),0) amt FROM decisions"
                  f" WHERE status IN ({open_marks})", *OPEN_STATUSES)[0]
        recoverable = q(f"SELECT COALESCE(SUM(denied_amount),0) FROM decisions WHERE status IN ({open_marks})"
                        " AND queue IN ('APPEAL','CORRECT_AND_RESUBMIT','BILL_OTHER_PAYER','CODING_REVIEW')",
                        *OPEN_STATUSES)[0][0]
        deadlines = []
        for r in q(f"SELECT id, claim_id, queue, denied_amount, appeal_deadline FROM decisions"
                   f" WHERE queue='APPEAL' AND status IN ({open_marks}) AND appeal_deadline != ''",
                   *OPEN_STATUSES):
            days = (date.fromisoformat(r["appeal_deadline"]) - as_of).days
            if days <= deadline_window:
                deadlines.append({**dict(r), "days_left": days})
        deadlines.sort(key=lambda d: d["days_left"])

        def group(col):
            return [dict(r) for r in q(f"SELECT {col} AS key, COUNT(*) AS claims, ROUND(SUM(denied_amount),2)"
                                       f" AS amount FROM decisions GROUP BY {col} ORDER BY amount DESC")]

        prov = q("SELECT COALESCE(SUM(llm_calls),0) calls, COALESCE(SUM(tokens_in),0) tin,"
                 " COALESCE(SUM(tokens_out),0) tout, COALESCE(AVG(latency_ms),0) lat FROM decisions")[0]
        return {
            "as_of": as_of.isoformat(),
            "remittances": q("SELECT COUNT(*) FROM remittances")[0][0],
            "decisions": tot["n"],
            "total_denied": round(tot["amt"], 2),
            "open_items": open_["n"],
            "open_amount": round(open_["amt"], 2),
            "recoverable_open_amount": round(recoverable, 2),
            "pending_approval": q("SELECT COUNT(*) FROM decisions WHERE status='pending_approval'")[0][0],
            "repeat_denials": q("SELECT COUNT(*) FROM decisions WHERE repeat_denials > 0")[0][0],
            "by_queue": group("queue"),
            "by_status": group("status"),
            "by_carc": group("group_code || '-' || carc")[:10],
            "by_payer": group("payer"),
            "deadlines_due": deadlines,
            "agent": {"llm_calls": prov["calls"], "tokens_in": prov["tin"], "tokens_out": prov["tout"],
                      "avg_latency_ms": round(prov["lat"], 1)},
        }
