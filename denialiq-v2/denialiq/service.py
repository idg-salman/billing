"""Ingestion service shared by the webhook, the CLI and the folder watcher."""
from __future__ import annotations

import hashlib
from datetime import date
from pathlib import Path

from .agent import DenialAgent
from .store import Store


def ingest(edi_text: str, agent: DenialAgent, store: Store, source: str = "api",
           as_of: date | None = None, appeals_dir: Path | None = None) -> dict:
    """Process an 835 once. Re-sending the same file returns the earlier
    result instead of creating duplicate work items (idempotent ingestion)."""
    sha = hashlib.sha256(edi_text.strip().encode()).hexdigest()
    existing = store.find_remittance(sha)
    if existing:
        agent._audit("remittance.duplicate_skipped", remittance_id=existing["id"], source=source)
        return {"duplicate": True, "remittance_id": existing["id"],
                "denials_triaged": existing["denials"], "total_denied": existing["total_denied"]}

    report, worklist = agent.process_remittance(edi_text, as_of=as_of, appeals_dir=appeals_dir)
    rid = store.save_run(sha, source, report, worklist, agent.provider.name)
    agent._audit("remittance.stored", remittance_id=rid, decisions=len(worklist), source=source)
    return {"duplicate": False, "remittance_id": rid, **report}
