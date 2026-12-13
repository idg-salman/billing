# Changelog

## 2.0.0

### Added
- **Staff dashboard** at `/`: KPIs, queue and denial-reason charts, appeal deadlines, filterable worklist, and claim detail with agent rationale, tool trace and draft appeal letter.
- **Approval workflow**: `pending_approval → approved → submitted → resolved` (or `rejected`), with reviewer, note and timestamp on every transition.
- **SQLite persistence** (`store.py`) for remittances and decisions.
- **Idempotent ingestion** (`service.py`): the SHA-256 of each file prevents duplicate work items.
- **Appeal deadline tracking** from remittance date plus the payer's appeal window.
- **Repeat-denial detection** (same member + same CARC).
- **REST API** with bearer-token auth, plus audit events for each PHI view and approval.
- **Evaluation harness** (`evaluate.py`, `denialiq eval`): accuracy, per-queue precision and recall, confusion matrix, unsafe errors, confidence calibration, latency and tokens.
- **Synthetic data generator** (`generator.py`, `denialiq generate`): 14 scenarios, any size, with gold labels and matching eligibility and auth data.
- **Drop-folder watcher** (`denialiq watch`).
- **Commands**: `demo`, `stats`, `export`.
- **Prompt caching** for the system prompt and tool schemas on the Claude API. Token and latency metrics per claim.
- **Pluggable data sources** for tools (`DataSources`).
- n8n workflow: duplicate-file skip and dashboard links in Slack alerts.
- Tests: 17 → 26.

### Fixed
- **PHI scanner false positive** found by the new evaluation harness: v1 matched identifiers as substrings, so a patient named "Uma" matched inside "HUMAN_REVIEW" and blocked the record. The scanner now matches whole words only.
- **One bad claim could stop a whole file**: a PHI block on the final decision record now fails safe to human review for that claim only.
- **Slow scanning on large files**: identifiers are compiled into one pattern and rebuilt only when the vault changes. A 300-claim file now takes about 3 seconds instead of over 2 minutes.
- Appeal letter file names no longer include claim numbers (kept from v1).

## 1.0.0
- 835 parser, PHI vault and leak guard, CARC/RARC knowledge base, tool-calling agent with guardrails, Claude provider and offline planner, hash-chained audit log, HMAC webhook, CLI, n8n workflow, 17 tests.
