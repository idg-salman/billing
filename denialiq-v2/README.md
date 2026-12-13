# DenialIQ v2: AI Denial Management Platform

DenialIQ reads insurance remittance files (X12 835), finds every denied claim, and uses an AI agent to decide the next step for each one: appeal, correct and resubmit, bill another payer, send to coding, and so on. For appeals it drafts the letter. PHI is kept away from the language model throughout.

**Version 2** turns the v1 pipeline into a working platform for a billing team:
- a database that keeps decisions across runs
- a staff dashboard with an approval step
- appeal-deadline tracking and denial analytics
- an evaluation harness that measures how accurate the agent is
- a synthetic data generator for testing at scale
- a drop-folder watcher that processes new files automatically

See [CHANGELOG.md](CHANGELOG.md) for everything that changed.

## Quick start (macOS)

```bash
cd ~/denialiq-v2
python3.12 -m venv .venv && source .venv/bin/activate
python -m denialiq demo
```

Open **http://127.0.0.1:8835/**, sign in with any name, and paste the API token printed in the terminal. The demo loads 3 remittance files (about 114 denied claims) so the dashboard has realistic data: deadlines, repeat denials and approvals waiting.

Runtime needs Python 3.10+ and **no third-party packages**. Tests need `pip install pytest`.

## Architecture

```mermaid
flowchart LR
    A[Clearinghouse SFTP] --> B[n8n workflow]
    W[Drop folder<br/>out/inbox] --> S
    B -->|HMAC-signed webhook| S[Ingest service<br/>idempotent by SHA-256]
    S --> P[835 parser] --> V[PHI vault<br/>tokens + date shift]
    V -->|tokens only| AG[Agent loop]
    AG <-->|tool calls| T[Tools: codes, eligibility,<br/>auth, payer policy, appeal]
    AG <-->|de-identified, cached prompts| C[Claude API]
    AG --> G[Guardrails + route_claim]
    G --> DB[(SQLite: decisions,<br/>status, history)]
    DB --> API[REST API<br/>token auth] --> UI[Staff dashboard<br/>approve / reject / submit]
    S --> L[(Hash-chained audit log)]
    API --> L
    B --> SL[Slack alerts + Sheet<br/>de-identified]
```

## What's new in v2

| Feature | What it does |
|---|---|
| **Staff dashboard** | KPIs (open $, recoverable $, awaiting approval, appeals due, repeat denials), queue and reason charts, a filterable worklist, and claim detail with the agent's reasoning, tool trace and draft letter. |
| **Approval workflow** | Each decision moves through `pending_approval → approved → submitted → resolved`. Every transition records reviewer, note and time, and invalid moves are rejected. |
| **Persistence** | SQLite stores remittances and decisions, so work carries over between runs. |
| **Idempotent ingestion** | Files are fingerprinted with SHA-256. Re-sending a file never creates duplicate work items. |
| **Appeal deadline tracking** | The deadline is computed from the remittance date plus the payer's appeal window. Items due within 30 days are surfaced first. |
| **Repeat-denial detection** | Flags when the same member is denied again for the same reason, which usually points to an upstream fix (for example a missing rendering NPI on CO-16 / N290). |
| **Evaluation harness** | Scores routing accuracy, per-queue precision and recall, a confusion matrix, unsafe errors, confidence calibration, latency and token use against an answer key. |
| **Synthetic data generator** | Produces 835 files of any size across 14 denial scenarios, with matching eligibility and auth records and gold labels. |
| **Drop-folder watcher** | Process files saved into `out/inbox`, moving them to `processed/` or `failed/`. |
| **API security** | Bearer-token auth on the staff API. Every PHI view is audit-logged with the user's name. Security headers and `no-store` caching. |
| **Prompt caching + usage** | The system prompt and tool schemas are cached on the Claude API. Tokens and latency are tracked per claim. |
| **PHI scanner fix** | Whole-word matching, compiled once per vault change. This fixed a false positive the evaluation found (patient "Uma" inside "HUMAN_REVIEW") and made a 300-claim file about 30× faster. |

## Commands

```bash
python -m denialiq demo                                   # seed data + start dashboard
python -m denialiq process samples/sample_835.edi         # triage one file into the database
python -m denialiq serve                                  # webhook + API + dashboard
python -m denialiq watch                                  # auto-process files dropped in out/inbox
python -m denialiq generate --claims 300 --seed 7         # synthetic 835 + answer key
python -m denialiq eval out/generated/remit_07_300.835 \
       --gold out/generated/remit_07_300.gold.json        # measure accuracy
python -m denialiq stats                                  # KPIs in the terminal
python -m denialiq export worklist.csv                    # worklist for Excel (contains PHI)
python -m denialiq verify-audit                           # check the audit hash chain
python -m pytest -q                                       # 26 tests
```

Add `--provider anthropic` (with `ANTHROPIC_API_KEY` set) to any command that runs the agent to use Claude instead of the offline planner. `serve` needs `DENIALIQ_WEBHOOK_SECRET` and `DENIALIQ_API_TOKEN` (12+ characters).

### Comparing the offline planner and Claude

```bash
python -m denialiq generate --claims 300
python -m denialiq eval out/generated/remit_07_300.835 --gold out/generated/remit_07_300.gold.json --provider rules
python -m denialiq eval out/generated/remit_07_300.835 --gold out/generated/remit_07_300.gold.json --provider anthropic --json claude_eval.json
```

The offline planner encodes the playbook directly, so it scores 100% on generated data. It's the baseline. The useful number is how close Claude gets, which scenarios it misses, and whether its mistakes are "unsafe" (auto-handled when wrong) or caught by the approval step.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/webhook/835` | HMAC signature | Ingest an 835 (de-identified response) |
| GET | `/api/summary` | Bearer | KPIs, queues, reasons, deadlines, agent usage |
| GET | `/api/decisions?status=&queue=` | Bearer | Worklist |
| GET | `/api/decisions/{id}` | Bearer | Full record + appeal letter (audit-logged) |
| POST | `/api/decisions/{id}/approve\|reject\|submit\|resolve` | Bearer | Workflow transition `{"note": "..."}` |
| GET | `/api/audit/verify` | Bearer | Audit chain status |
| GET | `/` | none (the page asks for the token) | Dashboard |

## HIPAA and security design

| Safeguard | Implementation |
|---|---|
| Minimum necessary | The LLM gets codes, amounts, CPTs and day intervals only. |
| De-identification | Per-file token vault in memory, date shifting, and a whole-word leak scanner on every outbound payload. |
| Access control (164.312(a)) | Token-authenticated staff API with named users. The webhook is HMAC-signed. |
| Audit controls (164.312(b)) | Hash-chained log of ingestion, every tool call, every decision, every PHI view and every approval. The log itself holds no PHI. |
| Integrity (164.312(c)) | Tamper detection on the audit chain, shown live in the dashboard header. |
| Human in the loop | High-dollar claims, low-confidence decisions and financial adjustments need approval. Nothing is auto-submitted to payers. |
| Fail-safe | LLM errors, PHI detections and unfinished agent runs route to human review without stopping the rest of the file. |
| Minimal exposure | Slack and Sheets messages are de-identified and link back to the dashboard. n8n doesn't keep successful executions. |

**For production:** sign BAAs with every vendor that may touch PHI and use zero-data-retention API settings. Serve over TLS behind SSO instead of a shared token. Encrypt the SQLite database at rest (SQLCipher or an encrypted volume) and ship audit logs to WORM storage. Replace the mock eligibility and auth tools with real 270/271 and PM-system integrations, and keep a human approval step until the evaluation shows sustained agreement with billers.

## Project layout

```
denialiq/
  x12_835.py     835 parser
  phi.py         PHI vault, de-identification, leak scanner
  codes.py       CARC/RARC knowledge base and playbooks
  tools.py       agent tools, guardrails, pluggable data sources
  llm.py         Claude provider (stdlib, prompt caching) + offline planner
  agent.py       agent loop, metrics, deadlines
  service.py     idempotent ingestion
  store.py       SQLite store, workflow states, analytics
  server.py      webhook, REST API, dashboard host
  static/        dashboard (single HTML file, no build step)
  generator.py   synthetic 835 + answer keys
  evaluate.py    evaluation harness
  cli.py         commands
n8n/             n8n workflow (v2)
samples/         synthetic 835 files
tests/           26 tests
```

All patient data in this repository is synthetic.
