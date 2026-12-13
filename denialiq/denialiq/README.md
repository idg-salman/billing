# DenialIQ: AI Agent for Claim Denial Triage and Appeals

DenialIQ reads insurance remittance files (X12 835), finds every denied claim, and uses an AI agent to work out the right next step for each one: appeal, correct and resubmit, bill another payer, send to coding, and so on. For appeals it drafts the letter. It keeps PHI away from the language model the whole time.

In most billing teams a person reads each denial on an ERA, looks up the reason code, checks the auth log or eligibility, decides what to do and types the appeal. DenialIQ turns that 10-15 minutes per claim into a prioritized worklist and ready-to-sign appeal letters in seconds.

```
DenialIQ  |  provider: rules  |  payer: SUNRISE HEALTH PLAN
9 claims in file, 8 denials triaged, 1 paid claims skipped, $11,055.00 denied

CLAIM     CARC        DENIED  QUEUE                 PRI     CONF  APPROVAL
[CLAIM_1] CO-197    1,850.00  APPEAL                high    0.92  -
[CLAIM_2] CO-50       640.00  APPEAL                medium  0.8   -
[CLAIM_3] CO-27       225.00  BILL_OTHER_PAYER      low     0.9   -
[CLAIM_4] CO-16       310.00  CORRECT_AND_RESUBMIT  medium  0.9   -
[CLAIM_5] CO-97       180.00  CODING_REVIEW         low     0.85  -
[CLAIM_6] CO-29       410.00  WRITE_OFF_REVIEW      low     0.88  YES
[CLAIM_7] CO-50     6,200.00  APPEAL                high    0.8   YES
[CLAIM_8] CO-197    1,240.00  HUMAN_REVIEW          high    0.8   -
```

## Architecture

```mermaid
flowchart LR
    A[Clearinghouse SFTP] -->|835 file| B[n8n workflow]
    B -->|HMAC-signed webhook| C[DenialIQ server]
    C --> D[835 parser]
    D --> E[PHI vault<br/>tokenize + date-shift]
    E -->|tokens only| F[Agent loop]
    F <-->|tool calls| G[Tools: code lookup,<br/>eligibility, auth,<br/>payer policy, draft appeal]
    F <-->|de-identified prompts| H[Claude API]
    F --> I[route_claim<br/>+ guardrails]
    I --> J[De-identified report] --> B
    I --> K[Secure zone:<br/>worklist.csv +<br/>appeal letters]
    C --> L[(Hash-chained<br/>audit log)]
    B --> M[Slack alerts +<br/>Google Sheet]
```

**Trust boundary.** Everything left of the PHI vault, plus the secure output folder, sees real identifiers. Everything that leaves (the LLM, the webhook response, Slack, Sheets, the audit log) sees tokens such as `[PATIENT_1]` only.

## What it does

| Stage | Detail |
|---|---|
| **Parse** | A full X12 835 parser: reads delimiters from the ISA header, and handles CLP, CAS (claim and line level), SVC composites with modifiers, NM1, DTM, LQ and MOA remark codes. |
| **De-identify** | Names, member IDs, claim numbers and service dates become tokens in an in-memory vault. Dates become intervals (`days_since_service`, `days_service_to_payer_receipt`), so the model can still reason about filing limits and appeal deadlines without seeing a date. |
| **Agent** | A tool-calling loop (Claude Messages API). The agent looks up the denial code, collects facts with tools, drafts an appeal if the facts support one, and must finish by calling `route_claim`. |
| **Guardrails** | Tool allowlist and argument validation. An appeal can't be routed until a letter is drafted. Claims denied for $5,000 or more, confidence below 0.7, and write-offs all require human approval. Step limit. If anything fails, the claim goes to `HUMAN_REVIEW`. |
| **Leak prevention** | Every prompt, tool result, decision and report is scanned for known identifiers and PHI patterns (SSN, phone, email, dates) before it leaves. A hit blocks the call. Model output is redacted again too, in case the model invents PHI. |
| **Output** | A de-identified JSON report for downstream systems. For the billing team, inside the secure zone, a worklist CSV and appeal letters with real identifiers filled back in. |
| **Audit** | An append-only JSONL log where each entry carries the SHA-256 of the one before it. `verify-audit` finds any edited or deleted line. |
| **Orchestration** | An n8n workflow covering SFTP polling, HMAC signing, the agent call with retries, a split per decision, routing to Slack channels, logging to Google Sheets, file archiving and an error alert. |

### Agent tools

| Tool | Purpose | Production equivalent |
|---|---|---|
| `lookup_denial_code` | CARC/RARC meaning, category, playbook | X12 code list service |
| `check_eligibility` | Coverage on the date of service, other coverage | Real-time 270/271 through the clearinghouse |
| `check_prior_authorization` | Auth on file for the CPT | PM system or payer auth portal API |
| `get_payer_policy` | Filing limit, appeal window, days left, channel | Payer contract database |
| `draft_appeal` | Writes a letter template using tokens only | Same, plus document management |
| `route_claim` | Final decision, with guardrails applied | Work queue / ticketing API |

### Decision playbook (sample run)

| Denial | What the agent checks | Outcome |
|---|---|---|
| CO-197 no auth | Auth log has approved AUTH-77120 | Appeal letter citing the auth |
| CO-197 no auth | No auth on file | Human review, request retro-auth |
| CO-50 medical necessity + M127 | Payer appeal window | Appeal with clinical records |
| CO-27 coverage ended | Eligibility shows another primary payer | Bill the other payer |
| CO-16 + MA130/N290 | Remark codes | Corrected claim (frequency 7), not an appeal |
| CO-97 bundled | Modifiers on claim | Coding review (NCCI, modifier 59/XS) |
| CO-29 timely filing | Received on day 125, limit is 90 | Write-off review |
| CO-50, $6,200 | High dollar | Appeal, flagged for human approval |

## Run it

Requires Python 3.10+ and no third-party packages (pytest is only needed for the tests).

```bash
# Offline mode: deterministic planner, no API key needed
python -m denialiq process samples/sample_835.edi --out out --as-of 2026-12-01 --provider rules

# With Claude as the reasoning engine
export ANTHROPIC_API_KEY=sk-ant-...
python -m denialiq process samples/sample_835.edi --out out --provider anthropic

# Verify the audit trail
python -m denialiq verify-audit out/audit.jsonl

# Webhook server
export DENIALIQ_WEBHOOK_SECRET=$(openssl rand -hex 32)
python -m denialiq serve --port 8835

# Tests (17)
pip install pytest && python -m pytest -q
```

`--provider auto` (the default) uses Claude when `ANTHROPIC_API_KEY` is set and the offline planner otherwise. The offline planner speaks the same tool-calling protocol as the LLM, so the pipeline, guardrails and tests behave the same either way.

**Calling the webhook by hand:**
```bash
SIG="sha256=$(openssl dgst -sha256 -hmac "$DENIALIQ_WEBHOOK_SECRET" -hex samples/sample_835.edi | awk '{print $2}')"
curl -s -X POST localhost:8835/webhook/835 -H "X-DenialIQ-Signature: $SIG" \
     --data-binary @samples/sample_835.edi | jq '.by_queue'
```

**n8n:** import `n8n/denialiq_workflow.json`, add SFTP, Slack and Google Sheets credentials, and set `DENIALIQ_URL`, `DENIALIQ_WEBHOOK_SECRET` and `DENIALIQ_SHEET_ID`.

## HIPAA and security design

| Safeguard | How it is implemented |
|---|---|
| Minimum necessary (164.502(b)) | The LLM gets codes, amounts, CPTs and intervals only, never demographics. |
| De-identification | Tokens plus date shifting. The vault lives in memory per run and is never written to disk or logs. |
| Audit controls (164.312(b)) | Hash-chained audit log of every tool call, decision and blocked leak. |
| Integrity (164.312(c)) | Tamper detection on the audit chain. |
| Transmission security (164.312(e)) | HMAC-SHA256 signed webhooks with constant-time comparison. Run behind TLS in production. |
| Fail-safe | API errors, PHI detections and unfinished agent runs all route to human review. Nothing is auto-submitted. |
| Data retention | n8n is set not to save successful executions, so 835 contents don't stay in workflow history. |
| Human in the loop | Write-offs, high-dollar claims and low-confidence decisions need staff approval. |

**For production.** Even with de-identification, sign a BAA with every vendor that might touch PHI (LLM provider, n8n host, Slack, Google). Use zero-data-retention API settings. Encrypt the output folder at rest (KMS). Put the server behind TLS and an IP allowlist. Ship audit logs to WORM storage. Swap the mock eligibility and auth tools for real 270/271 and PM-system integrations.

## Project layout

```
denialiq/
  x12_835.py   835 parser
  phi.py       PHI vault, de-identification, leak guard
  codes.py     CARC/RARC knowledge base and playbooks
  tools.py     agent tools, schemas, guardrails
  llm.py       Claude API provider (stdlib) + offline planner
  agent.py     agent loop and remittance pipeline
  audit.py     hash-chained audit log
  server.py    HMAC-verified webhook server
  cli.py       command line
  data/        synthetic payer, eligibility and auth data
n8n/           n8n workflow
samples/       synthetic 835 (all names and IDs are fictional)
tests/         pytest suite
```

All patient data in this repository is synthetic.
