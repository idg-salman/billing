# Project 1 write-up (v2) for the application

## Paste-ready version (for the email)

**Project 1: DenialIQ, an AI denial management platform for medical billing**

**Problem:** Billing teams work denials one at a time. They read the 835/ERA, look up the CARC/RARC codes, check authorizations and eligibility, decide what to do, type the appeal, and track deadlines in spreadsheets. It's slow, inconsistent, and appeal windows get missed.

**What I built:** A HIPAA-aware platform that ingests 835 remittances (n8n from the clearinghouse SFTP, a signed webhook, or a drop folder), finds every denied claim, and uses an LLM agent (Claude, with tool calling) to triage each one. The agent looks up denial codes, checks prior authorization, eligibility and payer policy through tools, drafts appeal letters when the facts support them, and routes each claim to the right work queue. Staff work the results in a web dashboard. High-dollar, low-confidence and write-off decisions need human approval, and the dashboard tracks appeal deadlines and flags repeat denials.

**Technologies:** Python (X12 835 parser, REST API, SQLite), Claude API tool use with prompt caching, n8n, HMAC-signed webhooks, SFTP, Slack, Google Sheets, HTML/JS dashboard, pytest.

**My contributions:**
- Designed the architecture and the trust boundary between PHI and the AI: token vault, date shifting, and a leak scanner on every outbound payload.
- Built the agent loop, six tools and the guardrails (an appeal needs a drafted letter, risky decisions need approval, any failure routes to human review).
- Built the persistence layer, approval workflow, REST API with token auth, and the staff dashboard.
- Added HIPAA-aligned audit controls: a hash-chained log of every tool call, decision, PHI view and approval.
- Built an evaluation harness and a synthetic data generator (14 denial scenarios, gold labels) to measure routing accuracy, unsafe errors, cost and latency before trusting a model.
- The evaluation caught a real bug: the PHI scanner flagged the patient name "Uma" inside the word "HUMAN_REVIEW". I fixed it with whole-word matching and made scanning about 30× faster on large files.
- Built the n8n workflow and 26 automated tests, including tests proving no PHI reaches the LLM.

**Results (synthetic data):** 114 denials ($85K) across 3 files triaged in seconds into 8 work queues. 26 items were sent for approval, 21 appeals due within 30 days were surfaced, and 2 repeat denials were flagged. On a 300-claim generated file the baseline planner routes 100% correctly in about 3 seconds. The same harness scores Claude.

> Before you send this: run `denialiq eval ... --provider anthropic` once and add Claude's real accuracy to the results line. A measured number is much stronger than none.

---

## Talking points for the interview

1. **Why an evaluation harness?** You can't put an LLM into a revenue workflow on trust. I score it against labeled cases on accuracy, and especially *unsafe* errors (a wrong decision that wasn't sent for review), before changing a prompt or model.
2. **The "Uma" bug.** Substring PHI matching produced a false positive. The evaluation surfaced it because it caused fallbacks. Fix: whole-word matching, plus a per-claim fail-safe so one problem can't stop the batch.
3. **Why idempotent ingestion?** Clearinghouses re-send files and n8n retries. A SHA-256 fingerprint means the same 835 never creates duplicate work.
4. **Why repeat-denial detection?** Denials are often a process problem. The same CO-16/N290 twice means the rendering NPI is missing at charge entry, so fix it upstream rather than appealing forever.
5. **How is staff access to PHI controlled?** Token-authenticated API with named users. Every record view and approval is written to a tamper-evident audit log, which itself contains no PHI. In production: SSO, TLS, and an encrypted database.
6. **Cost control?** Prompt caching of the system prompt and tools, minimum-necessary prompts, and per-claim token tracking shown in the dashboard.
7. **What's next?** Real 270/271 eligibility, a PM-system auth API, 837 corrected-claim generation, SSO, and auto-submission only for queues where the evaluation shows sustained agreement with billers.
