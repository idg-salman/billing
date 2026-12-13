# Project 1 write-up for the application

## Paste-ready version (for the email)

**Project 1: DenialIQ, an AI agent for claim denial triage and appeals**

**Problem:** Billing teams handle denials one by one. They read the 835/ERA, look up the CARC/RARC codes, check authorizations and eligibility, decide what to do, then type the appeal. That's slow, inconsistent, and appeal deadlines get missed.

**What I built:** A HIPAA-aware agentic workflow that takes 835 remittance files from the clearinghouse, finds every denied claim, and uses an LLM agent (Claude, with tool calling) to triage each one. The agent looks up the denial code, checks prior authorization, eligibility and payer policy through tools, drafts an appeal letter when the facts support one, and routes the claim to the right work queue with a priority, rationale and next steps. n8n orchestrates the pipeline: SFTP polling, an HMAC-signed webhook, Slack alerts by outcome, a Google Sheets worklist, and error alerting.

**Technologies:** Python (stdlib HTTP server, X12 835 parser), Claude API tool use, n8n, webhooks with HMAC-SHA256, REST APIs, SFTP, Slack, Google Sheets, pytest.

**My contributions:**
- Designed the architecture and the trust boundary between PHI and the AI.
- Wrote the X12 835 parser (claim and line-level CAS, SVC modifiers, remark codes).
- Built a PHI layer: tokenization vault, date shifting so the model can reason about filing limits without seeing dates, and a leak scanner that blocks any outbound payload containing identifiers.
- Built the agent loop, six tools and the guardrails: an appeal needs a drafted letter, high-dollar or low-confidence claims and write-offs need human approval, and any failure routes to human review.
- Added a tamper-evident, hash-chained audit log aligned with the HIPAA audit-control requirement.
- Built the n8n workflow and a 17-test suite, including tests proving no PHI reaches the LLM.

**Result (synthetic test file):** 9 claims and $11,055 in denials triaged in about a second into 6 work queues, with 3 appeal letters ready to sign. Correctable errors went to resubmission instead of appeal, and high-dollar items were flagged for approval.

---

## Talking points for the interview

Know these well enough to explain them without notes.

1. **Why tokenize instead of just trusting a BAA?** Minimum necessary. The model needs codes, amounts and timing, not identity. De-identifying cuts the risk if a prompt is logged anywhere. I'd still sign a BAA and use zero data retention.
2. **How does the model reason about timely filing without dates?** Dates become intervals, like "received 125 days after service". Appeal deadlines become "days remaining".
3. **What stops the model from hallucinating an appeal?** The tool layer enforces it. `route_claim` rejects APPEAL unless `draft_appeal` ran first. Appeal arguments must cite evidence that comes from tools (for example the auth number). High-dollar claims need approval.
4. **What happens if the LLM is down?** Every claim fails safe to HUMAN_REVIEW. The n8n node retries 3 times, then alerts Slack and leaves the file for the next run.
5. **Why is CO-16 not appealed?** CO-16 with MA130 means correct and resubmit (frequency code 7). Appealing it wastes time.
6. **What would you change for production?** Real 270/271 eligibility through the clearinghouse, a PM-system auth API, an encrypted output store (KMS), TLS, WORM audit storage, and a measured agreement rate against human billers before letting it auto-submit anything.
7. **Why an offline planner?** It keeps the tests deterministic, lets the pipeline run without an API key, and gives a baseline to compare the LLM against.
