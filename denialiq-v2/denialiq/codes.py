"""Knowledge base of Claim Adjustment Reason Codes (CARC) and Remittance
Advice Remark Codes (RARC) commonly seen in denial work.

Descriptions are short operational summaries written for this project, not
the official X12 text. Production systems should load the full code lists
published by X12 / CMS and refresh them on each quarterly release.
"""
from __future__ import annotations

# category -> how the agent should think about it
CATEGORIES = {
    "authorization": "Prior authorization or precertification problem",
    "eligibility": "Patient coverage was not active or could not be matched",
    "coordination_of_benefits": "Another payer may be primary",
    "medical_necessity": "Payer does not consider the service medically necessary",
    "missing_info": "Claim is missing or has invalid data; fix and resubmit",
    "coding": "Procedure, diagnosis or modifier combination was rejected",
    "timely_filing": "Claim reached the payer after the filing limit",
    "duplicate": "Payer believes the claim was already submitted",
    "non_covered": "Service is not a covered benefit under the plan",
    "contractual": "Contractual adjustment, not a denial",
    "patient_cost_share": "Deductible, coinsurance or copay, not a denial",
}

NOT_DENIAL = {"contractual", "patient_cost_share"}

CARC = {
    "1":   ("Deductible amount", "patient_cost_share"),
    "2":   ("Coinsurance amount", "patient_cost_share"),
    "3":   ("Copayment amount", "patient_cost_share"),
    "4":   ("Procedure code inconsistent with the modifier, or modifier missing", "coding"),
    "11":  ("Diagnosis inconsistent with the procedure", "coding"),
    "15":  ("Authorization number missing, invalid or does not apply", "authorization"),
    "16":  ("Claim lacks information or has billing errors needed for adjudication", "missing_info"),
    "18":  ("Exact duplicate claim or service", "duplicate"),
    "22":  ("Care may be covered by another payer under coordination of benefits", "coordination_of_benefits"),
    "26":  ("Expenses incurred before coverage started", "eligibility"),
    "27":  ("Expenses incurred after coverage ended", "eligibility"),
    "29":  ("Time limit for filing has expired", "timely_filing"),
    "31":  ("Patient cannot be identified as our insured", "eligibility"),
    "45":  ("Charge exceeds fee schedule or contracted amount", "contractual"),
    "50":  ("Not deemed a medical necessity by the payer", "medical_necessity"),
    "55":  ("Procedure considered experimental or investigational", "medical_necessity"),
    "96":  ("Non-covered charge", "non_covered"),
    "97":  ("Benefit included in payment for another service already adjudicated", "coding"),
    "109": ("Claim not covered by this payer; send to the correct payer", "coordination_of_benefits"),
    "119": ("Benefit maximum for this period has been reached", "non_covered"),
    "167": ("Diagnosis is not covered", "coding"),
    "197": ("Precertification, authorization or notification absent", "authorization"),
    "198": ("Precertification or authorization exceeded", "authorization"),
    "204": ("Service not covered under the patient's current benefit plan", "non_covered"),
    "236": ("Procedure or modifier combination not compatible on same day (NCCI)", "coding"),
    "252": ("Additional documentation needed; send attachment", "missing_info"),
}

RARC = {
    "M127": "Missing patient medical record for this service",
    "MA130": "Claim has incomplete or invalid information; no appeal rights, correct and resubmit",
    "N130": "Consult plan benefit documents for coverage guidance",
    "N290": "Missing or invalid rendering provider identifier",
    "N386": "Decision based on a National Coverage Determination",
    "N54": "Claim information is inconsistent with pre-certified or authorized services",
    "M51": "Missing, incomplete or invalid procedure code",
    "N20": "Service not payable with other service rendered on the same date",
}

PLAYBOOK = {
    "authorization": "Check whether an authorization exists. If an approved auth covers the service, appeal with the auth number. If none exists, request a retro-authorization through human review.",
    "eligibility": "Re-verify eligibility. If another plan was active, bill that payer. If coverage was active, appeal as a payer error. Otherwise review with the patient.",
    "coordination_of_benefits": "Re-verify coverage and bill the primary payer.",
    "medical_necessity": "Appeal with clinical documentation: progress notes, treatment plan, and the payer's own medical policy criteria.",
    "missing_info": "Correct the claim using the remark codes and resubmit as a corrected claim (frequency code 7). Do not appeal.",
    "coding": "Send to coding review to check modifiers (for example 25, 59, XS) and diagnosis pointers before resubmitting.",
    "timely_filing": "Compare the original submission date with the payer's filing limit. Appeal with proof of timely filing if within the limit; otherwise route for write-off review.",
    "duplicate": "Confirm the original claim was paid, then close or route for write-off review.",
    "non_covered": "Check for a signed ABN or financial waiver, then move the balance to patient responsibility if allowed.",
}


def describe_carc(code: str) -> dict:
    desc, cat = CARC.get(code, ("Unknown code; consult the current X12 CARC list", "unknown"))
    return {
        "code": code,
        "description": desc,
        "category": cat,
        "category_meaning": CATEGORIES.get(cat, "Unknown"),
        "playbook": PLAYBOOK.get(cat, "Route to human review."),
        "is_denial": cat not in NOT_DENIAL,
    }


def describe_rarc(code: str) -> dict:
    return {"code": code, "description": RARC.get(code, "Unknown remark code")}


def is_denial_code(code: str) -> bool:
    cat = CARC.get(code, ("", "unknown"))[1]
    return cat not in NOT_DENIAL
