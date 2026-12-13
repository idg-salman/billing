"""Synthetic 835 generator with gold labels.

Creates realistic test remittances at any size, plus the reference data the
tools need (eligibility and auth records) and an answer key of the correct
work queue for each claim. Used for load testing, demos and agent evaluation.
All names and identifiers are fictional.
"""
from __future__ import annotations

import json
import random
from datetime import date, timedelta
from pathlib import Path

FIRST = ["Amara", "Bennett", "Carmen", "Dmitri", "Elena", "Farid", "Grace", "Hiro", "Imani", "Jonah",
         "Keira", "Luis", "Maya", "Nikhil", "Olivia", "Priya", "Quinn", "Rosa", "Samir", "Tessa",
         "Uma", "Victor", "Wren", "Yusuf", "Zara"]
LAST = ["Abara", "Bellamy", "Castillo", "Dunmore", "Ekwueme", "Fairhurst", "Galloway", "Hartwell",
        "Ivers", "Jaramillo", "Kowalczyk", "Lindqvist", "Marlowe", "Nakamura", "Okonjo", "Pemberton",
        "Quintero", "Rasmussen", "Sorensen", "Thackeray", "Underhill", "Valdivia", "Whitlock", "Yamada"]

# name: (weight, expected_queue, builder kwargs)
SCENARIOS = {
    "auth_on_file":       (10, "APPEAL"),
    "auth_missing":       (6,  "HUMAN_REVIEW"),
    "med_necessity":      (12, "APPEAL"),
    "med_necessity_high": (3,  "APPEAL"),
    "cob_other_payer":    (8,  "BILL_OTHER_PAYER"),
    "elig_was_active":    (4,  "APPEAL"),
    "elig_no_coverage":   (5,  "ELIGIBILITY_REVIEW"),
    "missing_info":       (12, "CORRECT_AND_RESUBMIT"),
    "bundling":           (8,  "CODING_REVIEW"),
    "dx_mismatch":        (5,  "CODING_REVIEW"),
    "timely_late":        (4,  "WRITE_OFF_REVIEW"),
    "timely_ok":          (3,  "APPEAL"),
    "non_covered":        (5,  "PATIENT_RESPONSIBILITY"),
    "duplicate":          (4,  "WRITE_OFF_REVIEW"),
    "paid":               (15, None),
}

CPT = {"office": [("99213", 180), ("99214", 260), ("99215", 380), ("99203", 310)],
       "imaging": [("72148", 1850), ("70553", 1240), ("73721", 1450)],
       "therapy": [("97110", 160), ("97140", 150)],
       "surgery": [("29881", 6200), ("29880", 5600), ("63030", 9800)],
       "injection": [("20610", 180), ("20611", 240)]}


def _isa(sender: str, receiver: str, d: date, ctrl: int) -> str:
    return ("ISA*00*" + " " * 10 + "*00*" + " " * 10 + f"*ZZ*{sender:<15}*ZZ*{receiver:<15}*"
            f"{d:%y%m%d}*1200*^*00501*{ctrl:09d}*0*P*:~")


def generate(n_claims: int = 100, seed: int = 7, payment_date: date | None = None,
             payer: str = "SUNRISE HEALTH PLAN", out_dir: str | Path = "generated") -> dict:
    rng = random.Random(seed)
    payment_date = payment_date or date.today()
    out = Path(out_dir)
    (out / "data").mkdir(parents=True, exist_ok=True)

    names, weights = zip(*[(k, v[0]) for k, v in SCENARIOS.items()])
    eligibility, auth, gold = {}, {}, {}
    claim_segs, total_paid = [], 0.0

    for i in range(1, n_claims + 1):
        scen = rng.choices(names, weights)[0]
        cid = f"G{seed:02d}{i:05d}"
        member = f"SHP{rng.randint(100000, 999999)}"
        first, last = rng.choice(FIRST).upper(), rng.choice(LAST).upper()
        dos = payment_date - timedelta(days=rng.randint(20, 75))
        received = dos + timedelta(days=rng.randint(2, 12))
        status, paid, pt_resp = "4", 0.0, 0.0
        lines = []  # (svc composite, charge, paid, [CAS], [LQ])
        eligibility[member] = {"active_on_service_date": True, "plan": "SUNRISE GOLD HMO", "other_coverage": None}

        def one(kind, carc, remarks=(), mod=""):
            code, price = rng.choice(CPT[kind])
            comp = f"HC:{code}" + (f":{mod}" if mod else "")
            lines.append((comp, price, 0.0, [("CO", carc, price)], list(remarks)))
            return code, price

        if scen == "auth_on_file":
            code, _ = one("imaging", "197")
            auth[f"{member}|{code}"] = {"auth_number": f"AUTH-{rng.randint(10000, 99999)}", "status": "approved", "units_approved": 1}
        elif scen == "auth_missing":
            one("imaging", "197")
        elif scen == "med_necessity":
            one(rng.choice(["therapy", "imaging"]), "50", rng.choice([(), ("M127",), ("N386",)]))
        elif scen == "med_necessity_high":
            one("surgery", "50", ("M127",), "RT")
        elif scen == "cob_other_payer":
            one("office", rng.choice(["22", "27"]))
            eligibility[member] = {"active_on_service_date": False, "plan": "SUNRISE SILVER PPO",
                                   "other_coverage": rng.choice(["BLUE MERIDIAN PPO", "COASTAL CARE HMO", "MEDICARE PART B"])}
        elif scen == "elig_was_active":
            one("office", "27")
        elif scen == "elig_no_coverage":
            one("office", "31")
            eligibility[member] = {"active_on_service_date": False, "plan": None, "other_coverage": None}
        elif scen == "missing_info":
            one("office", "16", rng.choice([("MA130", "N290"), ("MA130", "M51"), ("MA130",)]))
        elif scen == "bundling":
            code, price = rng.choice(CPT["office"])
            lines.append((f"HC:{code}:25", price, price * 0.8, [("CO", "45", price * 0.2)], []))
            paid += price * 0.8
            one("injection", "97", ("N20",))
            status = "1"
        elif scen == "dx_mismatch":
            one(rng.choice(["imaging", "office"]), "11")
        elif scen == "timely_late":
            dos = payment_date - timedelta(days=rng.randint(200, 300))
            received = dos + timedelta(days=rng.randint(95, 160))
            one("office", "29")
        elif scen == "timely_ok":
            dos = payment_date - timedelta(days=rng.randint(100, 140))
            received = dos + timedelta(days=rng.randint(20, 80))
            one("office", "29")
        elif scen == "non_covered":
            one("office", rng.choice(["96", "204"]), ("N130",))
        elif scen == "duplicate":
            one("office", "18")
        else:  # paid
            code, price = rng.choice(CPT["office"])
            ded = round(rng.choice([0, 20, 40]), 2)
            allowed = round(price * 0.8, 2)
            p = allowed - ded
            lines.append((f"HC:{code}", price, p, [("CO", "45", price - allowed)] + ([("PR", "2", ded)] if ded else []), []))
            paid, pt_resp, status = p, ded, "1"

        charge = round(sum(l[1] for l in lines), 2)
        total_paid += paid
        segs = [f"CLP*{cid}*{status}*{charge:.2f}*{paid:.2f}*{pt_resp:.2f}*12*SHPX{seed:02d}{i:06d}*11*1",
                f"NM1*QC*1*{last}*{first}****MI*{member}",
                f"DTM*232*{dos:%Y%m%d}", f"DTM*050*{received:%Y%m%d}"]
        for comp, ch, pd, cas, lq in lines:
            segs.append(f"SVC*{comp}*{ch:.2f}*{pd:.2f}**1")
            segs.append(f"DTM*472*{dos:%Y%m%d}")
            for grp, code, amt in cas:
                segs.append(f"CAS*{grp}*{code}*{amt:.2f}")
            segs += [f"LQ*HE*{r}" for r in lq]
        claim_segs += segs
        if SCENARIOS[scen][1]:
            gold[cid] = {"expected_queue": SCENARIOS[scen][1], "scenario": scen}

    body = [f"ST*835*0001",
            f"BPR*I*{total_paid:.2f}*C*ACH*CCP*01*999999999*DA*123456*1512345678**01*999988880*DA*98765*{payment_date:%Y%m%d}",
            f"TRN*1*EFT{payment_date:%Y%m%d}{seed:02d}*1512345678", f"DTM*405*{payment_date:%Y%m%d}",
            f"N1*PR*{payer}", "REF*2U*SHP01", "N1*PE*BRIGHTWATER FAMILY CLINIC*XX*1234567893", "LX*1"] + claim_segs
    body.append(f"SE*{len(body) + 1}*0001")
    edi = "\n".join([_isa("SUNRISEHP", "BRIGHTWATER", payment_date, 900 + seed),
                     f"GS*HP*SUNRISEHP*BRIGHTWATER*{payment_date:%Y%m%d}*1200*{900 + seed}*X*005010X221A1~"]
                    + [s + "~" for s in body] + [f"GE*1*{900 + seed}~", f"IEA*1*{900 + seed:09d}~"])

    edi_path = out / f"remit_{seed:02d}_{n_claims}.835"
    edi_path.write_text(edi + "\n")
    (out / f"remit_{seed:02d}_{n_claims}.gold.json").write_text(json.dumps(gold, indent=1))
    for fname, data in (("eligibility_mock.json", eligibility), ("auth_mock.json", auth)):
        path = out / "data" / fname
        existing = json.loads(path.read_text()) if path.exists() else {}
        existing.update(data)
        path.write_text(json.dumps(existing, indent=1))
    return {"edi": str(edi_path), "gold": str(edi_path.with_suffix(".gold.json")), "data_dir": str(out / "data"),
            "claims": n_claims, "denials": len(gold)}
