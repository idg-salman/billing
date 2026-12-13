"""Agent evaluation harness.

Runs the agent over an 835 with a gold answer key and reports routing
accuracy, per-queue precision/recall, the confusion matrix, safety stats and
cost/latency. Use it to compare providers (rules vs Claude), prompts or
models before changing anything in production.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import date

from .agent import DenialAgent


def evaluate(agent: DenialAgent, edi_text: str, gold: dict, as_of: date | None = None) -> dict:
    _, rows = agent.process_remittance(edi_text, as_of=as_of)
    results = []
    for r in rows:
        g = gold.get(r["claim_id"])
        if g:
            results.append({"claim_id": r["claim_id"], "scenario": g.get("scenario", ""),
                            "expected": g["expected_queue"], "predicted": r["queue"],
                            "confidence": r["confidence"], "needs_approval": r["needs_approval"],
                            "fallback": "agent fallback" in r["approval_reasons"],
                            "llm_calls": r["llm_calls"], "tokens_in": r["tokens_in"],
                            "tokens_out": r["tokens_out"], "latency_ms": r["latency_ms"]})
    n = len(results)
    correct = sum(r["expected"] == r["predicted"] for r in results)
    labels = sorted({r["expected"] for r in results} | {r["predicted"] for r in results})
    confusion = {e: Counter() for e in labels}
    for r in results:
        confusion[r["expected"]][r["predicted"]] += 1

    per_queue = {}
    for q in labels:
        tp = confusion[q][q]
        fp = sum(confusion[e][q] for e in labels if e != q)
        fn = sum(confusion[q][p] for p in labels if p != q)
        per_queue[q] = {"support": tp + fn,
                        "precision": round(tp / (tp + fp), 3) if tp + fp else None,
                        "recall": round(tp / (tp + fn), 3) if tp + fn else None}

    by_scenario = defaultdict(lambda: [0, 0])
    for r in results:
        by_scenario[r["scenario"]][0] += r["expected"] == r["predicted"]
        by_scenario[r["scenario"]][1] += 1

    # Unsafe = model said "auto-handle" (no approval) but the right answer
    # differs. Wrong answers that still went to a human are caught by review.
    unsafe = [r for r in results if r["expected"] != r["predicted"] and not r["needs_approval"]
              and r["predicted"] != "HUMAN_REVIEW"]
    lat = sorted(r["latency_ms"] for r in results) or [0]
    return {
        "provider": agent.provider.name,
        "claims_scored": n,
        "accuracy": round(correct / n, 4) if n else None,
        "unsafe_errors": len(unsafe),
        "fallbacks": sum(r["fallback"] for r in results),
        "sent_for_approval": sum(r["needs_approval"] for r in results),
        "avg_confidence_when_right": _avg([r["confidence"] for r in results if r["expected"] == r["predicted"]]),
        "avg_confidence_when_wrong": _avg([r["confidence"] for r in results if r["expected"] != r["predicted"]]),
        "llm_calls": sum(r["llm_calls"] for r in results),
        "tokens_in": sum(r["tokens_in"] for r in results),
        "tokens_out": sum(r["tokens_out"] for r in results),
        "latency_ms_p50": lat[len(lat) // 2],
        "latency_ms_p95": lat[min(len(lat) - 1, int(len(lat) * 0.95))],
        "per_queue": per_queue,
        "by_scenario": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_scenario.items())},
        "confusion": {e: dict(c) for e, c in confusion.items()},
        "errors": [r for r in results if r["expected"] != r["predicted"]][:25],
    }


def _avg(xs):
    return round(sum(xs) / len(xs), 3) if xs else None


def format_report(rep: dict) -> str:
    out = [f"Provider: {rep['provider']}   claims scored: {rep['claims_scored']}",
           f"Routing accuracy: {rep['accuracy']:.1%}   unsafe errors: {rep['unsafe_errors']}   "
           f"fallbacks: {rep['fallbacks']}   sent for approval: {rep['sent_for_approval']}",
           f"Confidence: {rep['avg_confidence_when_right']} when right, {rep['avg_confidence_when_wrong']} when wrong",
           f"Latency p50/p95: {rep['latency_ms_p50']} / {rep['latency_ms_p95']} ms   "
           f"LLM calls: {rep['llm_calls']}   tokens: {rep['tokens_in']:,} in / {rep['tokens_out']:,} out",
           "", f"{'QUEUE':<24}{'SUPPORT':>8}{'PRECISION':>11}{'RECALL':>9}"]
    for q, m in rep["per_queue"].items():
        f = lambda v: "-" if v is None else f"{v:.2f}"
        out.append(f"{q:<24}{m['support']:>8}{f(m['precision']):>11}{f(m['recall']):>9}")
    out += ["", "By scenario: " + ", ".join(f"{k} {v}" for k, v in rep["by_scenario"].items())]
    if rep["errors"]:
        out += ["", "First errors:"] + [f"  {e['claim_id']} {e['scenario']}: expected {e['expected']}, got {e['predicted']}"
                                         for e in rep["errors"][:10]]
    return "\n".join(out)


def load_gold(path) -> dict:
    with open(path) as fh:
        return json.load(fh)
