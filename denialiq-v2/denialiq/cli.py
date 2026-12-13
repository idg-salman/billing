"""Command line entry point.

  python -m denialiq demo                      one-command demo: data + dashboard
  python -m denialiq process FILE              triage one 835 and store results
  python -m denialiq serve                     webhook + API + dashboard
  python -m denialiq watch                     process files dropped in out/inbox
  python -m denialiq generate --claims 300     synthetic 835 + answer key
  python -m denialiq eval FILE --gold G.json   measure agent accuracy
  python -m denialiq stats                     KPIs from the database
  python -m denialiq verify-audit              check the audit hash chain

All state lives under --out (default ./out): database, audit log, appeal
letters, generated data and the watch inbox.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import time
from datetime import date, timedelta
from pathlib import Path

from . import audit as audit_mod
from .agent import AgentConfig, DenialAgent
from .evaluate import evaluate, format_report, load_gold
from .generator import generate
from .llm import get_provider
from .server import App, app_from_env, serve, write_worklist
from .service import ingest
from .store import Store
from .tools import DataSources

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _data(out: Path) -> DataSources:
    gen = out / "generated" / "data"
    return DataSources(gen if gen.exists() else None)


def _agent(args, out: Path) -> DenialAgent:
    log = audit_mod.AuditLog(out / "audit.jsonl")
    cfg = AgentConfig(high_dollar_threshold=args.high_dollar)
    return DenialAgent(get_provider(args.provider), audit=log, config=cfg, data=_data(out))


def _as_of(args) -> date | None:
    return date.fromisoformat(args.as_of) if getattr(args, "as_of", None) else None


# ------------------------------------------------------------- commands
def cmd_process(args) -> int:
    out = Path(args.out)
    agent, store = _agent(args, out), Store(out / "denialiq.db")
    run = out / "runs" / Path(args.file).stem
    res = ingest(Path(args.file).read_text(), agent, store, source=f"cli:{Path(args.file).name}",
                 as_of=_as_of(args), appeals_dir=run / "appeals")
    if res["duplicate"]:
        print(f"Already processed (remittance #{res['remittance_id']}); nothing new to do.")
        return 0
    (run / "report.json").write_text(json.dumps(res, indent=2))
    print(f"\nDenialIQ  |  provider: {agent.provider.name}  |  payer: {res['payer']}")
    print(f"{res['claims_in_file']} claims, {res['denials_triaged']} denials triaged, "
          f"${res['total_denied']:,.2f} denied, {res['needs_human_approval']} need approval\n")
    print(f"{'CLAIM':<12}{'CARC':<8}{'DENIED':>11}  {'QUEUE':<24}{'PRI':<8}{'CONF':<6}APPROVAL")
    for d in res["decisions"]:
        print(f"{d['claim_ref']:<12}{d['primary_group'] + '-' + d['primary_carc']:<8}{d['denied_amount']:>11,.2f}  "
              f"{d['queue']:<24}{d['priority']:<8}{d['confidence']:<6}{'YES' if d['requires_human_approval'] else '-'}")
    print(f"\nStored in {out / 'denialiq.db'}  |  de-identified report: {run / 'report.json'}")
    return 0


def _server_app(args, out: Path) -> App:
    agent, store = _agent(args, out), Store(out / "denialiq.db")
    return app_from_env(agent, store, out / "runs")


def cmd_serve(args) -> int:
    app = _server_app(args, Path(args.out))
    srv = serve(app, host=args.host, port=args.port)
    print(f"DenialIQ v2 running\n  Dashboard: http://{args.host}:{args.port}/\n"
          f"  Webhook:   http://{args.host}:{args.port}/webhook/835\nPress Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_demo(args) -> int:
    """Seed a realistic dataset and launch the dashboard in one step."""
    out = Path(args.out)
    if out.exists() and not args.keep:
        shutil.rmtree(out)
    today = date.today()
    g = generate(args.claims, seed=3, payment_date=today - timedelta(days=165), out_dir=out / "generated")
    args.provider = args.provider or "rules"
    agent, store = _agent(args, out), Store(out / "denialiq.db")
    print("Seeding demo data...")
    for path in (SAMPLES / "sample_835.edi", SAMPLES / "sample_835_followup.edi", Path(g["edi"])):
        r = ingest(path.read_text(), agent, store, source=f"demo:{path.name}", appeals_dir=out / "runs" / path.stem / "appeals")
        print(f"  {path.name:<28} {r.get('denials_triaged', 0):>4} denials  ${r.get('total_denied', 0):>11,.2f}")
    s = store.summary()
    print(f"\n{s['decisions']} decisions, {s['pending_approval']} awaiting approval, "
          f"{len(s['deadlines_due'])} appeals due within 30 days, {s['repeat_denials']} repeat denials.")

    os.environ.setdefault("DENIALIQ_WEBHOOK_SECRET", secrets.token_hex(16))
    token = os.environ.setdefault("DENIALIQ_API_TOKEN", "demo-token-" + secrets.token_hex(4))
    if args.no_serve:
        return 0
    srv = serve(app_from_env(agent, store, out / "runs"), host=args.host, port=args.port)
    print(f"\nDashboard: http://{args.host}:{args.port}/")
    print(f"Sign in with any name and this API token:  {token}")
    print("Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_watch(args) -> int:
    """Poll an inbox folder: process each new 835, then move it to
    processed/ or failed/. A simple RPA-style drop-folder integration."""
    out = Path(args.out)
    inbox, done, failed = out / "inbox", out / "processed", out / "failed"
    for d in (inbox, done, failed):
        d.mkdir(parents=True, exist_ok=True)
    agent, store = _agent(args, out), Store(out / "denialiq.db")
    print(f"Watching {inbox} every {args.interval}s (Ctrl+C to stop)")
    try:
        while True:
            for f in sorted(inbox.iterdir()):
                if f.suffix.lower() not in (".835", ".edi", ".txt") or not f.is_file():
                    continue
                try:
                    r = ingest(f.read_text(), agent, store, source=f"watch:{f.name}",
                               appeals_dir=out / "runs" / f.stem / "appeals")
                    shutil.move(str(f), done / f.name)
                    print(f"  ✓ {f.name}: " + ("duplicate, skipped" if r["duplicate"] else
                                              f"{r['denials_triaged']} denials, ${r['total_denied']:,.2f}"))
                except Exception as exc:
                    shutil.move(str(f), failed / f.name)
                    agent._audit("watch.file_failed", source=f.name, error=type(exc).__name__)
                    print(f"  ✗ {f.name}: {type(exc).__name__}, moved to failed/")
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_generate(args) -> int:
    pay = date.fromisoformat(args.payment_date) if args.payment_date else date.today()
    g = generate(args.claims, seed=args.seed, payment_date=pay, out_dir=Path(args.out) / "generated")
    print(f"Generated {g['claims']} claims ({g['denials']} denials)\n  835:   {g['edi']}\n  gold:  {g['gold']}\n"
          f"  data:  {g['data_dir']} (eligibility/auth records, loaded automatically)")
    return 0


def cmd_eval(args) -> int:
    out = Path(args.out)
    agent = DenialAgent(get_provider(args.provider), config=AgentConfig(high_dollar_threshold=args.high_dollar),
                        data=_data(out))
    rep = evaluate(agent, Path(args.file).read_text(), load_gold(args.gold), as_of=_as_of(args))
    print(format_report(rep))
    if args.json:
        Path(args.json).write_text(json.dumps(rep, indent=2))
        print(f"\nFull results: {args.json}")
    return 0


def cmd_stats(args) -> int:
    s = Store(Path(args.out) / "denialiq.db").summary(_as_of(args))
    print(f"Remittances: {s['remittances']}   decisions: {s['decisions']}   total denied: ${s['total_denied']:,.2f}")
    print(f"Open: {s['open_items']} (${s['open_amount']:,.2f})   recoverable: ${s['recoverable_open_amount']:,.2f}   "
          f"awaiting approval: {s['pending_approval']}   repeat denials: {s['repeat_denials']}\n")
    for title, key in (("By queue", "by_queue"), ("By status", "by_status"), ("Top reasons", "by_carc")):
        print(title)
        for r in s[key]:
            print(f"  {r['key']:<24}{r['claims']:>5}  ${r['amount']:>12,.2f}")
    print("\nAppeals due within 30 days")
    for d in s["deadlines_due"][:10] or [{"claim_id": "none", "days_left": "", "denied_amount": 0}]:
        print(f"  {d['claim_id']:<14}{d['days_left']!s:>5} days  ${d['denied_amount']:,.2f}")
    return 0


def cmd_export(args) -> int:
    store = Store(Path(args.out) / "denialiq.db")
    rows = [store.get(r["id"]) for r in store.list(limit=100000)]
    path = Path(args.file)
    path.unlink(missing_ok=True)
    write_worklist(rows, path)
    print(f"Exported {len(rows)} rows to {path}")
    return 0


def cmd_verify(args) -> int:
    path = args.file or str(Path(args.out) / "audit.jsonl")
    ok, n, bad = audit_mod.verify(path)
    print(f"{'VALID' if ok else 'TAMPERED'}: {n} entries checked" + ("" if ok else f", first bad entry #{bad}"))
    return 0 if ok else 1


# ----------------------------------------------------------------- main
def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="denialiq", description="DenialIQ v2: AI claim denial triage agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, provider=True, server=False):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--out", default="out", help="workspace folder (default: out)")
        if provider:
            sp.add_argument("--provider", choices=["auto", "anthropic", "rules"], default="auto")
            sp.add_argument("--high-dollar", type=float, default=5000.0)
        if server:
            sp.add_argument("--host", default="127.0.0.1")
            sp.add_argument("--port", type=int, default=8835)
        sp.set_defaults(fn=fn)
        return sp

    sp = add("process", cmd_process, "Triage an 835 file and store the results")
    sp.add_argument("file")
    sp.add_argument("--as-of", help="treat this date as today (YYYY-MM-DD)")

    add("serve", cmd_serve, "Run webhook, API and dashboard", server=True)

    sp = add("demo", cmd_demo, "Seed demo data and open the dashboard", server=True)
    sp.set_defaults(provider="rules")
    sp.add_argument("--claims", type=int, default=120)
    sp.add_argument("--keep", action="store_true", help="keep existing data in --out")
    sp.add_argument("--no-serve", action="store_true", help="seed data only")

    sp = add("watch", cmd_watch, "Process 835 files dropped into OUT/inbox")
    sp.add_argument("--interval", type=int, default=10)
    sp.add_argument("--once", action="store_true", help="process the inbox once and exit")

    sp = add("generate", cmd_generate, "Generate a synthetic 835 with an answer key", provider=False)
    sp.add_argument("--claims", type=int, default=300)
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--payment-date")

    sp = add("eval", cmd_eval, "Measure agent accuracy against an answer key")
    sp.add_argument("file")
    sp.add_argument("--gold", required=True)
    sp.add_argument("--as-of")
    sp.add_argument("--json", help="also write full results to this JSON file")

    sp = add("stats", cmd_stats, "Show KPIs from the database", provider=False)
    sp.add_argument("--as-of")

    sp = add("export", cmd_export, "Export the worklist to CSV (contains PHI)", provider=False)
    sp.add_argument("file", nargs="?", default="worklist.csv")

    sp = add("verify-audit", cmd_verify, "Verify the audit log hash chain", provider=False)
    sp.add_argument("file", nargs="?")

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
