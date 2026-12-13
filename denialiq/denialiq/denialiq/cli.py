"""Command line entry point.

  python -m denialiq process samples/sample_835.edi --out out --as-of 2026-12-01
  python -m denialiq serve --port 8835
  python -m denialiq verify-audit out/audit.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from . import audit as audit_mod
from .agent import AgentConfig, DenialAgent
from .llm import get_provider
from .server import serve, write_worklist


def _agent(args) -> DenialAgent:
    out = Path(args.out)
    log = audit_mod.AuditLog(out / "audit.jsonl")
    cfg = AgentConfig(high_dollar_threshold=args.high_dollar)
    return DenialAgent(get_provider(args.provider), audit=log, config=cfg)


def cmd_process(args) -> int:
    agent = _agent(args)
    out = Path(args.out)
    as_of = date.fromisoformat(args.as_of) if args.as_of else None
    report, worklist = agent.process_remittance(Path(args.file).read_text(), as_of=as_of,
                                                appeals_dir=out / "appeals")
    (out / "report.json").write_text(json.dumps(report, indent=2))
    wl = out / "worklist.csv"
    wl.unlink(missing_ok=True)
    write_worklist(worklist, wl)

    print(f"\nDenialIQ  |  provider: {agent.provider.name}  |  payer: {report['payer']}")
    print(f"{report['claims_in_file']} claims in file, {report['denials_triaged']} denials triaged, "
          f"{report['paid_claims_skipped']} paid claims skipped, ${report['total_denied']:,.2f} denied\n")
    print(f"{'CLAIM':<10}{'CARC':<7}{'DENIED':>11}  {'QUEUE':<22}{'PRI':<8}{'CONF':<6}APPROVAL")
    for d in report["decisions"]:
        print(f"{d['claim_ref']:<10}{d['primary_group'] + '-' + d['primary_carc']:<7}"
              f"{d['denied_amount']:>11,.2f}  {d['queue']:<22}{d['priority']:<8}{d['confidence']:<6}"
              f"{'YES' if d['requires_human_approval'] else '-'}")
    print(f"\nWrote {out/'report.json'} (de-identified), {wl} and {out/'appeals'}/ (secure zone), "
          f"{out/'audit.jsonl'}")
    return 0


def cmd_serve(args) -> int:
    srv = serve(_agent(args), host=args.host, port=args.port, out_dir=Path(args.out))
    print(f"DenialIQ webhook listening on http://{args.host}:{args.port}/webhook/835")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_verify(args) -> int:
    ok, n, bad = audit_mod.verify(args.file)
    print(f"{'VALID' if ok else 'TAMPERED'}: {n} entries checked" + ("" if ok else f", first bad entry #{bad}"))
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="denialiq", description="AI claim denial triage agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--provider", choices=["auto", "anthropic", "rules"], default="auto")
        sp.add_argument("--out", default="out")
        sp.add_argument("--high-dollar", type=float, default=5000.0)

    sp = sub.add_parser("process", help="Process an 835 file")
    sp.add_argument("file")
    sp.add_argument("--as-of", help="Treat this date as today (YYYY-MM-DD)")
    common(sp)
    sp.set_defaults(fn=cmd_process)

    sp = sub.add_parser("serve", help="Run the webhook server")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8835)
    common(sp)
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("verify-audit", help="Verify the audit log hash chain")
    sp.add_argument("file")
    sp.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
