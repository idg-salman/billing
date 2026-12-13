"""Webhook server (stdlib only).

POST /webhook/835      body: raw 835 text or {"edi": "..."}; header X-DenialIQ-Signature
GET  /health
GET  /audit/verify

Requests must be signed: X-DenialIQ-Signature: sha256=<hex HMAC of body>
using DENIALIQ_WEBHOOK_SECRET. Responses contain de-identified data only.
Appeal letters and the internal worklist are written to the secure output
directory on this host, never returned over HTTP.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import audit as audit_mod
from .agent import DenialAgent
from .x12_835 import X12ParseError

MAX_BODY = 5 * 1024 * 1024


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(body: bytes, header: str | None, secret: str) -> bool:
    if not header or not secret:
        return False
    return hmac.compare_digest(sign(body, secret), header.strip())


def write_worklist(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with open(path, "a", newline="") as fh:
        if not rows:
            return
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        if new:
            w.writeheader()
        w.writerows(rows)


def make_handler(agent: DenialAgent, secret: str, out_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DenialIQ/1.0"

        def log_message(self, fmt, *args):  # keep request bodies out of logs
            pass

        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload, indent=2).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self._json(200, {"status": "ok", "provider": agent.provider.name})
            if self.path == "/audit/verify":
                ok, n, bad = audit_mod.verify(agent.audit.path) if agent.audit and agent.audit.path.exists() else (True, 0, None)
                return self._json(200, {"chain_valid": ok, "entries": n, "first_bad_entry": bad})
            self._json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/webhook/835":
                return self._json(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._json(413, {"error": "body missing or too large"})
            body = self.rfile.read(length)
            if not verify_signature(body, self.headers.get("X-DenialIQ-Signature"), secret):
                if agent.audit:
                    agent.audit.log("security.bad_signature", actor="webhook", ip=self.client_address[0])
                return self._json(401, {"error": "invalid signature"})
            try:
                text = body.decode("utf-8")
                if text.lstrip().startswith("{"):
                    text = json.loads(text)["edi"]
                as_of = date.fromisoformat(self.headers["X-As-Of"]) if self.headers.get("X-As-Of") else None
                run = out_dir / datetime.now().strftime("run_%Y%m%d_%H%M%S_%f")
                report, worklist = agent.process_remittance(text, as_of=as_of, appeals_dir=run / "appeals")
                write_worklist(worklist, run / "worklist.csv")
                report["run_id"] = run.name
                return self._json(200, report)
            except (X12ParseError, KeyError, ValueError, UnicodeDecodeError) as exc:
                return self._json(400, {"error": f"could not process 835: {type(exc).__name__}"})
            except Exception:
                return self._json(500, {"error": "internal error"})

    return Handler


def serve(agent: DenialAgent, host: str = "127.0.0.1", port: int = 8835,
          out_dir: Path = Path("out")) -> ThreadingHTTPServer:
    secret = os.environ.get("DENIALIQ_WEBHOOK_SECRET", "")
    if not secret:
        raise SystemExit("Set DENIALIQ_WEBHOOK_SECRET before starting the server.")
    return ThreadingHTTPServer((host, port), make_handler(agent, secret, out_dir))
