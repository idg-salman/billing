"""HTTP server (stdlib only): webhook intake, REST API and staff dashboard.

Machine-to-machine
  POST /webhook/835                 HMAC-signed 835 (X-DenialIQ-Signature)
  GET  /health

Staff API (Authorization: Bearer <DENIALIQ_API_TOKEN>, X-User: <name>)
  GET  /api/summary                 KPIs, queues, deadlines, agent usage
  GET  /api/decisions?status=&queue=
  GET  /api/decisions/<id>          full record incl. appeal letter (PHI view is audit-logged)
  POST /api/decisions/<id>/<action> approve | reject | submit | resolve  {"note": "..."}
  GET  /api/audit/verify

Dashboard
  GET  /                            single-page dashboard (calls the API above)

The webhook response is de-identified. The staff API returns identifiers
because staff need them to work claims; every such access is audit-logged.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import audit as audit_mod
from .agent import DenialAgent
from .service import ingest
from .store import Store, TransitionError
from .x12_835 import X12ParseError

MAX_BODY = 5 * 1024 * 1024
STATIC = Path(__file__).parent / "static"


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(body: bytes, header: str | None, secret: str) -> bool:
    if not header or not secret:
        return False
    return hmac.compare_digest(sign(body, secret), header.strip())


def write_worklist(rows: list[dict], path: Path) -> None:
    """Write the staff worklist CSV (secure zone)."""
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    skip = {"appeal_letter", "tools_used", "llm_calls", "tokens_in", "tokens_out", "latency_ms", "provider"}
    flat = []
    for r in rows:
        flat.append({k: (" | ".join(v) if isinstance(v, list) else v) for k, v in r.items() if k not in skip})
    new = not path.exists()
    with open(path, "a", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(flat[0]))
        if new:
            w.writeheader()
        w.writerows(flat)


@dataclass
class App:
    agent: DenialAgent
    store: Store
    webhook_secret: str
    api_token: str
    out_dir: Path

    def audit(self, event, **fields):
        if self.agent.audit:
            self.agent.audit.log(event, **fields)


ACTION_RE = re.compile(r"^/api/decisions/(\d+)(?:/(approve|reject|submit|resolve))?$")


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DenialIQ/2.0"

        def log_message(self, fmt, *args):  # keep bodies and PHI out of stdout logs
            pass

        # ---------------------------------------------------------- utils
        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, payload) -> None:
            self._send(code, json.dumps(payload, indent=2, default=str).encode(), "application/json")

        def _body(self) -> bytes | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > MAX_BODY:
                return None
            return self.rfile.read(length) if length else b""

        def _user(self) -> str | None:
            """Return the staff user name if the bearer token is valid."""
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if not app.api_token or not hmac.compare_digest(token.encode(), app.api_token.encode()):
                app.audit("security.api_auth_failed", actor="api", ip=self.client_address[0])
                self._json(401, {"error": "invalid or missing API token"})
                return None
            return (self.headers.get("X-User") or "unknown").strip()[:80] or "unknown"

        # ----------------------------------------------------------- GET
        def do_GET(self):
            url = urlparse(self.path)
            path = url.path
            if path in ("/", "/dashboard"):
                return self._send(200, (STATIC / "dashboard.html").read_bytes(), "text/html; charset=utf-8")
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if path == "/health":
                return self._json(200, {"status": "ok", "provider": app.agent.provider.name, "version": "2.0"})
            if not path.startswith("/api/"):
                return self._json(404, {"error": "not found"})
            user = self._user()
            if user is None:
                return
            if path == "/api/summary":
                qs = parse_qs(url.query)
                as_of = date.fromisoformat(qs["as_of"][0]) if "as_of" in qs else None
                return self._json(200, app.store.summary(as_of))
            if path == "/api/decisions":
                qs = parse_qs(url.query)
                rows = app.store.list(status=qs.get("status", [None])[0], queue=qs.get("queue", [None])[0])
                app.audit("phi.list_viewed", actor=user, rows=len(rows))
                return self._json(200, rows)
            if path == "/api/audit/verify":
                p = app.agent.audit.path if app.agent.audit else None
                ok, n, bad = audit_mod.verify(p) if p and p.exists() else (True, 0, None)
                return self._json(200, {"chain_valid": ok, "entries": n, "first_bad_entry": bad})
            m = ACTION_RE.match(path)
            if m and not m.group(2):
                rec = app.store.get(int(m.group(1)))
                if not rec:
                    return self._json(404, {"error": "decision not found"})
                app.audit("phi.record_viewed", actor=user, decision_id=rec["id"])
                return self._json(200, rec)
            self._json(404, {"error": "not found"})

        # ---------------------------------------------------------- POST
        def do_POST(self):
            path = urlparse(self.path).path
            body = self._body()
            if body is None:
                return self._json(413, {"error": "body too large"})

            if path == "/webhook/835":
                if not body:
                    return self._json(400, {"error": "empty body"})
                if not verify_signature(body, self.headers.get("X-DenialIQ-Signature"), app.webhook_secret):
                    app.audit("security.bad_signature", actor="webhook", ip=self.client_address[0])
                    return self._json(401, {"error": "invalid signature"})
                try:
                    text = body.decode("utf-8")
                    if text.lstrip().startswith("{"):
                        text = json.loads(text)["edi"]
                    as_of = date.fromisoformat(self.headers["X-As-Of"]) if self.headers.get("X-As-Of") else None
                    run = app.out_dir / datetime.now().strftime("run_%Y%m%d_%H%M%S_%f")
                    result = ingest(text, app.agent, app.store, source="webhook", as_of=as_of,
                                    appeals_dir=run / "appeals")
                    return self._json(200, result)
                except (X12ParseError, KeyError, ValueError, UnicodeDecodeError) as exc:
                    return self._json(400, {"error": f"could not process 835: {type(exc).__name__}"})
                except Exception:
                    return self._json(500, {"error": "internal error"})

            m = ACTION_RE.match(path)
            if m and m.group(2):
                user = self._user()
                if user is None:
                    return
                try:
                    note = json.loads(body or b"{}").get("note", "")
                    rec = app.store.transition(int(m.group(1)), m.group(2), user, str(note))
                except KeyError:
                    return self._json(404, {"error": "decision not found"})
                except (TransitionError, ValueError) as exc:
                    return self._json(409, {"error": str(exc)})
                app.audit(f"decision.{m.group(2)}", actor=user, decision_id=rec["id"], status=rec["status"])
                return self._json(200, {"id": rec["id"], "status": rec["status"]})
            self._json(404, {"error": "not found"})

    return Handler


def serve(app: App, host: str = "127.0.0.1", port: int = 8835) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(app))


def app_from_env(agent: DenialAgent, store: Store, out_dir: Path) -> App:
    secret = os.environ.get("DENIALIQ_WEBHOOK_SECRET", "")
    token = os.environ.get("DENIALIQ_API_TOKEN", "")
    if not secret or not token:
        raise SystemExit("Set DENIALIQ_WEBHOOK_SECRET and DENIALIQ_API_TOKEN before starting the server.")
    if len(token) < 12:
        raise SystemExit("DENIALIQ_API_TOKEN must be at least 12 characters.")
    return App(agent=agent, store=store, webhook_secret=secret, api_token=token, out_dir=out_dir)
