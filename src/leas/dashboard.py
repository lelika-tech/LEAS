"""Read-only local dashboard: the HTML report rebuilt from current files and state on each request.

The server binds to loopback only, requires an unguessable per-run path token, rejects foreign
Host headers (DNS rebinding) and offers no state-changing operations: approvals, registrations
and risk acceptance stay with the terminal commands that require a human.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import socket
from urllib.parse import urlsplit

from . import engine, service
from .models import LeasError, SCHEMA_VERSION
from .report import content_security_policy, render_html

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class Dashboard(http.server.HTTPServer):
    # One request at a time: each one takes a full snapshot of the target.
    # No address reuse: on Windows it lets another local socket bind the same port and receive
    # the browser's tokenized requests, so the port is also claimed exclusively there.
    allow_reuse_address = False

    def __init__(self, target: service.Target, port: int = 0):
        self.target = target
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), _Handler)

    def server_bind(self) -> None:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/{self.token}/"


class _Handler(http.server.BaseHTTPRequestHandler):
    server: Dashboard
    server_version = "LEAS"
    sys_version = ""
    # A stalled client must not hold the single-threaded server.
    timeout = 15

    def log_message(self, format: str, *args: object) -> None:
        # Request lines contain the access token; nothing is logged.
        return

    def _send(self, code: int, content_type: str, payload: bytes, *, body: bool = True) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy", content_security_policy() + "; frame-ancestors 'none'")
        for name, value in _HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def _text(self, code: int, message: str, *, body: bool = True) -> None:
        self._send(code, "text/plain; charset=utf-8", (message + "\n").encode("utf-8"), body=body)

    def _authorized(self, *, body: bool) -> str | None:
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            self._text(421, "Use the 127.0.0.1 address that LEAS printed.", body=body)
            return None
        path = urlsplit(self.path).path
        token, separator, rest = path.removeprefix("/").partition("/")
        if not separator or not hmac.compare_digest(token.encode(), self.server.token.encode()):
            self._text(404, "Not found.", body=body)
            return None
        return rest

    def _serve(self, *, body: bool) -> None:
        resource = self._authorized(body=body)
        if resource is None:
            return
        if resource not in ("", "report.json"):
            self._text(404, "Not found.", body=body)
            return
        try:
            view = service.read_view(self.server.target, all_findings=True)
            report = engine.build_report(view.assessment, list(view.records))
            if resource == "report.json":
                self._send(200, "application/json", report.model_dump_json().encode("utf-8"), body=body)
            else:
                page = render_html(
                    report, live=self.server.url, leas_version=service.leas_version(), summaries=view.summaries,
                )
                self._send(200, "text/html; charset=utf-8", page.encode("utf-8"), body=body)
        except LeasError as error:
            # LEAS error messages are fixed text; they never contain target content.
            self._text(503, f"LEAS could not build the view: {error}", body=body)
        except Exception:
            self._text(500, "An unexpected internal error occurred; no decision was made.", body=body)

    def do_GET(self) -> None:
        self._serve(body=True)

    def do_HEAD(self) -> None:
        self._serve(body=False)

    def _read_only(self) -> None:
        self._text(405, "The dashboard is read-only; use the leas command line to change state.")

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _read_only


def banner(server: Dashboard) -> str:
    return json.dumps({"schema_version": SCHEMA_VERSION, "url": server.url, "read_only": True})
