"""Read-only, loopback-only observability: a bounded in-memory event hub.

Two rules govern this module, and both exist because the rest of Relay has
already been bitten by unbounded work happening under a lock:

1. **The publish path never performs I/O.** `publish()` builds a small dict,
   appends it to a bounded deque, bumps counters, and signals a condition. It
   never writes to a socket, a file, or a terminal, and it never waits on
   anything. Auth, the router, the transports, and the heartbeat all call it
   while doing latency-sensitive work; a dashboard viewer must never be able to
   slow them down. Reader threads block on their own connections only.
2. **Event fields are a hard allowlist.** Anything not named in
   ``EVENT_FIELDS`` is dropped before it is stored, so a caller cannot leak a
   password, a message body, a raw AUTH message, or an unbounded error string
   into the dashboard by passing it along, even by accident.
"""
from __future__ import annotations

import json
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from relay.netaddr import is_loopback_address, is_loopback_host
from relay.protocol import format_server_time

MAX_EVENTS = 200
MAX_SSE_VIEWERS = 5
MAX_EVENT_DETAIL = 120
MAX_EVENT_STRING = 64
SSE_POLL_SECONDS = 0.5
SSE_RETRY_MS = 2000

# Hard allowlist. Every stored event field must appear here; `publish()` drops
# anything else. Deliberately absent: password, body, reply_to, username before
# it is canonicalised, raw AUTH/DM payloads, and unbounded detail strings.
EVENT_FIELDS = frozenset({
    "event_seq",
    "time",
    "category",
    "name",
    "severity",
    "transport",
    "connection_id",
    "identity",
    "code",
    "detail",
    "msg_id",
    "outcome",
    "rtt_ms",
})
# Field names that must never be accepted even if the allowlist is widened by
# mistake. Belt and braces around the primary defence.
FORBIDDEN_FIELDS = frozenset({
    "password", "body", "reply_to", "payload", "raw", "message", "auth",
})

CATEGORIES = frozenset({
    "server", "connection", "auth", "dm", "heartbeat", "protocol", "fault",
})

# Every ``category.name`` pair the server can publish. This is the source of
# truth for the catalog in docs/security.md; parity is tested in both
# directions, and a scan plus behavioural tests pin the publish call sites to
# this set so a new event cannot ship undocumented. ``publish()`` does not
# reject unknown names — the publish path must never fail — so the enforcement
# lives in the tests.
EVENT_NAMES = frozenset({
    "server.started",
    "server.insecure_mode",
    "connection.accepted",
    "connection.disconnected",
    "auth.authenticated",
    "auth.failed",
    # The audit mirror republishes JSONL audit events under their audit names.
    "auth.auth_success",
    "auth.auth_failure",
    "auth.auth_lockout",
    "auth.auth_locked",
    "dm.accepted",
    "dm.delivered",
    "dm.read",
    "dm.failed",
    "protocol.error",
    "heartbeat.rtt",
    "heartbeat.timeout",
    "fault.armed",
    "fault.injected",
})
SEVERITIES = frozenset({"info", "warning", "error"})

_ASSET_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
}


def _bounded(value: object, limit: int) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    return text[:limit]


def is_loopback(host: str) -> bool:
    """Loopback check for a *bind* address, where resolution is correct.

    Delegates to ``relay.netaddr`` so this module does not carry a second,
    drifting definition of "loopback" for bind addresses.

    This is deliberately NOT used for the Host header — see
    ``host_header_is_loopback``. They look like the same question and are not.
    """
    return is_loopback_host(host)


def host_header_is_loopback(header: str | None) -> bool:
    """Accept only loopback values of the HTTP ``Host`` header, ignoring port.

    Binding to loopback does not by itself keep the dashboard local. A DNS
    rebinding page served from an attacker hostname that resolves to 127.0.0.1
    reaches this listener, and the browser then treats the request as
    *same-origin* — so the deliberately absent CORS header blocks nothing,
    because nothing is cross-origin. Checking the Host header is what actually
    holds the boundary.

    The comparison is port-agnostic on purpose. The documented remote workflow
    is an SSH local-forward such as ``-L 9999:127.0.0.1:12002``, after which the
    browser sends ``Host: 127.0.0.1:9999``. Pinning the bound port would refuse
    exactly the legitimate user this guard exists to protect.

    **This check must NOT resolve the name**, which is why it does not use
    ``is_loopback_host``. Resolving is right for a bind address, chosen by the
    operator; it is exactly wrong here, where the value is chosen by the
    attacker. Names such as ``localtest.me`` and ``127.0.0.1.nip.io`` resolve to
    127.0.0.1 by design, so a resolving check would wave through precisely the
    rebinding attack this guard exists to stop — and would additionally turn
    every request into an attacker-triggered DNS lookup performed inline.
    Only literal loopback addresses, plus the name ``localhost``, are accepted.
    """
    host = (header or "").strip().lower()
    if not host:
        return False
    if host.startswith("["):
        # Bracketed IPv6 literal, optionally followed by :port.
        end = host.find("]")
        if end == -1:
            return False
        host = host[1:end]
    elif host.count(":") == 1:
        # Exactly one colon means host:port; a bare IPv6 literal has several
        # and is not legal in a Host header unbracketed.
        host = host.split(":", 1)[0]
    # Tolerate the fully-qualified trailing dot, reject everything else.
    host = host.rstrip(".")
    return host == "localhost" or is_loopback_address(host)


class ObservabilityHub:
    """Bounded, sanitized, non-blocking event and counter store."""

    def __init__(
        self,
        *,
        max_events: int = MAX_EVENTS,
        clock=time.monotonic,
        now=lambda: datetime.now(timezone.utc),
    ) -> None:
        self._condition = threading.Condition(threading.Lock())
        self._events: deque[dict] = deque(maxlen=max_events)
        self._counters: Counter[str] = Counter()
        self._sessions: dict[str, dict] = {}
        self._event_seq = 0
        self._clock = clock
        self._now = now
        self._started = clock()
        self._started_utc = format_server_time(now())

    # -- publish path: no I/O, no waiting ---------------------------------

    def publish(self, category: str, name: str, **fields) -> dict:
        """Record one sanitized event. Never performs I/O and never blocks."""
        event = self._sanitize(category, name, fields)
        with self._condition:
            self._event_seq += 1
            event["event_seq"] = self._event_seq
            self._events.append(event)
            self._counters[f"{event['category']}.{event['name']}"] += 1
            if event.get("code"):
                self._counters[f"code.{event['code']}"] += 1
            if event.get("outcome"):
                self._counters[f"outcome.{event['outcome']}"] += 1
            self._condition.notify_all()
            return dict(event)

    def _sanitize(self, category: str, name: str, fields: dict) -> dict:
        event = {
            "time": format_server_time(self._now()),
            "category": category if category in CATEGORIES else "protocol",
            "name": _bounded(name, MAX_EVENT_STRING) or "unknown",
            "severity": "info",
        }
        for key, value in fields.items():
            # The allowlist is the defence; FORBIDDEN_FIELDS is a second latch
            # so widening the allowlist by mistake still cannot leak secrets.
            if key not in EVENT_FIELDS or key in FORBIDDEN_FIELDS:
                continue
            if key in ("event_seq", "time", "category", "name"):
                continue
            if key == "severity":
                event["severity"] = value if value in SEVERITIES else "info"
            elif key == "rtt_ms":
                event["rtt_ms"] = (
                    round(float(value), 3)
                    if isinstance(value, (int, float))
                    and not isinstance(value, bool)
                    else None
                )
            elif key == "detail":
                event["detail"] = _bounded(value, MAX_EVENT_DETAIL)
            else:
                event[key] = _bounded(value, MAX_EVENT_STRING)
        return event

    # -- session summaries -------------------------------------------------

    def session_opened(self, connection_id: str, transport: str) -> None:
        with self._condition:
            self._sessions[connection_id] = {
                "connection_id": _bounded(connection_id, MAX_EVENT_STRING),
                "transport": _bounded(transport, MAX_EVENT_STRING),
                "identity": None,
                "state": "unauthenticated",
                "opened": self._clock(),
                "last_activity": self._clock(),
                "rtt_ms": None,
                "last_sequence": 0,
            }
            self._condition.notify_all()

    def session_updated(self, connection_id: str, **fields) -> None:
        allowed = {"identity", "state", "rtt_ms", "last_sequence"}
        with self._condition:
            summary = self._sessions.get(connection_id)
            if summary is None:
                return
            for key, value in fields.items():
                if key not in allowed:
                    continue
                if key in ("rtt_ms", "last_sequence"):
                    summary[key] = value
                else:
                    summary[key] = _bounded(value, MAX_EVENT_STRING)
            summary["last_activity"] = self._clock()
            self._condition.notify_all()

    def session_closed(self, connection_id: str) -> bool:
        """Remove a summary; report whether this call was the one that did."""
        with self._condition:
            removed = self._sessions.pop(connection_id, None) is not None
            self._condition.notify_all()
            return removed

    # -- read path ---------------------------------------------------------

    def snapshot(self) -> dict:
        with self._condition:
            now = self._clock()
            sessions = [
                {
                    "connection_id": summary["connection_id"],
                    "transport": summary["transport"],
                    "identity": summary["identity"],
                    "state": summary["state"],
                    "age_seconds": round(now - summary["opened"], 3),
                    "idle_seconds": round(now - summary["last_activity"], 3),
                    "rtt_ms": summary["rtt_ms"],
                    "last_sequence": summary["last_sequence"],
                }
                for summary in self._sessions.values()
            ]
            counters = dict(self._counters)
            events = list(self._events)
            event_seq = self._event_seq
            uptime = now - self._started
        authenticated = sum(1 for s in sessions if s["state"] == "authenticated")
        return {
            "server_time": format_server_time(self._now()),
            "started_utc": self._started_utc,
            "uptime_seconds": round(uptime, 3),
            "event_seq": event_seq,
            "totals": {
                "active": len(sessions),
                "authenticated": authenticated,
                "unauthenticated": len(sessions) - authenticated,
                "tcp": sum(1 for s in sessions if s["transport"] == "tcp"),
                "ws": sum(1 for s in sessions if s["transport"] == "ws"),
            },
            "counters": counters,
            "sessions": sorted(sessions, key=lambda s: s["connection_id"]),
            "events": events,
        }

    def events_since(self, last_seq: int, timeout: float) -> list[dict]:
        """Block this reader only, returning events newer than ``last_seq``."""
        deadline = self._clock() + timeout
        with self._condition:
            while True:
                pending = [e for e in self._events if e["event_seq"] > last_seq]
                if pending:
                    return pending
                remaining = deadline - self._clock()
                if remaining <= 0:
                    return []
                self._condition.wait(remaining)

    @property
    def event_seq(self) -> int:
        with self._condition:
            return self._event_seq


class _Handler(BaseHTTPRequestHandler):
    server_version = "RelayObservability"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:   # noqa: D401 - silence stderr spam
        """The dashboard is not an access-logged service."""

    # Read-only by construction: only GET is implemented, so BaseHTTPRequest-
    # Handler answers every other verb with 501. No mutation, no fault arming.
    def do_GET(self) -> None:
        # Checked before dispatch so every route is covered — the live event
        # stream and the assets, not just the snapshot.
        if not host_header_is_loopback(self.headers.get("Host")):
            self._send_bytes(
                403, b"forbidden host", "text/plain; charset=utf-8"
            )
            return
        path = self.path.split("?", 1)[0]
        if path == "/api/snapshot":
            self._send_json(self.server.hub.snapshot())
        elif path == "/api/events":
            self._stream_events()
        elif path in ("/", "/observe.html"):
            self._send_asset("observe.html")
        elif path in ("/observe.js", "/observe.css"):
            self._send_asset(path.lstrip("/"))
        else:
            self._send_bytes(404, b"not found", "text/plain; charset=utf-8")

    def _headers(self, status: int, content_type: str, length: int | None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if length is not None:
            self.send_header("Content-Length", str(length))
        for header, value in SECURITY_HEADERS.items():
            self.send_header(header, value)
        self.end_headers()

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self._headers(status, content_type, len(body))
        self.wfile.write(body)

    def _send_json(self, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(200, body, "application/json; charset=utf-8")

    def _send_asset(self, name: str) -> None:
        asset = (self.server.web_root / name).resolve()
        if asset.parent != self.server.web_root or not asset.is_file():
            self._send_bytes(404, b"not found", "text/plain; charset=utf-8")
            return
        self._send_bytes(
            200, asset.read_bytes(), _ASSET_TYPES[asset.suffix]
        )

    def _stream_events(self) -> None:
        server = self.server
        if not server.acquire_viewer():
            self._send_bytes(
                503, b"too many observers", "text/plain; charset=utf-8"
            )
            return
        try:
            last_seq = self._requested_last_seq()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            for header, value in SECURITY_HEADERS.items():
                self.send_header(header, value)
            self.end_headers()
            self.wfile.write(f"retry: {SSE_RETRY_MS}\n\n".encode("utf-8"))
            self.wfile.flush()
            while not server.stopping.is_set():
                events = server.hub.events_since(last_seq, SSE_POLL_SECONDS)
                if not events:
                    # Comment frame: keeps proxies and the browser from timing
                    # the idle stream out.
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                for event in events:
                    last_seq = event["event_seq"]
                    payload = json.dumps(event, separators=(",", ":"))
                    self.wfile.write(
                        f"id: {last_seq}\ndata: {payload}\n\n".encode("utf-8")
                    )
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            server.release_viewer()

    def _requested_last_seq(self) -> int:
        header = self.headers.get("Last-Event-ID")
        if header is None and "lastEventId=" in self.path:
            header = self.path.split("lastEventId=", 1)[1].split("&", 1)[0]
        try:
            return max(0, int(header))
        except (TypeError, ValueError):
            return 0


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class ObservabilityServer:
    """Loopback-only, GET-only HTTP/SSE front end for one hub."""

    def __init__(
        self,
        hub: ObservabilityHub,
        port: int,
        *,
        host: str = "127.0.0.1",
        max_viewers: int = MAX_SSE_VIEWERS,
        web_root: Path | None = None,
    ) -> None:
        if not is_loopback(host):
            # There is deliberately no remote-bind option: the dashboard has no
            # authentication, so remote viewing goes through an SSH forward.
            raise ValueError(
                f"observability must bind a loopback address, not {host!r}"
            )
        self._httpd = _Server((host, port), _Handler)
        self._httpd.hub = hub
        self._httpd.web_root = (
            web_root or Path(__file__).resolve().parent.parent / "web"
        ).resolve()
        self._httpd.stopping = threading.Event()
        self._httpd.viewer_lock = threading.Lock()
        self._httpd.viewers = 0
        self._httpd.max_viewers = max_viewers
        self._httpd.acquire_viewer = self._acquire_viewer
        self._httpd.release_viewer = self._release_viewer
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._httpd.socket.getsockname()[1]

    def _acquire_viewer(self) -> bool:
        with self._httpd.viewer_lock:
            if self._httpd.viewers >= self._httpd.max_viewers:
                return False
            self._httpd.viewers += 1
            return True

    def _release_viewer(self) -> None:
        with self._httpd.viewer_lock:
            self._httpd.viewers = max(0, self._httpd.viewers - 1)

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="relay-observability",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._httpd.stopping.set()
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(5)
