"""Relay secure messaging server.

Usage:
    python server.py [--host 0.0.0.0] [--port 12000]
                     [--ws-port 12001] [--auth-timeout 10]
                     [--heartbeat-interval 15] [--heartbeat-timeout 10]
                     [--observe-port 12002] [--no-ws] [--insecure]

Provides a framed JSON protocol, authenticated identities, directed messages,
receipts, and replies shared by TCP and WebSocket listeners.
"""
import argparse
import math
from pathlib import Path
from queue import Empty, Queue
import threading

from relay.auth import Authenticator, JsonAuditLog, PasswordStore
from relay.faults import OneShotDeliveryFailure
from relay.heartbeat import (
    DEFAULT_INTERVAL,
    DEFAULT_PONG_DEADLINE,
    make_heartbeat_factory,
)
from relay.netaddr import (
    describe_binding,
    is_loopback_address,
    is_loopback_host,
)
from relay.observability import ObservabilityHub, ObservabilityServer
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp


WS_STARTUP_TIMEOUT = 5.0


def _positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if timeout <= 0 or not math.isfinite(timeout):
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return timeout


def _start_ws_listener(
    target,
    *,
    host: str,
    port: int,
    router: Router,
    ssl_context,
    origins: list[str | None],
    startup_timeout: float = WS_STARTUP_TIMEOUT,
    require_loopback: bool = False,
) -> threading.Thread:
    """Start WSS and return only after bind succeeds or fails."""
    ready = threading.Event()
    failures: Queue[BaseException] = Queue(maxsize=1)

    def run() -> None:
        try:
            target(
                host,
                port,
                router,
                ssl_context=ssl_context,
                origins=origins,
                ready=ready,
                require_loopback=require_loopback,
            )
        except BaseException as exc:
            failures.put(exc)
        else:
            if not ready.is_set():
                failures.put(RuntimeError(
                    "WebSocket listener exited before reporting readiness"
                ))
        finally:
            ready.set()

    thread = threading.Thread(target=run, daemon=True, name="relay-ws-listener")
    thread.start()
    if not ready.wait(startup_timeout):
        raise TimeoutError("WebSocket listener did not report readiness")
    try:
        failure = failures.get_nowait()
    except Empty:
        return thread
    raise failure


_INSECURE_REMOTE_WARNING = """
========================= INSECURE REMOTE MODE =========================
 TLS is DISABLED and this server is bound to a remote-reachable address.
 Binding: {binding}

 Every message body and every password will cross the network in
 plaintext, readable and modifiable by anything on the path.

 This is never appropriate outside an isolated lab network.
========================================================================
"""


def _audit_sink(path: Path, hub):
    """Write the JSONL audit record, then mirror a redacted event to the hub."""
    log = JsonAuditLog(path)

    def sink(event: str, username: str, peer: str | None) -> None:
        log(event, username, peer)
        if hub is not None:
            # Username only, never the password or the raw AUTH message.
            hub.publish(
                "auth", event,
                identity=username,
                severity="warning" if event != "auth_success" else "info",
            )

    return sink


def main() -> None:
    parser = argparse.ArgumentParser(description="Relay chat server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS; accepted only when every resolved bind address is "
             "loopback",
    )
    parser.add_argument(
        "--dangerously-allow-insecure-remote",
        action="store_true",
        help="permit plaintext on a remote-reachable address. Requires "
             "--insecure. Every message and password on this server will "
             "cross the network in the clear.",
    )
    parser.add_argument("--cert", default="certs/dev.crt")
    parser.add_argument("--key", default="certs/dev.key")
    parser.add_argument("--users", default="config/users.json")
    parser.add_argument("--audit-log", default="logs/security.jsonl")
    parser.add_argument(
        "--auth-timeout",
        type=_positive_timeout,
        default=10.0,
        help="seconds allowed to authenticate after connection acceptance",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=_positive_timeout,
        default=DEFAULT_INTERVAL,
        help="seconds between server PING probes on an authenticated session",
    )
    parser.add_argument(
        "--heartbeat-timeout",
        type=_positive_timeout,
        default=DEFAULT_PONG_DEADLINE,
        help="seconds a client has to answer a PING with a matching PONG",
    )
    parser.add_argument(
        "--enable-local-fault-injection",
        action="store_true",
        help="permit deterministic fault injection. Loopback binds only, and "
             "incompatible with --dangerously-allow-insecure-remote.",
    )
    parser.add_argument(
        "--fail-delivery-on",
        type=int,
        default=None,
        metavar="N",
        help="close the recipient immediately before the Nth valid DM "
             "delivery, once. Requires --enable-local-fault-injection.",
    )
    parser.add_argument(
        "--observe-port",
        type=int,
        default=None,
        help="serve the read-only dashboard on this loopback port "
             "(disabled by default; never binds a remote address - use an "
             "SSH local-forward to view it from another host)",
    )
    parser.add_argument("--ws-port", type=int, default=12001)
    parser.add_argument(
        "--ws-origin",
        action="append",
        default=[],
        help="allowed browser Origin; repeat for multiple web hosts",
    )
    parser.add_argument("--no-ws", action="store_true",
                        help="disable the WebSocket listener")
    args = parser.parse_args()

    insecure_remote_ok = args.dangerously_allow_insecure_remote
    if insecure_remote_ok and not args.insecure:
        parser.error(
            "--dangerously-allow-insecure-remote requires --insecure; it has "
            "no meaning for a TLS listener"
        )
    if args.insecure and not insecure_remote_ok:
        if not is_loopback_host(args.host, args.port):
            parser.error(
                "refusing plaintext on a non-loopback relay bind "
                f"({describe_binding(args.host, args.port)}). Bind 127.0.0.1, "
                "or pass --dangerously-allow-insecure-remote if you truly "
                "intend every message and password to cross the network in "
                "the clear."
            )
    if args.insecure and insecure_remote_ok:
        print(_INSECURE_REMOTE_WARNING.format(
            binding=describe_binding(args.host, args.port)
        ))
    elif args.insecure:
        # Requirement 6 is not conditional on --observe-port: a plaintext run
        # always says so on stdout, with no secrets in the message.
        print(f"! insecure mode: TLS disabled, loopback only "
              f"({describe_binding(args.host, args.port)})")

    faults_requested = (
        args.enable_local_fault_injection or args.fail_delivery_on is not None
    )
    if faults_requested:
        # Both flags, always. Either alone is a misconfiguration, not a default.
        if not args.enable_local_fault_injection:
            parser.error(
                "--fail-delivery-on requires --enable-local-fault-injection"
            )
        if args.fail_delivery_on is None:
            parser.error(
                "--enable-local-fault-injection requires --fail-delivery-on N"
            )
        if args.fail_delivery_on < 1:
            parser.error("--fail-delivery-on must be 1 or greater")
        if insecure_remote_ok:
            parser.error(
                "fault injection cannot be combined with "
                "--dangerously-allow-insecure-remote"
            )
        for label, host in (("relay", args.host),):
            if not is_loopback_host(host, args.port):
                parser.error(
                    "fault injection requires a loopback "
                    f"{label} bind, not {describe_binding(host, args.port)}"
                )

    try:
        store = PasswordStore.from_file(args.users)
    except ValueError as exc:
        parser.error(
            f"{exc}. Create an account with: "
            f"python tools/manage_users.py --file {args.users} add <username>"
        )
    hub = ObservabilityHub() if args.observe_port is not None else None
    authenticator = Authenticator(
        store,
        audit=_audit_sink(Path(args.audit_log), hub),
    )
    # Deliberately NOT armed yet: see the post-bind arming below.
    router = Router(
        ClientRegistry(),
        MessageStore(),
        authenticator,
        auth_timeout=args.auth_timeout,
        observability=hub,
        heartbeat_factory=make_heartbeat_factory(
            interval=args.heartbeat_interval,
            pong_deadline=args.heartbeat_timeout,
        ),
    )

    ssl_context = None
    if not args.insecure:
        if not Path(args.cert).is_file() or not Path(args.key).is_file():
            parser.error(
                "TLS certificate or key is missing. Run "
                "python certs/make_certs.py and retry, or use --insecure "
                "only for isolated development."
            )
        import ssl
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(args.cert, args.key)
    if not args.no_ws:
        from relay.ws import serve_ws
        origins = args.ws_origin or [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        ]
        try:
            _start_ws_listener(
                serve_ws,
                host=args.host,
                port=args.ws_port,
                router=router,
                ssl_context=ssl_context,
                origins=origins,
                # Faults force this too: requirement 3 says EVERY relay bind
                # must be loopback, and serve_ws binds before arm_faults runs,
                # so without this the WS listener is the unguarded half of the
                # TOCTOU arm_faults exists to close.
                require_loopback=(
                    (args.insecure and not insecure_remote_ok)
                    or faults_requested
                ),
            )
        except Exception as exc:
            parser.error(f"WebSocket listener failed to start: {exc}")
    observer = None
    if hub is not None:
        try:
            observer = ObservabilityServer(hub, args.observe_port)
        except (OSError, ValueError) as exc:
            parser.error(f"observability listener failed to start: {exc}")
        observer.start()
        hub.publish("server", "started", detail=f"observing on {observer.port}")
        if args.insecure:
            # Records that plaintext is in use and where, never a secret.
            hub.publish(
                "server", "insecure_mode",
                severity="error" if insecure_remote_ok else "warning",
                detail=(
                    "plaintext on a REMOTE-REACHABLE bind"
                    if insecure_remote_ok
                    else "plaintext on loopback only"
                ),
            )
        print(f"[observe] read-only dashboard on "
              f"http://127.0.0.1:{observer.port} (loopback only)")
    def arm_faults(bound_host: str) -> None:
        """Arm only once the *bound* address is confirmed loopback.

        Ordering is the whole point: parse -> pre-flight resolve -> bind ->
        getsockname() confirms loopback -> arm. Arming on the strength of the
        pre-flight alone would rebuild the DNS TOCTOU that Phase 8 closed, in
        the one feature that must never be reachable on a remote bind.
        """
        if not faults_requested:
            return
        if not is_loopback_address(bound_host):
            raise RuntimeError(
                "refusing to arm fault injection on non-loopback bind "
                f"{bound_host}"
            )
        router.faults = OneShotDeliveryFailure(args.fail_delivery_on)
        print(f"[faults] {router.faults.describe()} (loopback only)")
        if hub is not None:
            hub.publish(
                "fault", "armed",
                detail=router.faults.describe(),
                severity="warning",
            )

    try:
        serve_tcp(
            args.host, args.port, router,
            ssl_context=ssl_context,
            on_bound=arm_faults,
            # Re-checked against the address actually bound: DNS can move
            # between the argument check above and the bind below.
            require_loopback=args.insecure and not insecure_remote_ok,
        )
    finally:
        if observer is not None:
            observer.stop()


if __name__ == "__main__":
    main()
