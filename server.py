"""Relay secure messaging server.

Usage:
    python server.py [--host 0.0.0.0] [--port 12000]
                     [--ws-port 12001] [--no-ws] [--insecure]

Provides a framed JSON protocol, authenticated identities, directed messages,
receipts, and replies shared by TCP and WebSocket listeners.
"""
import argparse
from pathlib import Path
import threading

from relay.auth import Authenticator, JsonAuditLog, PasswordStore
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Relay chat server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS for isolated development only",
    )
    parser.add_argument("--cert", default="certs/dev.crt")
    parser.add_argument("--key", default="certs/dev.key")
    parser.add_argument("--users", default="config/users.json")
    parser.add_argument("--audit-log", default="logs/security.jsonl")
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

    try:
        store = PasswordStore.from_file(args.users)
    except ValueError as exc:
        parser.error(
            f"{exc}. Create an account with: "
            f"python tools/manage_users.py --file {args.users} add <username>"
        )
    authenticator = Authenticator(
        store, audit=JsonAuditLog(Path(args.audit_log))
    )
    router = Router(ClientRegistry(), MessageStore(), authenticator)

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
        threading.Thread(target=serve_ws,
                         args=(args.host, args.ws_port, router),
                         kwargs={
                             "ssl_context": ssl_context,
                             "origins": origins,
                         },
                         daemon=True).start()
    serve_tcp(args.host, args.port, router, ssl_context=ssl_context)


if __name__ == "__main__":
    main()
