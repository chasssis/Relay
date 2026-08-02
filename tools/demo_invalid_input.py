"""Demonstrate server-side invalid-input handling over a live TLS connection.

Three malformed probes, each on its own fresh throwaway connection:

1. a correctly framed body that is not JSON;
2. a JSON message with an unknown type;
3. an AUTH request carrying an unsupported protocol version.

Demo step 4 leaves no server-side rejection to watch from well-behaved
clients — the roster guard intercepts the one rejection a correct client
could still cause, and a correct client never sends malformed frames at
all — so this tool misbehaves on purpose. The server must
answer every probe with a correlated fatal ERROR — validated here against
the strict *server* schema, envelope included — and then close that one
connection. Probe N+1 connecting successfully is the live proof the server
survived probe N; no account is used and nothing is left behind.

Usage (loopback):
    python tools/demo_invalid_input.py
Two-host demonstration (from Host B against Host A):
    python tools/demo_invalid_input.py --host <A-IP>
"""

from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from relay.protocol import (  # noqa: E402
    FrameDecoder,
    ProtocolError,
    encode_frame,
    make_auth_request,
    validate_server_message,
)

CONNECT_TIMEOUT = 5.0


def frame_raw(body: bytes) -> bytes:
    """Deliberately hand-built frame: a valid length prefix, any body."""
    return struct.pack(">I", len(body)) + body


def wrong_version_auth() -> bytes:
    message = make_auth_request("probe", "probe-password", "invalid-input-3")
    message["protocol_version"] = 2
    return encode_frame(message)


PROBES = (
    ("not JSON", frame_raw(b"this is not json"), "PROTOCOL", None),
    ("unknown message type", encode_frame({"type": "FLOOD"}), "PROTOCOL", "FLOOD"),
    ("unsupported protocol version", wrong_version_auth(),
     "UNSUPPORTED_VERSION", "AUTH"),
)


def connect(host: str, port: int, cafile: str) -> ssl.SSLSocket:
    context = ssl.create_default_context(cafile=cafile)
    raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    try:
        wrapped = context.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise
    wrapped.settimeout(CONNECT_TIMEOUT)
    return wrapped


def read_one_message(sock: ssl.SSLSocket) -> dict:
    decoder = FrameDecoder()
    while True:
        data = sock.recv(4096)
        if not data:
            raise ConnectionError("server closed before replying")
        for message in decoder.feed(data):
            return message


def server_closed(sock: ssl.SSLSocket) -> bool:
    """True once the server ends the connection (EOF or reset), within the
    timeout. A timeout means the connection is still open — a failure."""
    try:
        while True:
            if not sock.recv(4096):
                return True
    except TimeoutError:
        return False
    except OSError:
        return True


def run_probe(number: int, label: str, payload: bytes, expected_code: str,
              expected_request_type: str | None,
              host: str, port: int, cafile: str) -> None:
    sock = connect(host, port, cafile)
    try:
        sock.sendall(payload)
        reply = validate_server_message(read_one_message(sock))
        if reply["type"] != "ERROR":
            raise AssertionError(f"expected ERROR, got {reply['type']}")
        if reply["code"] != expected_code:
            raise AssertionError(
                f"expected code {expected_code}, got {reply['code']}"
            )
        if not reply["fatal"]:
            raise AssertionError("expected a fatal error")
        if reply["request_type"] != expected_request_type:
            raise AssertionError(
                f"expected request_type {expected_request_type!r}, "
                f"got {reply['request_type']!r}"
            )
        if not server_closed(sock):
            raise AssertionError("server left the connection open")
    finally:
        sock.close()
    # repr keeps any unexpected control characters visible rather than live.
    print(f"probe {number}/3: {label}")
    print(f"    -> ERROR/{reply['code']} (fatal), "
          f"request_type={reply['request_type']!r}, "
          f"server_seq={reply['server_seq']}")
    print(f"    -> detail: {reply['detail']!r}")
    print("    -> server closed this connection only")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Send three malformed probes over TLS; the server must "
                    "answer each with a correlated fatal ERROR and stay up"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument("--cafile", default=str(ROOT / "certs/dev.crt"))
    args = parser.parse_args()

    print(f"target: {args.host}:{args.port} (TLS)")
    for number, (label, payload, code, request_type) in enumerate(PROBES, 1):
        try:
            run_probe(number, label, payload, code, request_type,
                      args.host, args.port, args.cafile)
        # ProtocolError covers a reply that fails the strict server schema
        # (or a malformed server frame): that is a probe failure, reported
        # on the same path as every other one.
        except (OSError, AssertionError, ConnectionError, ProtocolError) as exc:
            print(f"probe {number}/3 FAILED: {exc}")
            raise SystemExit(1)
    print("all 3 probes drew correlated fatal errors; "
          "every reply passed the strict server schema; "
          "the server survived every probe")


if __name__ == "__main__":
    main()
