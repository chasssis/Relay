"""Measure Relay DM-to-DELIVERED outcome latency through real TCP/TLS.

Local reproducibility run:
    python tools/measure_latency.py --samples 100 --csv work/local.csv

Required multi-host style:
    python tools/measure_latency.py --host 192.168.1.50 --port 12000 \
        --sender alice --recipient bob --server-commit <full-hash> \
        --samples 100 --csv docs/remote-latency-results.csv
"""

from __future__ import annotations

import argparse
import csv
import getpass
import math
import os
import platform
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from relay.auth import Authenticator, PasswordStore  # noqa: E402
from relay.protocol import (  # noqa: E402
    FrameDecoder,
    encode_frame,
    make_auth_request,
    make_exit_request,
    make_pong_response,
)
from relay.netaddr import (  # noqa: E402
    describe_binding,
    is_loopback_address,
    is_loopback_host,
)
from relay.registry import ClientRegistry  # noqa: E402
from relay.router import Router  # noqa: E402
from relay.store import MessageStore  # noqa: E402
from relay.tcp import serve_tcp  # noqa: E402


class FramedSocket:
    """Small synchronous client used only by this benchmark."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.decoder = FrameDecoder()
        self.pending: deque[dict] = deque()

    def send(self, message: dict) -> None:
        self.sock.sendall(encode_frame(message))

    def _feed(self, data: bytes) -> None:
        """Buffer frames, answering heartbeats so a run is never evicted."""
        for message in self.decoder.feed(data):
            if message.get("type") == "PING":
                self.send(make_pong_response(message["ping_id"]))
                continue
            self.pending.append(message)

    def receive(self) -> dict:
        while not self.pending:
            data = self.sock.recv(4096)
            if not data:
                raise ConnectionError("server closed before expected message")
            self._feed(data)
        return self.pending.popleft()

    def receive_matching(
        self,
        message_type: str,
        key: str | None = None,
        value: str | None = None,
        **expected: str,
    ) -> dict:
        while True:
            for _ in range(len(self.pending)):
                message = self.pending.popleft()
                if (
                    message.get("type") == message_type
                    and (key is None or message.get(key) == value)
                    and all(message.get(field) == wanted
                            for field, wanted in expected.items())
                ):
                    return message
                self.pending.append(message)
            data = self.sock.recv(4096)
            if not data:
                raise ConnectionError("server closed before expected message")
            self._feed(data)


def connect(
    host: str,
    port: int,
    use_tls: bool,
    cafile: Path,
    *,
    require_loopback_peer: bool = False,
) -> FramedSocket:
    raw = socket.create_connection((host, port), timeout=5)
    # Same mirror as the terminal client: re-check the peer actually reached
    # and abort before the benchmark account's password is written.
    if require_loopback_peer:
        peer = raw.getpeername()[0]
        if not is_loopback_address(peer):
            raw.close()
            raise ConnectionError(
                f"refusing plaintext: {host} resolved to non-loopback peer {peer}"
            )
    if use_tls:
        context = ssl.create_default_context(cafile=str(cafile))
        raw = context.wrap_socket(raw, server_hostname=host)
    raw.settimeout(5)
    return FramedSocket(raw)


def authenticate(client: FramedSocket, username: str, password: str) -> str:
    client.send(make_auth_request(username, password))
    while True:
        message = client.receive()
        if message["type"] == "AUTH_SUCCESS":
            return message["id"]
        if (
            message.get("code") == "AUTH_FAILED"
            and message["type"] in ("ERROR", "AUTH_FAILED")
        ):
            raise PermissionError("benchmark account authentication failed")


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile, suitable for the benchmark summary."""
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def measured_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def worktree_state() -> str:
    try:
        output = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=normal"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return "dirty" if output.strip() else "clean"
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def password_from_env_or_prompt(variable: str | None, prompt: str) -> str:
    if variable is None:
        return getpass.getpass(prompt)
    password = os.environ.get(variable)
    if password is None:
        raise ValueError(f"environment variable {variable!r} is not set")
    return password


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Measure Relay send-to-DELIVERED outcome latency"
    )
    parser.add_argument(
        "--host",
        help="existing remote server; omit to start an in-process loopback server",
    )
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument("--sender")
    parser.add_argument("--recipient")
    parser.add_argument("--sender-password-env")
    parser.add_argument("--recipient-password-env")
    parser.add_argument(
        "--server-commit",
        help="full server commit hash; required for remote measurements",
    )
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="measure plaintext TCP for isolated comparison only",
    )
    parser.add_argument(
        "--dangerously-allow-insecure-remote",
        action="store_true",
        help="permit plaintext measurement against a remote host. Requires "
             "--insecure; the benchmark account password crosses the network "
             "in the clear.",
    )
    parser.add_argument("--cafile", type=Path, default=ROOT / "certs/dev.crt")
    parser.add_argument("--csv", type=Path)
    args = parser.parse_args()
    if args.samples < 1 or args.warmup < 0:
        parser.error("--samples must be positive and --warmup cannot be negative")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    remote = args.host is not None
    if remote and (not args.sender or not args.recipient):
        parser.error("--sender and --recipient are required with --host")
    if remote and not args.server_commit:
        parser.error("--server-commit is required for remote evidence")
    if args.dangerously_allow_insecure_remote and not args.insecure:
        parser.error(
            "--dangerously-allow-insecure-remote requires --insecure"
        )
    if remote and args.insecure and not args.dangerously_allow_insecure_remote:
        if not is_loopback_host(args.host, args.port):
            parser.error(
                "refusing to measure plaintext against a non-loopback host "
                f"({describe_binding(args.host, args.port)}). Drop --insecure, "
                "or pass --dangerously-allow-insecure-remote if you truly "
                "intend the benchmark password to cross the network in clear."
            )
    use_tls = not args.insecure
    if use_tls and not args.cafile.is_file():
        parser.error(f"trusted certificate not found: {args.cafile}")
    if (
        not remote
        and use_tls
        and not (ROOT / "certs/dev.key").is_file()
    ):
        parser.error("local TLS key is missing; run python certs/make_certs.py")

    local_password = "relay benchmark password"
    sender_username = args.sender or "latencysender"
    recipient_username = args.recipient or "latencyrecipient"
    try:
        sender_password = (
            password_from_env_or_prompt(
                args.sender_password_env, f"password for {sender_username}: "
            )
            if remote
            else local_password
        )
        recipient_password = (
            password_from_env_or_prompt(
                args.recipient_password_env,
                f"password for {recipient_username}: ",
            )
            if remote
            else local_password
        )
    except ValueError as exc:
        parser.error(str(exc))

    stop = threading.Event()
    server_thread: threading.Thread | None = None
    endpoint_host = args.host or "127.0.0.1"
    endpoint_port = args.port
    local_commit = measured_commit()
    if not remote:
        server_context = None
        if use_tls:
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(
                ROOT / "certs/dev.crt", ROOT / "certs/dev.key"
            )
        authenticator = Authenticator(PasswordStore.from_passwords({
            sender_username: local_password,
            recipient_username: local_password,
        }))
        router = Router(ClientRegistry(), MessageStore(), authenticator)
        ready = threading.Event()
        server_thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, router),
            kwargs={
                "ssl_context": server_context,
                "ready": ready,
                "stop": stop,
            },
            daemon=True,
        )
        server_thread.start()
        if not ready.wait(5):
            raise TimeoutError("benchmark server did not start")
        endpoint_port = ready.port

    sender = None
    recipient = None
    try:
        require_loopback_peer = (
            args.insecure and not args.dangerously_allow_insecure_remote
        )
        sender = connect(endpoint_host, endpoint_port, use_tls, args.cafile,
                         require_loopback_peer=require_loopback_peer)
        recipient = connect(endpoint_host, endpoint_port, use_tls, args.cafile,
                            require_loopback_peer=require_loopback_peer)
        sender_id = authenticate(sender, sender_username, sender_password)
        recipient_id = authenticate(
            recipient, recipient_username, recipient_password
        )
        sender_password = recipient_password = ""

        def sample_once(number: int) -> float:
            message_id = str(uuid.uuid4())
            message = {
                "type": "DM",
                "id": message_id,
                "to": recipient_id,
                "body": f"latency sample {number}",
                "reply_to": None,
            }
            started_ns = time.perf_counter_ns()
            sender.send(message)
            sender.receive_matching(
                "DM_OUTCOME",
                "msg_id",
                message_id,
                outcome="DELIVERED",
            )
            elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000
            recipient.receive_matching("DM", "id", message_id)
            return elapsed_ms

        for warmup in range(1, args.warmup + 1):
            sample_once(-warmup)
        results_ms = [
            sample_once(number) for number in range(1, args.samples + 1)
        ]

        timestamp = datetime.now(timezone.utc).isoformat()
        transport = "TCP+TLS" if use_tls else "TCP"
        client_commit = local_commit
        server_commit = args.server_commit or local_commit
        tree_state = worktree_state()
        python_version = platform.python_version()
        system = platform.platform()
        endpoint = f"{endpoint_host}:{endpoint_port}"
        scope = "remote" if remote else "loopback"
        if args.csv:
            args.csv.parent.mkdir(parents=True, exist_ok=True)
            with args.csv.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow((
                    "sample",
                    "latency_ms",
                    "transport",
                    "scope",
                    "endpoint",
                    "warmup_samples",
                    "measured_utc",
                    "server_commit",
                    "client_commit",
                    "client_worktree_state",
                    "python_version",
                    "client_platform",
                ))
                for number, latency in enumerate(results_ms, 1):
                    writer.writerow((
                        number,
                        f"{latency:.6f}",
                        transport,
                        scope,
                        endpoint,
                        args.warmup,
                        timestamp,
                        server_commit,
                        client_commit,
                        tree_state,
                        python_version,
                        system,
                    ))

        print(f"transport: {transport}")
        print(f"scope: {scope}")
        print(f"endpoint: {endpoint}")
        print(f"warmup_samples: {args.warmup}")
        print(f"samples: {len(results_ms)}")
        print(f"median_ms: {statistics.median(results_ms):.6f}")
        print(f"min_ms: {min(results_ms):.6f}")
        print(f"p95_ms: {percentile(results_ms, 0.95):.6f}")
        print(f"max_ms: {max(results_ms):.6f}")
        print(f"server_commit: {server_commit}")
        print(f"client_commit: {client_commit}")
        print(f"client_worktree_state: {tree_state}")
        print(f"python_version: {python_version}")
        print(f"client_platform: {system}")
        if args.csv:
            print(f"raw_csv: {args.csv}")
    finally:
        sender_password = recipient_password = ""
        for client in (sender, recipient):
            if client is None:
                continue
            try:
                client.send(make_exit_request())
            except OSError:
                pass
            client.sock.close()
        if server_thread is not None:
            stop.set()
            server_thread.join(5)
            if server_thread.is_alive():
                raise RuntimeError("benchmark server did not stop")


if __name__ == "__main__":
    main()
