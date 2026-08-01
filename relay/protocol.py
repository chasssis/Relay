"""Relay v3 wire framing, validation, correlation, and message factories."""
from __future__ import annotations

import json
import re
import secrets
import struct
import uuid
from datetime import datetime, timezone
from typing import Callable

MAX_FRAME = 65536
PROTOCOL_VERSION = 3
MAX_CORRELATION_ID = 128
MAX_DETAIL = 512
MAX_CLIENTS = 1000
PING_ID_BYTES = 16
_HEADER = struct.Struct(">I")

CODE_AUTH_FAILED = "AUTH_FAILED"
CODE_UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
CODE_AUTH_TIMEOUT = "AUTH_TIMEOUT"
CODE_AUTH_REQUIRED = "AUTH_REQUIRED"
CODE_SERVER_FULL = "SERVER_FULL"
CODE_PROTOCOL = "PROTOCOL"
CODE_HEARTBEAT_TIMEOUT = "HEARTBEAT_TIMEOUT"
CODE_DUPLICATE_MESSAGE_ID = "DUPLICATE_MESSAGE_ID"
CODE_INVALID_REPLY = "INVALID_REPLY"
CODE_UNKNOWN_RECIPIENT = "UNKNOWN_RECIPIENT"
CODE_DELIVERY_FAILED = "DELIVERY_FAILED"

WIRE_ERROR_CODES = frozenset({
    CODE_AUTH_FAILED,
    CODE_UNSUPPORTED_VERSION,
    CODE_AUTH_TIMEOUT,
    CODE_AUTH_REQUIRED,
    CODE_SERVER_FULL,
    CODE_PROTOCOL,
    CODE_HEARTBEAT_TIMEOUT,
    CODE_DUPLICATE_MESSAGE_ID,
    CODE_INVALID_REPLY,
    CODE_UNKNOWN_RECIPIENT,
    CODE_DELIVERY_FAILED,
})
DM_OUTCOMES = frozenset({"ACCEPTED", "DELIVERED", "READ", "FAILED"})
DM_FAILURE_CODES = frozenset({
    CODE_SERVER_FULL,
    CODE_DUPLICATE_MESSAGE_ID,
    CODE_INVALID_REPLY,
    CODE_UNKNOWN_RECIPIENT,
    CODE_DELIVERY_FAILED,
})
RETRYABLE_DM_FAILURE_CODES = frozenset({
    CODE_SERVER_FULL,
    CODE_DELIVERY_FAILED,
})

_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)


class ProtocolError(Exception):
    """Malformed, oversize, directionally invalid, or non-JSON message."""


class UnsupportedVersionError(ProtocolError):
    """The client requested a protocol version this server cannot speak."""


def encode_frame(msg: dict) -> bytes:
    """Serialize a message dict to ``<length><json-bytes>``."""
    body = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ProtocolError(f"frame too large: {len(body)} > {MAX_FRAME}")
    return _HEADER.pack(len(body)) + body


class FrameDecoder:
    """Stateful decoder for arbitrarily split or coalesced TCP frames."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[dict]:
        self._buf.extend(data)
        messages = []
        while True:
            if len(self._buf) < _HEADER.size:
                break
            (length,) = _HEADER.unpack(bytes(self._buf[:_HEADER.size]))
            if length > MAX_FRAME:
                raise ProtocolError(f"declared frame {length} > {MAX_FRAME}")
            if len(self._buf) < _HEADER.size + length:
                break
            body = bytes(self._buf[_HEADER.size:_HEADER.size + length])
            del self._buf[:_HEADER.size + length]
            try:
                messages.append(json.loads(body.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                raise ProtocolError(f"bad frame body: {exc}") from exc
        return messages


# Fields are exact: unknown fields and bool-as-int are rejected.
_CLIENT_SCHEMAS = {
    "AUTH": {
        "protocol_version": (int,),
        "request_id": (str,),
        "username": (str,),
        "password": (str,),
    },
    "DM": {
        "id": (str,),
        "to": (str,),
        "body": (str,),
        "reply_to": (str, type(None)),
    },
    "ACK_READ": {"request_id": (str,), "msg_id": (str,)},
    "PONG": {"ping_id": (str,)},
    "EXIT": {"request_id": (str,)},
}
_SERVER_SCHEMAS = {
    "AUTH_SUCCESS": {"id": (str,)},
    # Retained during Phase 1 migration; v3 general failures use ERROR.
    "AUTH_FAILED": {"code": (str,), "detail": (str,)},
    "CLIENT_LIST": {"clients": (list,), "roster_version": (int,)},
    "DM": {
        "id": (str,),
        "from": (str,),
        "to": (str,),
        "body": (str,),
        "reply_to": (str, type(None)),
    },
    "DM_OUTCOME": {
        "msg_id": (str,),
        "outcome": (str,),
        "code": (str, type(None)),
        "detail": (str, type(None)),
        "retryable": (bool,),
    },
    "ERROR": {
        "code": (str,),
        "detail": (str,),
        "request_type": (str, type(None)),
        "request_id": (str, type(None)),
        "fatal": (bool,),
    },
    "PING": {"ping_id": (str,)},
}
CLIENT_TYPES = frozenset(_CLIENT_SCHEMAS)
SERVER_TYPES = frozenset(_SERVER_SCHEMAS)
TYPES = CLIENT_TYPES | SERVER_TYPES
_SERVER_ENVELOPE = {
    "server_time": (str,),
    "server_seq": (int,),
}


def _require_object(message: object) -> dict:
    if not isinstance(message, dict):
        raise ProtocolError("message must be a JSON object")
    return message


def _validate_schema(message: object, schemas: dict, direction: str) -> dict:
    msg = _require_object(message)
    message_type = msg.get("type")
    if type(message_type) is not str:
        raise ProtocolError(f"{direction} message type must be a string")
    if message_type not in schemas:
        raise ProtocolError(
            f"unknown {direction} message type: {message_type!r}"
        )
    schema = schemas[message_type]
    if direction == "server":
        schema = {**schema, **_SERVER_ENVELOPE}
    for field, allowed_types in schema.items():
        if field not in msg:
            raise ProtocolError(f"{message_type} missing field {field!r}")
        if type(msg[field]) not in allowed_types:
            raise ProtocolError(f"{message_type}.{field} has wrong type")
    allowed = set(schema) | {"type"}
    extras = set(msg) - allowed
    if extras:
        raise ProtocolError(
            f"{message_type} has unexpected fields: {sorted(extras)}"
        )
    return msg


def _bounded_string(
    message_type: str,
    field: str,
    value: str,
    maximum: int,
    *,
    allow_empty: bool = False,
) -> None:
    minimum = 0 if allow_empty else 1
    if not minimum <= len(value) <= maximum:
        raise ProtocolError(f"{message_type}.{field} has invalid length")


def _validate_correlation(message_type: str, field: str, value: str) -> None:
    _bounded_string(message_type, field, value, MAX_CORRELATION_ID)


def validate_protocol_version(value: object) -> int:
    """Return the supported version or raise without reflecting client data."""
    if type(value) is not int:
        raise ProtocolError("AUTH.protocol_version has wrong type")
    if value != PROTOCOL_VERSION:
        raise UnsupportedVersionError("unsupported protocol version")
    return value


def format_server_time(now: datetime | None = None) -> str:
    """Return an RFC 3339 UTC timestamp with a ``Z`` suffix."""
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("server timestamp must be timezone-aware")
    current = current.astimezone(timezone.utc)
    return current.isoformat(timespec="microseconds").replace("+00:00", "Z")


def validate_server_time(value: object) -> str:
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise ProtocolError("server_time must be an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ProtocolError("server_time must be an RFC 3339 UTC timestamp") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ProtocolError("server_time must be UTC")
    return value


def validate_server_sequence(value: object) -> int:
    if type(value) is not int or value < 1:
        raise ProtocolError("server_seq must be a positive integer")
    return value


def validate_client_message(message: object) -> dict:
    """Strictly validate one client-to-server Relay v3 message."""
    msg = _validate_schema(message, _CLIENT_SCHEMAS, "client")
    message_type = msg["type"]
    if message_type == "AUTH":
        validate_protocol_version(msg["protocol_version"])
        _validate_correlation(message_type, "request_id", msg["request_id"])
        _bounded_string(message_type, "username", msg["username"], 32)
        _bounded_string(message_type, "password", msg["password"], 128)
    elif message_type == "DM":
        _validate_correlation(message_type, "id", msg["id"])
        _bounded_string(message_type, "to", msg["to"], 64)
        _bounded_string(message_type, "body", msg["body"], 4096)
        if msg["reply_to"] is not None:
            _validate_correlation(message_type, "reply_to", msg["reply_to"])
    elif message_type == "ACK_READ":
        _validate_correlation(message_type, "request_id", msg["request_id"])
        _validate_correlation(message_type, "msg_id", msg["msg_id"])
    elif message_type == "PONG":
        _validate_correlation(message_type, "ping_id", msg["ping_id"])
    elif message_type == "EXIT":
        _validate_correlation(message_type, "request_id", msg["request_id"])
    return msg


def validate_server_message(message: object) -> dict:
    """Strictly validate one server-to-client Relay v3 message."""
    msg = _validate_schema(message, _SERVER_SCHEMAS, "server")
    message_type = msg["type"]
    validate_server_time(msg["server_time"])
    validate_server_sequence(msg["server_seq"])

    if message_type == "AUTH_SUCCESS":
        _bounded_string(message_type, "id", msg["id"], 64)
    elif message_type == "AUTH_FAILED":
        if msg["code"] != CODE_AUTH_FAILED:
            raise ProtocolError("AUTH_FAILED.code is invalid")
        _bounded_string(message_type, "detail", msg["detail"], MAX_DETAIL)
    elif message_type == "CLIENT_LIST":
        if type(msg["roster_version"]) is not int or msg["roster_version"] < 1:
            raise ProtocolError("CLIENT_LIST.roster_version must be positive")
        if len(msg["clients"]) > MAX_CLIENTS:
            raise ProtocolError("CLIENT_LIST has too many clients")
        for index, client_id in enumerate(msg["clients"]):
            if type(client_id) is not str:
                raise ProtocolError(
                    f"CLIENT_LIST.clients[{index}] must be a string"
                )
            if not 1 <= len(client_id) <= 64:
                raise ProtocolError(
                    f"CLIENT_LIST.clients[{index}] has invalid length"
                )
    elif message_type == "DM":
        _validate_correlation(message_type, "id", msg["id"])
        _bounded_string(message_type, "from", msg["from"], 64)
        _bounded_string(message_type, "to", msg["to"], 64)
        _bounded_string(message_type, "body", msg["body"], 4096)
        if msg["reply_to"] is not None:
            _validate_correlation(message_type, "reply_to", msg["reply_to"])
    elif message_type == "DM_OUTCOME":
        _validate_correlation(message_type, "msg_id", msg["msg_id"])
        if msg["outcome"] not in DM_OUTCOMES:
            raise ProtocolError("DM_OUTCOME.outcome is invalid")
        if msg["outcome"] == "FAILED":
            if msg["code"] not in DM_FAILURE_CODES:
                raise ProtocolError("DM_OUTCOME.code is invalid")
            if msg["detail"] is None:
                raise ProtocolError("DM_OUTCOME.detail is required for FAILED")
            _bounded_string(message_type, "detail", msg["detail"], MAX_DETAIL)
            expected_retryable = msg["code"] in RETRYABLE_DM_FAILURE_CODES
            if msg["retryable"] != expected_retryable:
                raise ProtocolError("DM_OUTCOME.retryable is invalid for code")
        elif msg["code"] is not None or msg["detail"] is not None:
            raise ProtocolError(
                "non-failed DM_OUTCOME cannot include code or detail"
            )
        if msg["outcome"] != "FAILED" and msg["retryable"]:
            raise ProtocolError("non-failed DM_OUTCOME cannot be retryable")
    elif message_type == "ERROR":
        if msg["code"] not in WIRE_ERROR_CODES:
            raise ProtocolError("ERROR.code is invalid")
        _bounded_string(message_type, "detail", msg["detail"], MAX_DETAIL)
        if msg["request_type"] is not None:
            _bounded_string(message_type, "request_type", msg["request_type"], 64)
        if msg["request_id"] is not None:
            _validate_correlation(message_type, "request_id", msg["request_id"])
    elif message_type == "PING":
        _validate_correlation(message_type, "ping_id", msg["ping_id"])
    return msg


def _safe_top_level_string(
    message: object, field: str, maximum: int
) -> str | None:
    if not isinstance(message, dict):
        return None
    value = message.get(field)
    if type(value) is not str or not 1 <= len(value) <= maximum:
        return None
    return value


def extract_safe_correlation(message: object) -> tuple[str | None, str | None]:
    """Extract bounded top-level correlation without copying payload data."""
    request_type = _safe_top_level_string(message, "type", 64)
    request_id = _safe_top_level_string(message, "request_id", MAX_CORRELATION_ID)
    if request_id is None and request_type == "DM":
        request_id = _safe_top_level_string(message, "id", MAX_CORRELATION_ID)
    if request_id is None and request_type == "PONG":
        request_id = _safe_top_level_string(message, "ping_id", MAX_CORRELATION_ID)
    if request_id is None:
        request_id = _safe_top_level_string(message, "msg_id", MAX_CORRELATION_ID)
    return request_type, request_id


def correlation_fields(message: object) -> dict[str, str | None]:
    request_type, request_id = extract_safe_correlation(message)
    return {"request_type": request_type, "request_id": request_id}


def _factory_string(name: str, value: object, maximum: int) -> str:
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise ValueError(f"{name} must be a 1-{maximum} character string")
    return value


def new_request_id() -> str:
    return str(uuid.uuid4())


def new_ping_id() -> str:
    """Return a cryptographically random, bounded heartbeat correlation id."""
    return secrets.token_urlsafe(PING_ID_BYTES)


def make_auth_request(
    username: str, password: str, request_id: str | None = None
) -> dict:
    return {
        "type": "AUTH",
        "protocol_version": PROTOCOL_VERSION,
        "request_id": request_id or new_request_id(),
        "username": username,
        "password": password,
    }


def make_dm_request(
    recipient: str,
    body: str,
    reply_to: str | None = None,
    message_id: str | None = None,
) -> dict:
    return {
        "type": "DM",
        "id": message_id or new_request_id(),
        "to": recipient,
        "body": body,
        "reply_to": reply_to,
    }


def make_ack_read_request(msg_id: str, request_id: str | None = None) -> dict:
    return {
        "type": "ACK_READ",
        "request_id": request_id or new_request_id(),
        "msg_id": msg_id,
    }


def make_exit_request(request_id: str | None = None) -> dict:
    return {"type": "EXIT", "request_id": request_id or new_request_id()}


def make_pong_response(ping_id: str) -> dict:
    """Client answer to one server PING; ``ping_id`` is the correlation id."""
    _factory_string("ping_id", ping_id, MAX_CORRELATION_ID)
    return {"type": "PONG", "ping_id": ping_id}


def make_ping(ping_id: str | None = None) -> dict:
    """Server liveness probe; the outbound boundary stamps the envelope.

    Omitting ``ping_id`` generates one; any supplied value is validated.
    """
    if ping_id is None:
        ping_id = new_ping_id()
    _factory_string("ping_id", ping_id, MAX_CORRELATION_ID)
    return {"type": "PING", "ping_id": ping_id}


def make_error(
    code: str,
    detail: str,
    *,
    request_type: str | None = None,
    request_id: str | None = None,
    fatal: bool = False,
) -> dict:
    if code not in WIRE_ERROR_CODES:
        raise ValueError(f"unknown wire error code: {code!r}")
    if type(detail) is not str or not detail:
        raise ValueError("detail must be a non-empty string")
    detail = detail[:MAX_DETAIL]
    if request_type is not None:
        request_type = _factory_string("request_type", request_type, 64)
    if request_id is not None:
        request_id = _factory_string(
            "request_id", request_id, MAX_CORRELATION_ID
        )
    if type(fatal) is not bool:
        raise ValueError("fatal must be a bool")
    return {
        "type": "ERROR",
        "code": code,
        "detail": detail,
        "request_type": request_type,
        "request_id": request_id,
        "fatal": fatal,
    }


def make_correlated_error(
    message: object,
    code: str,
    detail: str,
    *,
    fatal: bool = False,
) -> dict:
    return make_error(code, detail, fatal=fatal, **correlation_fields(message))


def make_dm_outcome(
    msg_id: str,
    outcome: str,
    *,
    code: str | None = None,
    detail: str | None = None,
    retryable: bool = False,
) -> dict:
    _factory_string("msg_id", msg_id, MAX_CORRELATION_ID)
    if outcome not in DM_OUTCOMES:
        raise ValueError(f"unknown DM outcome: {outcome!r}")
    if outcome == "FAILED":
        if code not in DM_FAILURE_CODES:
            raise ValueError("FAILED outcome requires a DM failure code")
        if detail is None:
            raise ValueError("FAILED outcome requires detail")
        detail = _factory_string("detail", detail, MAX_DETAIL)
        expected_retryable = code in RETRYABLE_DM_FAILURE_CODES
        if retryable != expected_retryable:
            raise ValueError("retryable does not match the DM failure code")
    elif code is not None or detail is not None or retryable:
        raise ValueError("non-failed outcome cannot include failure fields")
    if type(retryable) is not bool:
        raise ValueError("retryable must be a bool")
    return {
        "type": "DM_OUTCOME",
        "msg_id": msg_id,
        "outcome": outcome,
        "code": code,
        "detail": detail,
        "retryable": retryable,
    }


def make_auth_success(client_id: str) -> dict:
    return {"type": "AUTH_SUCCESS", "id": client_id}


def make_client_list(clients: list[str], roster_version: int) -> dict:
    return {
        "type": "CLIENT_LIST",
        "clients": list(clients),
        "roster_version": roster_version,
    }


def stamp_server_message(
    message: dict,
    server_seq: int,
    *,
    clock: Callable[[], datetime] | None = None,
) -> dict:
    """Copy and stamp an unstamped server application message."""
    validate_server_sequence(server_seq)
    if "server_time" in message or "server_seq" in message:
        raise ProtocolError("server envelope is owned by the outbound boundary")
    now = clock() if clock is not None else None
    stamped = {
        **message,
        "server_time": format_server_time(now),
        "server_seq": server_seq,
    }
    validate_server_message(stamped)
    return stamped


# Compatibility shim for callers migrating to direction-specific validation.
def validate(message: object) -> dict:
    msg = _require_object(message)
    message_type = msg.get("type")
    if type(message_type) is not str:
        raise ProtocolError("message type must be a string")
    if "server_time" in msg or message_type in SERVER_TYPES - CLIENT_TYPES:
        return validate_server_message(msg)
    return validate_client_message(msg)
