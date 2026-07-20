"""Wire protocol: 4-byte big-endian length header + UTF-8 JSON body.

TCP is a byte stream, not a message stream — without framing, two fast
sends can arrive coalesced in one recv() or split across several.
FrameDecoder buffers bytes and yields complete messages regardless of
how the stream was chopped up.
"""
import json
import struct

MAX_FRAME = 65536          # refuse absurd frames: protects server memory
_HEADER = struct.Struct(">I")  # 4-byte big-endian unsigned length


class ProtocolError(Exception):
    """Malformed, oversize, or non-JSON frame."""


def encode_frame(msg: dict) -> bytes:
    """Serialize a message dict to <length><json-bytes>."""
    body = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ProtocolError(f"frame too large: {len(body)} > {MAX_FRAME}")
    return _HEADER.pack(len(body)) + body


class FrameDecoder:
    """Stateful decoder: feed() raw bytes, get back complete messages."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[dict]:
        self._buf.extend(data)
        messages = []
        while True:
            if len(self._buf) < _HEADER.size:
                break                      # header not complete yet
            (length,) = _HEADER.unpack(bytes(self._buf[:_HEADER.size]))
            if length > MAX_FRAME:
                raise ProtocolError(f"declared frame {length} > {MAX_FRAME}")
            if len(self._buf) < _HEADER.size + length:
                break                      # body not complete yet
            body = bytes(self._buf[_HEADER.size:_HEADER.size + length])
            del self._buf[:_HEADER.size + length]
            try:
                messages.append(json.loads(body.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
                raise ProtocolError(f"bad frame body: {e}") from e
        return messages


# --- message validation -------------------------------------------------
# Required fields per message type: {field: allowed types}.
# reply_to may be a UUID string or None (a plain DM).
_SCHEMAS = {
    "AUTH":           {"username": (str,), "password": (str,)},
    "AUTH_SUCCESS":   {"id": (str,)},
    "AUTH_FAILED":    {"code": (str,), "detail": (str,)},
    "CLIENT_LIST":   {"clients": (list,)},
    "DM":            {"id": (str,), "from": (str,), "to": (str,),
                      "body": (str,), "reply_to": (str, type(None))},
    "ACK_DELIVERED": {"msg_id": (str,)},
    "ACK_READ":      {"msg_id": (str,)},
    "EXIT":          {},
    "ERROR":         {"code": (str,), "detail": (str,)},
}
TYPES = frozenset(_SCHEMAS)


def validate(msg) -> dict:
    """Check shape of an incoming message; raise ProtocolError if invalid.

    Server must never trust client input — this is the single gate every
    inbound message passes before the router sees it.
    """
    if not isinstance(msg, dict):
        raise ProtocolError("message must be a JSON object")
    mtype = msg.get("type")
    if mtype not in _SCHEMAS:
        raise ProtocolError(f"unknown message type: {mtype!r}")
    for field, allowed_types in _SCHEMAS[mtype].items():
        if field not in msg:
            raise ProtocolError(f"{mtype} missing field {field!r}")
        if not isinstance(msg[field], allowed_types):
            raise ProtocolError(f"{mtype}.{field} has wrong type")
    # Strict gate: no fields beyond type + schema — unknown fields could
    # otherwise ride through the server to other clients.
    allowed = set(_SCHEMAS[mtype]) | {"type"}
    extras = set(msg) - allowed
    if extras:
        raise ProtocolError(f"{mtype} has unexpected fields: {sorted(extras)}")
    if mtype == "CLIENT_LIST":
        if len(msg["clients"]) > 1000:
            raise ProtocolError("CLIENT_LIST has too many clients")
        for index, client_id in enumerate(msg["clients"]):
            if not isinstance(client_id, str):
                raise ProtocolError(
                    f"CLIENT_LIST.clients[{index}] must be a string"
                )
            if not 1 <= len(client_id) <= 64:
                raise ProtocolError(
                    f"CLIENT_LIST.clients[{index}] has invalid length"
                )
    elif mtype == "AUTH":
        if not 1 <= len(msg["username"]) <= 32:
            raise ProtocolError("AUTH.username has invalid length")
        if not 1 <= len(msg["password"]) <= 128:
            raise ProtocolError("AUTH.password has invalid length")
    elif mtype == "AUTH_SUCCESS":
        if not 1 <= len(msg["id"]) <= 64:
            raise ProtocolError("AUTH_SUCCESS.id has invalid length")
    elif mtype == "AUTH_FAILED":
        if not 1 <= len(msg["code"]) <= 64:
            raise ProtocolError("AUTH_FAILED.code has invalid length")
        if not 1 <= len(msg["detail"]) <= 512:
            raise ProtocolError("AUTH_FAILED.detail has invalid length")
    elif mtype == "DM":
        if not 1 <= len(msg["id"]) <= 128:
            raise ProtocolError("DM.id has invalid length")
        if not 1 <= len(msg["to"]) <= 64:
            raise ProtocolError("DM.to has invalid length")
        if not 1 <= len(msg["from"]) <= 64:
            raise ProtocolError("DM.from has invalid length")
        if not 1 <= len(msg["body"]) <= 4096:
            raise ProtocolError("DM.body has invalid length")
        if msg["reply_to"] is not None and not 1 <= len(msg["reply_to"]) <= 128:
            raise ProtocolError("DM.reply_to has invalid length")
    elif mtype in ("ACK_DELIVERED", "ACK_READ"):
        if not 1 <= len(msg["msg_id"]) <= 128:
            raise ProtocolError(f"{mtype}.msg_id has invalid length")
    elif mtype == "ERROR":
        if not 1 <= len(msg["code"]) <= 64:
            raise ProtocolError("ERROR.code has invalid length")
        if not 1 <= len(msg["detail"]) <= 512:
            raise ProtocolError("ERROR.detail has invalid length")
    return msg
