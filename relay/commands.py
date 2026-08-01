"""Terminal client command parsing (pure function — easy to test).

Received DMs are numbered [1], [2], ... on screen; `.reply 2 text`
resolves that number to the message UUID via last_seen.
"""
from relay.protocol import make_dm_request, make_exit_request


MAX_CLIENT_ID_LENGTH = 64
MAX_MESSAGE_BODY_LENGTH = 4096


def _local(action: str, detail: str = "") -> dict:
    return {"type": "_local", "action": action, "detail": detail}


def parse_command(line: str, last_seen: dict, _sender_id: str) -> dict:
    line = line.strip()
    if line == ".list":
        return _local("list")
    if line == ".exit":
        return make_exit_request()
    if line == ".reconnect":
        return _local("reconnect")
    # Match the command token exactly, so `.retryX 1` is not a retry.
    if line == ".retry" or line.startswith(".retry "):
        parts = line.split(" ", 1)
        number = parts[1].strip() if len(parts) == 2 else ""
        if not number.isdigit():
            return _local("error", "usage: .retry <n>")
        # Resolving the record and its recipient needs live roster state, so
        # the controller completes this; the parser stays pure.
        return {**_local("retry"), "number": int(number)}
    if line.startswith(".msg "):
        parts = line.split(" ", 2)
        # split() deliberately keeps the empty middle field here.  That lets
        # us reject `.msg    hello` instead of treating "hello" as a target.
        if len(parts) < 3 or not parts[1].strip() or not parts[2].strip():
            return _local("error", "usage: .msg <id> <text>")
        if len(parts[1]) > MAX_CLIENT_ID_LENGTH:
            return _local("error", "recipient id is too long")
        if len(parts[2]) > MAX_MESSAGE_BODY_LENGTH:
            return _local("error", "message is too long (maximum 4096 characters)")
        return make_dm_request(parts[1], parts[2])
    if line.startswith(".reply "):
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[1].isdigit() or not parts[2].strip():
            return _local("error", "usage: .reply <n> <text>")
        ref = last_seen.get(int(parts[1]))
        if ref is None:
            return _local("error", f"no received message [{parts[1]}]")
        if len(parts[2]) > MAX_MESSAGE_BODY_LENGTH:
            return _local("error", "message is too long (maximum 4096 characters)")
        return make_dm_request(ref["from"], parts[2], ref["msg_id"])
    if line == ".msg" or line.startswith(".msg"):
        return _local("error", "usage: .msg <id> <text>")
    return _local(
        "error",
        "commands: .list | .msg <id> <text> | .reply <n> <text> | "
        ".retry <n> | .reconnect | .exit",
    )
