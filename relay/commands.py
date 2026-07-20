"""Terminal client command parsing (pure function — easy to test).

Received DMs are numbered [1], [2], ... on screen; `.reply 2 text`
resolves that number to the message UUID via last_seen.
"""
import uuid


MAX_CLIENT_ID_LENGTH = 64
MAX_MESSAGE_BODY_LENGTH = 4096


def _local(action: str, detail: str = "") -> dict:
    return {"type": "_local", "action": action, "detail": detail}


def parse_command(line: str, last_seen: dict, sender_id: str) -> dict:
    line = line.strip()
    if line == ".list":
        return _local("list")
    if line == ".exit":
        return {"type": "EXIT"}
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
        return {"type": "DM", "id": str(uuid.uuid4()), "from": sender_id,
                "to": parts[1], "body": parts[2], "reply_to": None}
    if line.startswith(".reply "):
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[1].isdigit() or not parts[2].strip():
            return _local("error", "usage: .reply <n> <text>")
        ref = last_seen.get(int(parts[1]))
        if ref is None:
            return _local("error", f"no received message [{parts[1]}]")
        if len(parts[2]) > MAX_MESSAGE_BODY_LENGTH:
            return _local("error", "message is too long (maximum 4096 characters)")
        return {"type": "DM", "id": str(uuid.uuid4()), "from": sender_id,
                "to": ref["from"], "body": parts[2],
                "reply_to": ref["msg_id"]}
    if line == ".msg" or line.startswith(".msg"):
        return _local("error", "usage: .msg <id> <text>")
    return _local("error",
                  "commands: .list | .msg <id> <text> | .reply <n> <text> | .exit")
