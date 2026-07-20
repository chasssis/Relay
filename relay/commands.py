"""Terminal client command parsing (pure function — easy to test).

Received DMs are numbered [1], [2], ... on screen; `.reply 2 text`
resolves that number to the message UUID via last_seen.
"""
import uuid


def _local(action: str, detail: str = "") -> dict:
    return {"type": "_local", "action": action, "detail": detail}


def parse_command(line: str, last_seen: dict) -> dict:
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
        return {"type": "DM", "id": str(uuid.uuid4()), "from": "",
                "to": parts[1], "body": parts[2], "reply_to": None}
    if line.startswith(".reply "):
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[1].isdigit() or not parts[2].strip():
            return _local("error", "usage: .reply <n> <text>")
        ref = last_seen.get(int(parts[1]))
        if ref is None:
            return _local("error", f"no received message [{parts[1]}]")
        return {"type": "DM", "id": str(uuid.uuid4()), "from": "",
                "to": ref["from"], "body": parts[2],
                "reply_to": ref["msg_id"]}
    if line == ".msg" or line.startswith(".msg"):
        return _local("error", "usage: .msg <id> <text>")
    return _local("error",
                  "commands: .list | .msg <id> <text> | .reply <n> <text> | .exit")
