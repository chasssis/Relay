"""Provision Relay users without storing plaintext passwords."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from relay.auth import create_password_record, normalize_username


def load_document(path: Path) -> dict[str, object]:
    if not path.exists():
        return {"version": 1, "users": {}}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    if (
        not isinstance(document, dict)
        or document.get("version") != 1
        or not isinstance(document.get("users"), dict)
    ):
        raise ValueError("credential file must contain version 1 and a users object")
    return document


def save_document(path: Path, document: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage Relay credential hashes")
    parser.add_argument("--file", type=Path, default=ROOT / "config/users.json")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_parser = subparsers.add_parser("add", help="add or replace a user")
    add_parser.add_argument("username")
    add_parser.add_argument(
        "--password-env",
        metavar="VARIABLE",
        help="read the password from an environment variable for automation",
    )
    subparsers.add_parser("list", help="list provisioned usernames")
    remove_parser = subparsers.add_parser("remove", help="remove a user")
    remove_parser.add_argument("username")
    args = parser.parse_args()

    try:
        document = load_document(args.file)
        users = document["users"]
        assert isinstance(users, dict)
        if args.command == "add":
            username = normalize_username(args.username)
            if args.password_env:
                password = os.environ.get(args.password_env)
                if password is None:
                    parser.error(
                        f"environment variable {args.password_env!r} is not set"
                    )
            else:
                password = getpass.getpass("password: ")
                confirmation = getpass.getpass("confirm password: ")
                if password != confirmation:
                    parser.error("passwords do not match")
            users[username] = create_password_record(password)
            save_document(args.file, document)
            print(f"wrote password hash for {username} to {args.file}")
        elif args.command == "remove":
            username = normalize_username(args.username)
            if users.pop(username, None) is None:
                parser.error(f"unknown user: {username}")
            save_document(args.file, document)
            print(f"removed {username} from {args.file}")
        else:
            for username in sorted(users):
                print(username)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
