"""Shared authentication fixtures for transport and router tests."""

from relay.auth import AuthDecision

TEST_PASSWORD = "correct horse battery staple"


class AllowAllAuthenticator:
    """Fast test double; production always uses hashed PasswordStore records."""

    def authenticate(
        self, username: str, password: str, peer: str | None = None
    ) -> AuthDecision:
        if password != TEST_PASSWORD:
            return AuthDecision(False)
        return AuthDecision(True, username.casefold())


def auth_message(username: str) -> dict[str, str]:
    return {
        "type": "AUTH",
        "username": username,
        "password": TEST_PASSWORD,
    }
