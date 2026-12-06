# auth_helpers.py: small helpers so tests can create a user and sign in quickly.
from fastapi.testclient import TestClient


def register_user(client: TestClient, email: str = "asha@example.com", name: str = "Asha", password: str = "s3cret-pass"):
    return client.post("/api/auth/register", json={"name": name, "email": email, "password": password})


def sign_in(client: TestClient, email: str = "asha@example.com", password: str = "s3cret-pass"):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def register_and_get_headers(client: TestClient, email: str = "asha@example.com", name: str = "Asha") -> dict[str, str]:
    """Register a user, sign in, and return the Authorization header to send with requests."""
    register_user(client, email=email, name=name)
    token = sign_in(client, email=email).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
