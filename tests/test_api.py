import logging
import os
import secrets
import sys
import tempfile
from pathlib import Path
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

test_secret_directory = tempfile.TemporaryDirectory()
test_secret_path = Path(test_secret_directory.name) / "jwt-key"
test_secret_path.write_text(secrets.token_urlsafe(48), encoding="utf-8")
os.environ["SECRET_KEY_FILE"] = str(test_secret_path)

from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db(monkeypatch):
    monkeypatch.setattr("main._fire_notify", lambda *args: None)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200


def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204


# ---------------------------------------------------------------------------
# Share links
# ---------------------------------------------------------------------------

def create_scan(token, title="Shared finding"):
    return client.post("/scans", json={
        "title": title,
        "severity": "high",
        "affected_component": "web",
    }, headers=auth_headers(token)).json()["id"]


def test_create_share_link():
    token = register_and_login()
    scan_id = create_scan(token)
    resp = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(token))
    assert resp.status_code == 201
    assert "/share/" in resp.json()["share_url"]


def test_create_share_link_requires_auth():
    token = register_and_login()
    scan_id = create_scan(token)
    resp = client.post(f"/scans/{scan_id}/share", json={})
    assert resp.status_code in (401, 403)


def test_create_share_link_other_users_scan():
    token = register_and_login()
    scan_id = create_scan(token)
    other = register_and_login("bob", "bob@example.com", "pw2")
    resp = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(other))
    assert resp.status_code == 404


def test_get_shared_scan_public():
    token = register_and_login()
    scan_id = create_scan(token)
    share_url = client.post(
        f"/scans/{scan_id}/share", json={}, headers=auth_headers(token)
    ).json()["share_url"]
    path = share_url.split("/share/")[1]
    resp = client.get(f"/share/{path}")
    assert resp.status_code == 200
    assert resp.json()["title"] == "Shared finding"
    assert "owner_id" not in resp.json()
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["referrer-policy"] == "no-referrer"


def test_get_shared_scan_invalid_token():
    resp = client.get("/share/does-not-exist")
    assert resp.status_code == 404


def test_get_shared_scan_password_protected():
    token = register_and_login()
    scan_id = create_scan(token)
    share_url = client.post(
        f"/scans/{scan_id}/share", json={"password": "s3cret"}, headers=auth_headers(token)
    ).json()["share_url"]
    path = share_url.split("/share/")[1]

    assert client.get(f"/share/{path}").status_code == 401
    assert client.get(f"/share/{path}?password=wrong").status_code == 401
    resp = client.get(f"/share/{path}?password=s3cret")
    assert resp.status_code == 200


def test_revoke_share_link():
    token = register_and_login()
    scan_id = create_scan(token)
    client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(token))
    resp = client.delete(f"/scans/{scan_id}/share/1", headers=auth_headers(token))
    assert resp.status_code == 204


def test_revoked_share_link_not_accessible():
    token = register_and_login()
    scan_id = create_scan(token)
    share_url = client.post(
        f"/scans/{scan_id}/share", json={}, headers=auth_headers(token)
    ).json()["share_url"]
    path = share_url.split("/share/")[1]
    client.delete(f"/scans/{scan_id}/share/1", headers=auth_headers(token))
    assert client.get(f"/share/{path}").status_code == 404


def test_read_scan_requires_ownership():
    alice = register_and_login()
    scan_id = create_scan(alice)
    bob = register_and_login("bob", "bob@example.com")
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(alice)).status_code == 200
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(bob)).status_code == 404


def test_search_only_returns_owned_scans():
    alice = register_and_login()
    alice_scan = create_scan(alice, "Customer finding")
    bob = register_and_login("bob", "bob@example.com")
    bob_scan = create_scan(bob, "Customer finding")
    for token, expected_id in ((alice, alice_scan), (bob, bob_scan)):
        response = client.get("/scans/search", params={"q": "Customer"}, headers=auth_headers(token))
        assert response.status_code == 200
        assert response.json()["count"] == 1
        assert [scan["id"] for scan in response.json()["results"]] == [expected_id]


@pytest.mark.parametrize("query", ["' OR 1=1 --", "%' OR '1'='1", "unmatched'quote"])
def test_search_treats_sql_syntax_as_data(query):
    token = register_and_login()
    create_scan(token, "Ordinary finding")
    response = client.get("/scans/search", params={"q": query}, headers=auth_headers(token))
    assert response.status_code == 200
    assert response.json() == {"results": [], "count": 0}


def test_login_logs_do_not_contain_passwords(caplog):
    with caplog.at_level(logging.INFO):
        register_and_login(password="private-login-password")
        response = client.post("/auth/login", json={
            "username": "alice", "password": "private-wrong-password",
        })
    assert response.status_code == 401
    assert "private-login-password" not in caplog.text
    assert "private-wrong-password" not in caplog.text


def test_share_errors_do_not_expose_credentials(monkeypatch, caplog):
    def fail_lookup(db, token):
        raise RuntimeError(f"failure containing {token} private-share-password")

    monkeypatch.setattr("main._load_valid_share", fail_lookup)
    with caplog.at_level(logging.INFO):
        response = client.get("/share/private-share-token", params={"password": "private-share-password"})
    assert response.status_code == 500
    assert response.json() == {"error": "Internal server error"}
    for secret in ("private-share-token", "private-share-password"):
        assert secret not in response.text
        assert secret not in caplog.text


@pytest.mark.parametrize("logger_name", ["uvicorn.access", "httpx"])
def test_share_request_logs_do_not_expose_credentials(logger_name, caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger(logger_name).info(
            'GET %s HTTP/1.1', '/share/private-share-token?password=private-share-password',
        )
    assert "private-share-token" not in caplog.text
    assert "private-share-password" not in caplog.text


@pytest.mark.parametrize("password", ["", "x" * 73, "é" * 37])
def test_share_rejects_invalid_password_length(password):
    token = register_and_login()
    scan_id = create_scan(token)
    response = client.post(f"/scans/{scan_id}/share", json={"password": password}, headers=auth_headers(token))
    assert response.status_code == 422


@pytest.mark.parametrize("offset, expected", [(-1, 404), (0, 404), (1, 200)])
def test_share_expiry_boundary(monkeypatch, offset, expected):
    import models

    token = register_and_login()
    scan_id = create_scan(token)
    fixed_now = datetime(2026, 1, 1, 12)

    class FixedDateTime(datetime):
        @classmethod
        def utcnow(cls):
            return fixed_now

    monkeypatch.setattr("main.datetime", FixedDateTime)
    url = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(token)).json()["share_url"]
    with TestingSessionLocal() as db:
        share = db.query(models.ShareToken).one()
        assert share.expires_at == fixed_now + timedelta(hours=24)
        share.expires_at = fixed_now + timedelta(microseconds=offset)
        db.commit()
    assert client.get(url).status_code == expected


def test_deleted_scan_share_returns_not_found():
    token = register_and_login()
    scan_id = create_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(token)).json()["share_url"]
    assert client.delete(f"/scans/{scan_id}", headers=auth_headers(token)).status_code == 204
    assert client.get(url).status_code == 404


def test_old_share_cannot_access_reused_scan_id():
    alice = register_and_login()
    scan_id = create_scan(alice)
    url = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(alice)).json()["share_url"]
    assert client.delete(f"/scans/{scan_id}", headers=auth_headers(alice)).status_code == 204
    bob = register_and_login("bob", "bob@example.com")
    assert create_scan(bob, "Bob private finding") == scan_id
    assert client.get(url).status_code == 404


def test_share_password_does_not_accept_extra_bytes():
    token = register_and_login()
    scan_id = create_scan(token)
    password = "x" * 72
    url = client.post(f"/scans/{scan_id}/share", json={"password": password}, headers=auth_headers(token)).json()["share_url"]
    assert client.get(url, params={"password": password}).status_code == 200
    assert client.get(url, params={"password": password + "x"}).status_code == 401


@pytest.mark.parametrize("mismatch", ["owner", "created_at"])
def test_inconsistent_legacy_share_is_rejected(mismatch):
    import models

    token = register_and_login()
    scan_id = create_scan(token)
    url = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(token)).json()["share_url"]
    with TestingSessionLocal() as db:
        share = db.query(models.ShareToken).one()
        if mismatch == "owner":
            share.created_by += 1
        else:
            share.created_at = share.scan.created_at - timedelta(seconds=1)
        db.commit()
    assert client.get(url).status_code == 404


def test_share_storage_and_independent_revocation():
    import hashlib
    import models
    from auth import verify_password

    token = register_and_login()
    scan_id = create_scan(token)
    urls = [client.post(f"/scans/{scan_id}/share", json={"password": "report-password"}, headers=auth_headers(token)).json()["share_url"] for _ in range(2)]
    assert urls[0] != urls[1]
    with TestingSessionLocal() as db:
        shares = db.query(models.ShareToken).order_by(models.ShareToken.id).all()
        assert len(shares) == 2
        for share, url in zip(shares, urls):
            raw_token = url.rsplit("/", 1)[1]
            assert share.token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
            assert share.token_hash != raw_token
            assert share.password_hash != "report-password"
            assert verify_password("report-password", share.password_hash)
        first_id = shares[0].id
    assert client.delete(f"/scans/{scan_id}/share/{first_id}", headers=auth_headers(token)).status_code == 204
    assert client.get(urls[0], params={"password": "report-password"}).status_code == 404
    assert client.get(urls[1], params={"password": "report-password"}).status_code == 200


def test_only_creator_can_revoke_share():
    alice = register_and_login()
    scan_id = create_scan(alice)
    url = client.post(f"/scans/{scan_id}/share", json={}, headers=auth_headers(alice)).json()["share_url"]
    bob = register_and_login("bob", "bob@example.com")
    assert client.delete(f"/scans/{scan_id}/share/1", headers=auth_headers(bob)).status_code == 404
    assert client.get(url).status_code == 200


def test_share_uses_configured_base_url():
    token = register_and_login()
    scan_id = create_scan(token)
    response = client.post(f"/scans/{scan_id}/share", json={}, headers={**auth_headers(token), "Host": "untrusted.invalid"})
    assert response.status_code == 201
    assert response.json()["share_url"].startswith("http://localhost:8000/share/")


def test_cors_does_not_reflect_unknown_origin():
    response = client.get("/health", headers={"Origin": "https://untrusted.invalid"})
    assert "access-control-allow-origin" not in response.headers


def test_expired_and_unsigned_login_tokens_rejected():
    import jwt
    from config import SECRET_KEY

    register_and_login()
    for algorithm, key, expiry in (("HS256", SECRET_KEY, 0), ("none", "", 4102444800)):
        token = jwt.encode({"sub": "alice", "exp": expiry}, key, algorithm=algorithm)
        assert client.get("/scans", headers=auth_headers(token)).status_code == 401
