"""Named login keys: config parsing, sign-in, the key name in sessions, and revocation."""
import time
import uuid

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.config import parse_api_keys, DEFAULT_KEY_NAME


@pytest.fixture
def keys(monkeypatch):
    """Replace the configured keys for one test."""
    configured = {"alice": "alice-secret-key", "ops-team": "ops-secret-key"}
    monkeypatch.setattr(main, "API_KEYS", configured)
    main._auth_attempts.clear()
    yield configured
    main._auth_attempts.clear()


# --- parse_api_keys ---------------------------------------------------------

def test_parse_named_keys():
    assert parse_api_keys(None, "alice:k1, bob:k2 ,") == {"alice": "k1", "bob": "k2"}


def test_parse_single_key_is_default():
    assert parse_api_keys("solo", None) == {DEFAULT_KEY_NAME: "solo"}


def test_parse_single_and_named_combine():
    assert parse_api_keys("solo", "alice:k1") == {DEFAULT_KEY_NAME: "solo", "alice": "k1"}


def test_parse_key_may_contain_colon():
    assert parse_api_keys(None, "alice:abc:def") == {"alice": "abc:def"}


def test_parse_nothing_configured():
    assert parse_api_keys(None, None) == {}
    assert parse_api_keys("  ", " , ") == {}


@pytest.mark.parametrize("multi, message", [
    ("alice", "name:key"),
    ("alice:", "name:key"),
    ("al ice:k1", "may only use"),
    ("alice:k1,alice:k2", "more than once"),
    ("alice:k1,bob:k1", "same as another key"),
    ("alice:changeme", "placeholder"),
])
def test_parse_rejects_bad_lists(multi, message):
    with pytest.raises(ValueError, match=message):
        parse_api_keys(None, multi)


def test_parse_rejects_named_default_clashing_with_single_key():
    with pytest.raises(ValueError, match="already signs in as 'default'"):
        parse_api_keys("solo", "default:other")


# --- sign-in ----------------------------------------------------------------

@pytest.mark.parametrize("name", ["alice", "ops-team"])
def test_each_key_signs_in_with_its_name(keys, name):
    c = TestClient(main.app)
    r = c.post("/api/auth", json={"api_key": keys[name]})
    assert r.status_code == 200
    assert r.json()["key_name"] == name
    assert main._token_key_name(r.json()["token"]) == name
    s = c.get("/api/session")
    assert s.status_code == 200 and s.json()["key_name"] == name


def test_wrong_key_still_rejected(keys):
    r = TestClient(main.app).post("/api/auth", json={"api_key": "nope"})
    assert r.status_code == 401


def test_refresh_keeps_key_name(keys):
    c = TestClient(main.app)
    token = c.post("/api/auth", json={"api_key": keys["ops-team"]}).json()["token"]
    r = c.post("/api/refresh", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200 and r.json()["key_name"] == "ops-team"


def test_removed_key_ends_its_sessions(keys, monkeypatch):
    c = TestClient(main.app)
    token = c.post("/api/auth", json={"api_key": keys["alice"]}).json()["token"]
    assert main._verify_token(token)
    monkeypatch.setattr(main, "API_KEYS", {"ops-team": keys["ops-team"]})
    assert not main._verify_token(token)
    assert TestClient(main.app).get("/api/session", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert c.post("/api/auth", json={"api_key": keys["alice"]}).status_code == 401


def test_legacy_token_without_name_belongs_to_default(monkeypatch):
    token = main._sign_token(uuid.uuid4().hex, int(time.time()))
    assert main._token_key_name(token) == DEFAULT_KEY_NAME
    monkeypatch.setattr(main, "API_KEYS", {DEFAULT_KEY_NAME: "solo"})
    assert main._verify_token(token)
    monkeypatch.setattr(main, "API_KEYS", {"alice": "k1"})
    assert not main._verify_token(token)


def test_key_name_cannot_be_changed_without_breaking_signature(keys):
    token = TestClient(main.app).post("/api/auth", json={"api_key": keys["alice"]}).json()["token"]
    forged = "ops-team" + token[len("alice"):]
    assert not main._verify_token(forged)


def test_sign_ins_are_logged(keys, caplog):
    with caplog.at_level("INFO", logger="uvicorn.error.auth"):
        c = TestClient(main.app)
        c.post("/api/auth", json={"api_key": keys["alice"]})
        c.post("/api/auth", json={"api_key": "nope"})
    text = caplog.text
    assert "Sign-in as 'alice'" in text and "Failed sign-in" in text
    assert keys["alice"] not in text


# --- sign-in feedback ---------------------------------------------------------

def test_failed_sign_in_reports_attempts_left(keys):
    from app.config import AUTH_MAX_ATTEMPTS
    c = TestClient(main.app)
    r = c.post("/api/auth", json={"api_key": "nope"})
    assert r.status_code == 401
    assert r.headers["X-Auth-Attempts-Left"] == str(AUTH_MAX_ATTEMPTS - 1)
    assert "attempt" in r.json()["detail"]


def test_last_failed_attempt_announces_pause(keys):
    from app.config import AUTH_MAX_ATTEMPTS, AUTH_WINDOW_SECONDS
    c = TestClient(main.app)
    for _ in range(AUTH_MAX_ATTEMPTS - 1):
        c.post("/api/auth", json={"api_key": "nope"})
    r = c.post("/api/auth", json={"api_key": "nope"})
    assert r.status_code == 401
    assert r.headers["X-Auth-Attempts-Left"] == "0"
    assert r.headers["Retry-After"] == str(AUTH_WINDOW_SECONDS)
    assert "paused" in r.json()["detail"]
    locked = c.post("/api/auth", json={"api_key": keys["alice"]})
    assert locked.status_code == 429 and locked.headers["X-Auth-Attempts-Left"] == "0"


def test_pasted_key_with_whitespace_signs_in(keys):
    r = TestClient(main.app).post("/api/auth", json={"api_key": f"  {keys['alice']}\n"})
    assert r.status_code == 200 and r.json()["key_name"] == "alice"


def test_health_is_public():
    r = TestClient(main.app).get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["version"]
