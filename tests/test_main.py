import hashlib
import hmac
import time

from fastapi.testclient import TestClient

from app.main import app, _sign_token, _verify_token, _rate_limit_auth, _make_entry_summary, _client_ip
from app.config import API_KEY, API_KEYS, SECRET_KEY, TOKEN_TTL

client = TestClient(app)


NGINX_MULTI = '\n'.join([
    '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET /api/users HTTP/1.1" 200 1234',
    '10.0.0.2 - - [18/Jul/2025:10:00:01 +0500] "POST /api/orders HTTP/1.1" 201 567',
    '10.0.0.3 - - [18/Jul/2025:10:00:02 +0500] "GET / HTTP/1.1" 200 890',
])


def _get_token():
    ts = int(time.time())
    token_id = hashlib.sha256(f"{ts}:{API_KEY}".encode()).hexdigest()[:32]
    return _sign_token(f"{next(iter(API_KEYS))}~{token_id}", ts)


def _auth_headers():
    return {"Authorization": f"Bearer {_get_token()}"}


def test_sign_verify_token():
    ts = int(time.time())
    token = _sign_token(f"{next(iter(API_KEYS))}~test_id", ts)
    assert _verify_token(token) is True


def test_verify_token_expired():
    token = _sign_token("test_id", 1)
    assert _verify_token(token) is False


def test_verify_token_invalid():
    assert _verify_token("garbage") is False
    assert _verify_token("") is False


def test_make_entry_summary_nginx_access():
    entry = {"method": "GET", "path": "/api", "status": 200}
    summary = _make_entry_summary(entry, "nginx_access")
    assert "GET" in summary
    assert "200" in summary


def test_make_entry_summary_nginx_error():
    entry = {"message": "connection refused"}
    summary = _make_entry_summary(entry, "nginx_error")
    assert "connection refused" in summary


def test_make_entry_summary_syslog():
    entry = {"process": "sshd", "message": "failed login"}
    summary = _make_entry_summary(entry, "syslog")
    assert "sshd" in summary


def test_make_entry_summary_container():
    entry = {"stream": "stderr", "log": "error occurred"}
    summary = _make_entry_summary(entry, "container")
    assert "stderr" in summary


def test_make_entry_summary_api_backend():
    entry = {"level": "error", "message": "failed"}
    summary = _make_entry_summary(entry, "api_backend")
    assert "error" in summary


def test_make_entry_summary_postgres():
    entry = {"level": "ERROR", "message": "relation missing"}
    summary = _make_entry_summary(entry, "postgres")
    assert "ERROR" in summary


def test_make_entry_summary_default():
    entry = {"foo": "bar"}
    summary = _make_entry_summary(entry, "unknown")
    assert "foo" in summary


def test_index():
    response = client.get("/")
    assert response.status_code == 200


def test_auth_success():
    response = client.post("/api/auth", json={"api_key": API_KEY})
    assert response.status_code == 200
    data = response.json()
    assert "token" in data
    assert data["expires_in"] > 0


def test_auth_invalid_key():
    response = client.post("/api/auth", json={"api_key": "wrong_key"})
    assert response.status_code == 401


def test_logout():
    response = client.post("/api/logout")
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_session_no_token():
    response = client.get("/api/session")
    assert response.status_code == 401
    assert response.json()["authenticated"] is False


def test_session_valid_token():
    token = _get_token()
    response = client.get("/api/session", cookies={"loglens_token": token})
    assert response.status_code == 200
    assert response.json()["authenticated"] is True


def test_analyze_no_auth():
    response = client.post("/api/analyze", json={"content": "test"})
    assert response.status_code == 401


def test_analyze_empty_content():
    headers = _auth_headers()
    response = client.post("/api/analyze", json={"content": ""}, headers=headers)
    assert response.status_code == 400


def test_analyze_valid_json():
    headers = _auth_headers()
    response = client.post("/api/analyze", json={"content": NGINX_MULTI}, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["log_type"] == "nginx_access"
    assert "analysis_id" in data


def test_analyze_with_log_type():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100'
    response = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["log_type"] == "nginx_access"


def test_analyze_with_exclude_ips():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100\n10.0.0.2 - - [18/Jul/2025:10:00:01 +0500] "GET / HTTP/1.1" 200 100'
    response = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access", "exclude_ips": "10.0.0.1"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["parsed"] == 1


def test_analyze_with_thresholds():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100 rt=0.5'
    response = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access", "slow_threshold": "5.0", "critical_threshold": "20.0"}, headers=headers)
    assert response.status_code == 200
    data = response.json()
    # the thresholds actually used are reported back (previously the defaults were always echoed)
    assert data["slow_threshold"] == 5.0
    assert data["critical_threshold"] == 20.0


def test_thresholds_do_not_leak_between_requests():
    import app.config as cfg
    before = (cfg.SLOW_THRESHOLD, cfg.CRITICAL_THRESHOLD)
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100 rt=0.5'
    client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access", "slow_threshold": "0.1"}, headers=headers)
    assert (cfg.SLOW_THRESHOLD, cfg.CRITICAL_THRESHOLD) == before
    data = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access"}, headers=headers).json()
    assert data["slow_threshold"] == before[0]


def test_context_no_auth():
    response = client.get("/api/context/fake_id/0")
    assert response.status_code == 401


def test_context_not_found():
    headers = _auth_headers()
    response = client.get("/api/context/nonexistent/0", headers=headers)
    assert response.status_code == 404


def test_context_valid():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100\n10.0.0.2 - - [18/Jul/2025:10:00:01 +0500] "GET / HTTP/1.1" 200 200'
    analyze_resp = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access"}, headers=headers)
    aid = analyze_resp.json()["analysis_id"]
    ctx_resp = client.get(f"/api/context/{aid}/0", headers=headers)
    assert ctx_resp.status_code == 200
    assert "center_line" in ctx_resp.json()


def test_context_invalid_index():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100'
    analyze_resp = client.post("/api/analyze", json={"content": sample, "log_type": "nginx_access"}, headers=headers)
    aid = analyze_resp.json()["analysis_id"]
    ctx_resp = client.get(f"/api/context/{aid}/9999", headers=headers)
    assert ctx_resp.status_code == 400


def test_batch_no_auth():
    response = client.post("/api/analyze-batch", json={"files": []})
    assert response.status_code == 401


def test_batch_empty_files():
    headers = _auth_headers()
    response = client.post("/api/analyze-batch", json={"files": []}, headers=headers)
    assert response.status_code == 400


def test_batch_valid():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100'
    response = client.post("/api/analyze-batch", json={"files": [{"content": sample, "name": "test.log"}], "label": "test"}, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 1
    assert data["label"] == "test"


def test_batch_empty_content():
    headers = _auth_headers()
    response = client.post("/api/analyze-batch", json={"files": [{"content": "  ", "name": "empty.log"}]}, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert "error" in data["reports"][0]


def test_batch_with_thresholds():
    headers = _auth_headers()
    sample = '10.0.0.1 - - [18/Jul/2025:10:00:00 +0500] "GET / HTTP/1.1" 200 100 rt=0.5'
    response = client.post("/api/analyze-batch", json={"files": [{"content": sample, "name": "t.log"}], "slow_threshold": "5.0"}, headers=headers)
    assert response.status_code == 200


def test_correlate_no_auth():
    response = client.post("/api/analyze-correlate", json={"files": []})
    assert response.status_code == 401


def test_correlate_empty_files():
    headers = _auth_headers()
    response = client.post("/api/analyze-correlate", json={"files": []}, headers=headers)
    assert response.status_code == 400


def test_correlate_valid():
    headers = _auth_headers()
    nginx = NGINX_MULTI
    syslog = 'Jul 18 14:30:00 myhost sshd[1234]: something\nJul 18 14:30:01 myhost sshd[1234]: other thing'
    response = client.post("/api/analyze-correlate", json={
        "files": [
            {"content": nginx, "name": "access.log", "log_type": "auto"},
            {"content": syslog, "name": "syslog", "log_type": "auto"},
        ]
    }, headers=headers)
    assert response.status_code == 200
    data = response.json()["correlation"]
    assert data["total_events"] == 5
    assert len(data["sources"]) == 2


def test_correlate_with_exclude_ips():
    headers = _auth_headers()
    nginx = NGINX_MULTI
    response = client.post("/api/analyze-correlate", json={
        "files": [{"content": nginx, "name": "a.log", "log_type": "auto"}],
        "exclude_ips": "10.0.0.1,10.0.0.2,10.0.0.3"
    }, headers=headers)
    assert response.status_code == 200
    assert response.json()["correlation"]["total_events"] == 0


def test_correlate_all_empty():
    headers = _auth_headers()
    response = client.post("/api/analyze-correlate", json={
        "files": [{"content": "   ", "name": "empty.log"}]
    }, headers=headers)
    assert response.status_code == 400


def test_rate_limit_auth():
    from app.main import _auth_attempts
    _auth_attempts.clear()
    for _ in range(15):
        try:
            _rate_limit_auth("test_limit_ip")
        except Exception:
            pass
    _auth_attempts.clear()


def test_client_ip_forwarded():
    from starlette.testclient import TestClient as TC
    from starlette.requests import Request

    import app.main as m
    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"1.2.3.4, 5.6.7.8")], "client": ("10.0.0.9", 1234)}
    req = Request(scope)
    # Untrusted peer: the header is ignored, so it cannot be spoofed.
    assert _client_ip(req) == "10.0.0.9"
    saved = m.TRUSTED_PROXIES
    m.TRUSTED_PROXIES = ["10.0.0.0/8"]
    try:
        # Trusted proxy: the right-most address that is not a trusted proxy is the client.
        assert _client_ip(req) == "5.6.7.8"
        req2 = Request({"type": "http", "headers": [(b"x-forwarded-for", b"1.2.3.4, 10.0.0.5")], "client": ("10.0.0.9", 1)})
        assert _client_ip(req2) == "1.2.3.4"
    finally:
        m.TRUSTED_PROXIES = saved


def test_client_ip_no_forwarded():
    from starlette.requests import Request
    scope = {"type": "http", "headers": [], "client": ("9.10.11.12", 1234)}
    req = Request(scope)
    assert _client_ip(req) == "9.10.11.12"


def test_analyze_file_upload():
    headers = _auth_headers()
    sample = NGINX_MULTI.encode("utf-8")
    response = client.post(
        "/api/analyze",
        files={"file": ("test.log", sample, "text/plain")},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json()["log_type"] == "nginx_access"


# --- auth hardening ---------------------------------------------------------

def test_successful_logins_never_lock_out():
    from app.main import _auth_attempts
    _auth_attempts.clear()
    c = TestClient(app)
    for _ in range(10):
        assert c.post("/api/auth", json={"api_key": API_KEY}).status_code == 200
    _auth_attempts.clear()


def test_failed_logins_lock_out_and_say_when():
    from app.main import _auth_attempts
    from app.config import AUTH_MAX_ATTEMPTS
    _auth_attempts.clear()
    c = TestClient(app)
    for _ in range(AUTH_MAX_ATTEMPTS):
        assert c.post("/api/auth", json={"api_key": "wrong"}).status_code == 401
    r = c.post("/api/auth", json={"api_key": API_KEY})
    assert r.status_code == 429
    assert "Retry-After" in r.headers
    _auth_attempts.clear()


def test_spoofed_forwarded_for_does_not_bypass_limit():
    from app.main import _auth_attempts
    from app.config import AUTH_MAX_ATTEMPTS
    _auth_attempts.clear()
    c = TestClient(app)
    codes = [c.post("/api/auth", json={"api_key": "wrong"}, headers={"x-forwarded-for": f"9.9.9.{i}"}).status_code
             for i in range(AUTH_MAX_ATTEMPTS + 2)]
    assert codes[-1] == 429
    _auth_attempts.clear()


def test_non_ascii_key_is_rejected_not_500():
    from app.main import _auth_attempts
    _auth_attempts.clear()
    r = TestClient(app, raise_server_exceptions=False).post("/api/auth", json={"api_key": "clé-é"})
    assert r.status_code == 401
    _auth_attempts.clear()


def test_refresh_issues_new_token():
    r = client.post("/api/refresh", headers=_auth_headers())
    assert r.status_code == 200
    data = r.json()
    assert _verify_token(data["token"]) and data["expires_in"] == TOKEN_TTL
    assert TestClient(app).post("/api/refresh").status_code == 401


def test_session_reports_remaining_time_for_bearer():
    r = client.get("/api/session", headers=_auth_headers())
    assert r.status_code == 200 and 0 < r.json()["expires_in"] <= TOKEN_TTL


# --- limits -----------------------------------------------------------------

def test_oversized_body_rejected_with_413(monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "_BODY_LIMIT", 100)
    r = client.post("/api/analyze", json={"content": "x" * 500}, headers=_auth_headers())
    assert r.status_code == 413
    assert "MB" in r.json()["detail"]


def test_oversized_file_rejected_while_streaming(monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "MAX_UPLOAD_BYTES", 50)
    r = client.post("/api/analyze", files={"file": ("big.log", ("x" * 200).encode(), "text/plain")},
                    headers=_auth_headers())
    assert r.status_code == 413


def test_context_window_is_capped():
    r = client.post("/api/analyze", json={"content": "\n".join([NGINX_MULTI] * 50), "log_type": "nginx_access"},
                    headers=_auth_headers()).json()
    ctx = client.get(f"/api/context/{r['analysis_id']}/60?before=100000&after=100000", headers=_auth_headers()).json()
    assert len(ctx["context"]) <= 101


def test_cache_is_bounded(monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "MAX_CACHED_ANALYSES", 3)
    for _ in range(6):
        client.post("/api/analyze", json={"content": NGINX_MULTI, "log_type": "nginx_access"}, headers=_auth_headers())
    assert len(m._analysis_cache) <= 3


# --- time-range re-analysis ---------------------------------------------------

def test_reanalyze_time_window():
    lines = [f'10.0.0.1 - - [18/Jul/2025:{h:02d}:00:00 +0000] "GET /a HTTP/1.1" {500 if h >= 12 else 200} 1'
             for h in range(24)]
    r = client.post("/api/analyze", json={"content": "\n".join(lines), "log_type": "nginx_access"},
                    headers=_auth_headers()).json()
    assert r["parsed"] == 24
    f = client.post(f"/api/reanalyze/{r['analysis_id']}", json={"time_from": "2025-07-18T12:00", "time_to": "2025-07-18T14:00"},
                    headers=_auth_headers()).json()
    assert f["parsed"] == 3
    assert f["time_filter"] == {"from": "2025-07-18T12:00", "to": "2025-07-18T14:00"}
    assert f["parent_analysis_id"] == r["analysis_id"]
    # the new analysis supports context lookups too
    assert client.get(f"/api/context/{f['analysis_id']}/0", headers=_auth_headers()).status_code == 200


def test_reanalyze_file_upload_keeps_shared_file():
    import os, app.main as m
    lines = "\n".join(f'10.0.0.1 - - [18/Jul/2025:{h:02d}:00:00 +0000] "GET /a HTTP/1.1" 200 1' for h in range(10))
    r = client.post("/api/analyze", files={"file": ("a.log", lines.encode(), "text/plain")}, headers=_auth_headers()).json()
    f = client.post(f"/api/reanalyze/{r['analysis_id']}", json={"time_from": "2025-07-18T05:00"}, headers=_auth_headers()).json()
    assert f["parsed"] == 5
    path = m._analysis_cache[f["analysis_id"]]["tmp_path"]
    m._evict(r["analysis_id"])
    assert os.path.exists(path)  # still used by the filtered analysis
    m._evict(f["analysis_id"])
    assert not os.path.exists(path)


def test_reanalyze_validation():
    r = client.post("/api/analyze", json={"content": NGINX_MULTI, "log_type": "nginx_access"}, headers=_auth_headers()).json()
    aid = r["analysis_id"]
    assert client.post(f"/api/reanalyze/{aid}", json={"time_from": "yesterday"}, headers=_auth_headers()).status_code == 400
    assert client.post(f"/api/reanalyze/{aid}", json={"time_from": "2025-07-19", "time_to": "2025-07-18"}, headers=_auth_headers()).status_code == 400
    assert client.post("/api/reanalyze/nope", json={}, headers=_auth_headers()).status_code == 404


# --- correlation ordering -------------------------------------------------------

def test_correlate_orders_syslog_by_real_time():
    access = '1.2.3.4 - - [10/Oct/2023:13:55:40 +0000] "GET /a HTTP/1.1" 500 12 "-" "x"'
    sys_early = 'Oct 10 13:55:30 host sshd[1]: Failed password for root from 1.1.1.1 port 22 ssh2'
    sys_late = 'Oct 10 13:55:50 host sshd[1]: Failed password for root from 1.1.1.1 port 22 ssh2'
    r = client.post("/api/analyze-correlate", json={"files": [
        {"name": "access", "content": access + "\n" + access},
        {"name": "auth", "content": sys_early + "\n" + sys_late},
    ]}, headers=_auth_headers()).json()
    order = [(e["type"], e["timestamp"]) for e in r["correlation"]["timeline"]]
    assert order[0] == ("syslog", "2023-10-10T13:55:30")
    assert order[-1] == ("syslog", "2023-10-10T13:55:50")


def test_gzip_upload_is_decompressed():
    import gzip as gz
    r = client.post("/api/analyze", files={"file": ("a.log.gz", gz.compress(NGINX_MULTI.encode()), "application/gzip")},
                    headers=_auth_headers())
    assert r.status_code == 200
    assert r.json()["parsed"] == 3


def test_corrupt_gzip_upload_is_400():
    r = client.post("/api/analyze", files={"file": ("a.log.gz", b"\x1f\x8b\x08garbage", "application/gzip")},
                    headers=_auth_headers())
    assert r.status_code == 400
