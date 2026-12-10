import asyncio
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
import uuid
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, Request, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app.config import (
    API_KEYS, SECRET_KEY, TOKEN_TTL, UPLOAD_CHUNK_SIZE, MAX_UPLOAD_BYTES, MAX_UPLOAD_MB,
    AUTH_MAX_ATTEMPTS, AUTH_WINDOW_SECONDS, MAX_CACHED_ANALYSES, TRUSTED_PROXIES, DEFAULT_KEY_NAME,
)
from app.analyzers.report import parse_and_analyze, parse_and_analyze_file
from app.parsers.base import iso_ts
from app.version import __version__

# A child of uvicorn's logger, so sign-in events reach the server log without extra setup.
auth_log = logging.getLogger("uvicorn.error.auth")

app = FastAPI(title="LogLens", version=__version__, docs_url=None, redoc_url=None)

BASE = Path(__file__).resolve().parent.parent
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE / "templates"))


def _asset_version() -> str:
    """Short hash of the app's own static files, appended to their URLs so browsers fetch new builds."""
    h = hashlib.sha256(__version__.encode())
    for rel in ("js/app.js", "js/charts.js", "js/storage.js", "css/theme.css", "css/app.css"):
        try:
            h.update((BASE / "static" / rel).read_bytes())
        except OSError:
            pass
    return h.hexdigest()[:10]


ASSET_VERSION = _asset_version()

_TOO_LARGE = f"Upload too large — the limit is {MAX_UPLOAD_MB} MB (LOGS_PORTAL_MAX_UPLOAD_MB)"
# Multipart framing and form fields add a little on top of the file itself.
_BODY_LIMIT = MAX_UPLOAD_BYTES + 1024 * 1024


@app.middleware("http")
async def _limit_body_size(request: Request, call_next):
    """Reject oversized uploads before the body is read (file, paste and batch requests alike)."""
    if request.method == "POST" and request.url.path.startswith("/api/"):
        try:
            length = int(request.headers.get("content-length", "0"))
        except ValueError:
            length = 0
        if length > _BODY_LIMIT:
            return JSONResponse({"detail": _TOO_LARGE}, status_code=413)
    return await call_next(request)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response

# --- analysis context cache (5 min TTL, at most MAX_CACHED_ANALYSES entries) ---
# id -> {"parser": BaseParser, "ts": float, "tmp_path": str|None, "log_type": str, "skip": list, "th": dict}
# Process-local: run a single worker (see LOGS_PORTAL_WORKERS) so every request sees the same cache.
_analysis_cache: dict[str, dict] = {}
_CACHE_TTL = 300  # 5 minutes
_CACHE_CLEANUP_INTERVAL = 60
_last_cache_cleanup: float = time.time()

# --- analysis context cache ---
def _cleanup_analysis_cache():
    global _last_cache_cleanup
    now = time.time()
    if now - _last_cache_cleanup < _CACHE_CLEANUP_INTERVAL:
        return
    _last_cache_cleanup = now
    expired = [aid for aid, entry in _analysis_cache.items() if now - entry["ts"] > _CACHE_TTL]
    for aid in expired:
        _evict(aid)


def _evict(aid: str) -> None:
    entry = _analysis_cache.pop(aid, None)
    tmp = entry and entry.get("tmp_path")
    # A time-range re-analysis shares its parent's upload; delete the file only when no entry uses it.
    if tmp and os.path.exists(tmp) and not any(e.get("tmp_path") == tmp for e in _analysis_cache.values()):
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _cache_analysis(parser, report: dict, tmp_path: str | None = None, log_type: str | None = None,
                    skip: list | None = None, th: dict | None = None) -> str:
    _cleanup_analysis_cache()
    while len(_analysis_cache) >= max(1, MAX_CACHED_ANALYSES):
        _evict(min(_analysis_cache, key=lambda k: _analysis_cache[k]["ts"]))
    analysis_id = uuid.uuid4().hex[:16]
    _analysis_cache[analysis_id] = {"parser": parser, "ts": time.time(), "tmp_path": tmp_path,
                                    "log_type": log_type or report.get("detected_type") or report.get("log_type"),
                                    "skip": skip or [], "th": th or {}}
    return analysis_id


# --- rate limiter: per-IP, sliding window ---
_auth_attempts: dict[str, list[float]] = defaultdict(list)
_last_cleanup: float = time.time()
_CLEANUP_INTERVAL = 60


def _cleanup_rate_limiters():
    global _last_cleanup
    now = time.time()
    if now - _last_cleanup < _CLEANUP_INTERVAL:
        return
    _last_cleanup = now
    stale = [ip for ip, ts_list in _auth_attempts.items()
             if not ts_list or now - ts_list[-1] > AUTH_WINDOW_SECONDS * 2]
    for ip in stale:
        del _auth_attempts[ip]


def _rate_limit_auth(ip: str) -> None:
    """Refuse an IP that has had AUTH_MAX_ATTEMPTS failed logins within the window.
    Only failures count (see _record_auth_failure), so signing in again never locks anyone out."""
    _cleanup_rate_limiters()
    now = time.time()
    _auth_attempts[ip] = [t for t in _auth_attempts[ip] if now - t < AUTH_WINDOW_SECONDS]
    if len(_auth_attempts[ip]) >= AUTH_MAX_ATTEMPTS:
        wait = int(AUTH_WINDOW_SECONDS - (now - _auth_attempts[ip][0])) + 1
        raise HTTPException(status_code=429, detail=f"Too many failed attempts — try again in {wait}s",
                            headers={"Retry-After": str(wait), "X-Auth-Attempts-Left": "0"})


def _record_auth_failure(ip: str) -> None:
    _auth_attempts[ip].append(time.time())


def _sign_token(token_id: str, ts: int) -> str:
    payload = f"{token_id}:{ts}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _token_key_name(token: str) -> str:
    """Name of the login key a token was issued for ("name~id"); tokens without one belong to "default"."""
    token_id = token.split(":", 1)[0]
    return token_id.split("~", 1)[0] if "~" in token_id else DEFAULT_KEY_NAME


def _verify_token(token: str) -> bool:
    try:
        token_id, ts_str, sig = token.split(":", 2)
        ts = int(ts_str)
        if time.time() - ts > TOKEN_TTL:
            return False
        expected_payload = f"{token_id}:{ts_str}"
        expected = hmac.new(SECRET_KEY.encode(), expected_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False
        # A key removed from the configuration ends its sessions at the next restart.
        return _token_key_name(token) in API_KEYS
    except (ValueError, KeyError):
        return False


def _require_auth(request: Request) -> str | None:
    return None if _request_token(request) else "unauthorized"


def _is_trusted_proxy(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for net in TRUSTED_PROXIES:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def _client_ip(request: Request) -> str:
    """The caller's address. X-Forwarded-For is used only when the direct peer is a trusted proxy,
    and then the right-most address not belonging to a trusted proxy wins (the left part is client-supplied)."""
    peer = request.client.host if request.client else "unknown"
    forwarded = request.headers.get("x-forwarded-for", "")
    if not forwarded or not _is_trusted_proxy(peer):
        return peer
    hops = [h.strip() for h in forwarded.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _is_trusted_proxy(hop):
            return hop
    return hops[0] if hops else peer


def _match_key(given: str) -> str | None:
    """Name of the configured key equal to `given`, or None. Every key is compared, so timing
    does not reveal which one (or how many) exist."""
    given_b = given.encode("utf-8")  # compare_digest only accepts ASCII str; bytes handle any input
    found = None
    for name, key in API_KEYS.items():
        if hmac.compare_digest(given_b, key.encode("utf-8")):
            found = name
    return found


def _key_matches(given: str) -> bool:
    return _match_key(given) is not None


def _session_response(request: Request, key_name: str) -> JSONResponse:
    """A fresh signed token for `key_name`, returned in the body and set as the session cookie."""
    token = _sign_token(f"{key_name}~{uuid.uuid4().hex}", int(time.time()))
    response = JSONResponse({"token": token, "expires_in": TOKEN_TTL, "key_name": key_name})
    response.set_cookie("loglens_token", token, httponly=True, samesite="strict", max_age=TOKEN_TTL,
                        secure=request.url.scheme == "https")
    return response


def _token_remaining(token: str) -> int:
    try:
        return max(0, TOKEN_TTL - (int(time.time()) - int(token.split(":", 2)[1])))
    except (ValueError, IndexError):
        return 0


def _request_token(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and _verify_token(auth[7:]):
        return auth[7:]
    cookie = request.cookies.get("loglens_token")
    if cookie and _verify_token(cookie):
        return cookie
    return None


class AuthBody(BaseModel):
    api_key: str


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "version": ASSET_VERSION,
                                                     "max_upload_mb": MAX_UPLOAD_MB,
                                                     "session_minutes": max(1, TOKEN_TTL // 60),
                                                     "auth_window_seconds": AUTH_WINDOW_SECONDS})


@app.post("/api/auth")
async def authenticate(request: Request, body: AuthBody):
    ip = _client_ip(request)
    _rate_limit_auth(ip)

    key_name = _match_key(body.api_key.strip())
    if key_name is None:
        _record_auth_failure(ip)
        auth_log.warning("Failed sign-in from %s", ip)
        left = max(0, AUTH_MAX_ATTEMPTS - len(_auth_attempts[ip]))
        if AUTH_WINDOW_SECONDS % 60 == 0:
            n, unit = AUTH_WINDOW_SECONDS // 60, "minute"
        else:
            n, unit = AUTH_WINDOW_SECONDS, "second"
        if left:
            detail = (f"Invalid access key. {left} attempt{'s' if left != 1 else ''} left "
                      f"before a {n}-{unit} pause.")
        else:
            detail = f"Invalid access key. Sign-in is paused for {n} {unit}{'s' if n != 1 else ''}."
        headers = {"X-Auth-Attempts-Left": str(left)}
        if not left:
            headers["Retry-After"] = str(AUTH_WINDOW_SECONDS)
        raise HTTPException(status_code=401, detail=detail, headers=headers)
    auth_log.info("Sign-in as %r from %s", key_name, ip)
    return _session_response(request, key_name)


@app.post("/api/refresh")
async def refresh_session(request: Request):
    """Swap a still-valid session token for a fresh one (the "Stay signed in" button)."""
    token = _request_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return _session_response(request, _token_key_name(token))


@app.post("/api/logout")
async def logout(request: Request):
    response = JSONResponse({"ok": True})
    secure = request.url.scheme == "https"
    response.delete_cookie("loglens_token", secure=secure)
    return response


@app.get("/api/health")
async def health():
    """Unauthenticated liveness check (used by the sign-in page and container health checks)."""
    return {"status": "ok", "version": __version__}


@app.get("/api/session")
async def check_session(request: Request):
    token = _request_token(request)
    if token:
        return JSONResponse({"authenticated": True, "expires_in": _token_remaining(token),
                             "key_name": _token_key_name(token)})
    return JSONResponse({"authenticated": False}, status_code=401)


@app.post("/api/analyze")
async def analyze(request: Request, file: UploadFile = File(None), log_type: str = Form("auto"), exclude_ips: str = Form(""), slow_threshold: str = Form(""), critical_threshold: str = Form("")):
    auth_err = _require_auth(request)
    if auth_err:
        raise HTTPException(status_code=401, detail="Unauthorized")

    tmp_path = None
    skip = []
    if file:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".log", prefix="loglens_")
        written = 0
        try:
            with os.fdopen(tmp_fd, "wb") as tmp:
                while True:
                    chunk = await file.read(UPLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_UPLOAD_BYTES:
                        raise OverflowError
                    tmp.write(chunk)
        except OverflowError:
            os.unlink(tmp_path)
            raise HTTPException(status_code=413, detail=_TOO_LARGE)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise HTTPException(status_code=400, detail="Failed to read uploaded file")
        try:
            tmp_path = await asyncio.to_thread(_maybe_gunzip, tmp_path)
        except OverflowError:
            raise HTTPException(status_code=413, detail=f"Decompressed file is larger than {_GZIP_LIMIT // (1024 * 1024)} MB")
        except (OSError, EOFError):
            raise HTTPException(status_code=400, detail="The .gz file is corrupt or truncated")
        skip = [ip.strip() for ip in exclude_ips.split(",") if ip.strip()] if exclude_ips else []
    else:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="Invalid JSON body")
        raw = body.get("content", "") or ""
        if not isinstance(raw, str):
            raise HTTPException(status_code=400, detail="content must be a string")
        log_type = body.get("log_type", "auto")
        exclude_ips = body.get("exclude_ips", "")
        slow_threshold = body.get("slow_threshold", "")
        critical_threshold = body.get("critical_threshold", "")

        if not raw.strip():
            raise HTTPException(status_code=400, detail="No log content provided")

        skip = [ip.strip() for ip in exclude_ips.split(",") if ip.strip()] if exclude_ips else []

    # Per-request thresholds go straight to the parser; no shared global state is mutated.
    th = _thresholds(slow_threshold, critical_threshold)

    if file:
        report, parser = await asyncio.to_thread(parse_and_analyze_file, tmp_path, log_type, skip or None, True, **th)
    else:
        report, parser = await asyncio.to_thread(parse_and_analyze, raw, log_type, skip or None, True, **th)

    if report.get("error"):
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        return JSONResponse(report)
    analysis_id = _cache_analysis(parser, report, tmp_path=tmp_path, log_type=report.get("detected_type"), skip=skip, th=th)
    report["analysis_id"] = analysis_id
    report["slow_threshold"] = parser.slow_threshold
    report["critical_threshold"] = parser.critical_threshold
    return JSONResponse(report)


_GZIP_LIMIT = MAX_UPLOAD_BYTES * 10


def _maybe_gunzip(path: str) -> str:
    """If the upload is gzip-compressed, decompress it to a new temp file (bounded) and return that path."""
    with open(path, "rb") as f:
        if f.read(2) != b"\x1f\x8b":
            return path
    fd, out_path = tempfile.mkstemp(suffix=".log", prefix="loglens_")
    try:
        with gzip.open(path, "rb") as src, os.fdopen(fd, "wb") as dst:
            total = 0
            while True:
                chunk = src.read(UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > _GZIP_LIMIT:
                    raise OverflowError
                dst.write(chunk)
    except BaseException:
        os.unlink(out_path)
        os.unlink(path)
        raise
    os.unlink(path)
    return out_path


def _thresholds(slow, critical) -> dict:
    out = {}
    for key, val in (("slow_threshold", slow), ("critical_threshold", critical)):
        try:
            if val not in (None, ""):
                v = float(val)
                if v > 0:
                    out[key] = v
        except (TypeError, ValueError):
            pass
    return out


_MAX_CONTEXT_LINES = 50


class ReanalyzeBody(BaseModel):
    time_from: str = ""
    time_to: str = ""


_TS_INPUT = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}(:\d{2}(:\d{2})?)?)?$")


@app.post("/api/reanalyze/{analysis_id}")
async def reanalyze(analysis_id: str, body: ReanalyzeBody, request: Request):
    """Re-run a cached analysis restricted to a time window (same log type, exclusions and thresholds)."""
    if _require_auth(request):
        raise HTTPException(status_code=401, detail="Unauthorized")
    time_from = body.time_from.strip().replace(" ", "T")
    time_to = body.time_to.strip().replace(" ", "T")
    for v in (time_from, time_to):
        if v and not _TS_INPUT.match(v):
            raise HTTPException(status_code=400, detail="Times must look like YYYY-MM-DDTHH:MM")
    if time_from and time_to and time_from > time_to:
        raise HTTPException(status_code=400, detail="'From' must be before 'To'")
    _cleanup_analysis_cache()
    cached = _analysis_cache.get(analysis_id)
    if not cached:
        raise HTTPException(status_code=404, detail="This analysis has expired (kept 5 minutes) — run it again to filter by time")
    cached["ts"] = time.time()
    parser = cached["parser"]
    kw = dict(exclude_ips=cached["skip"] or None, return_parser=True, time_from=time_from or None,
              time_to=time_to or None, **cached["th"])
    if cached["tmp_path"]:
        report, new_parser = await asyncio.to_thread(parse_and_analyze_file, cached["tmp_path"], cached["log_type"], **kw)
    else:
        raw = "\n".join(parser._raw_lines)
        report, new_parser = await asyncio.to_thread(parse_and_analyze, raw, cached["log_type"], **kw)
    if report.get("error"):
        return JSONResponse(report)
    new_id = _cache_analysis(new_parser, report, tmp_path=cached["tmp_path"], log_type=cached["log_type"],
                             skip=cached["skip"], th=cached["th"])
    report["analysis_id"] = new_id
    report["parent_analysis_id"] = analysis_id
    report["slow_threshold"] = new_parser.slow_threshold
    report["critical_threshold"] = new_parser.critical_threshold
    return JSONResponse(report)


@app.get("/api/context/{analysis_id}/{entry_idx}")
async def get_context(analysis_id: str, entry_idx: int, request: Request, before: int = 5, after: int = 5):
    auth_err = _require_auth(request)
    if auth_err:
        raise HTTPException(status_code=401, detail="Unauthorized")
    _cleanup_analysis_cache()
    cached = _analysis_cache.get(analysis_id)
    if not cached:
        raise HTTPException(status_code=404, detail="Analysis not found or expired (5 min TTL)")
    before = max(0, min(before, _MAX_CONTEXT_LINES))
    after = max(0, min(after, _MAX_CONTEXT_LINES))
    context = cached["parser"].get_context(entry_idx, before=before, after=after)
    if "error" in context:
        raise HTTPException(status_code=400, detail=context["error"])
    return JSONResponse(context)


@app.post("/api/analyze-batch")
async def analyze_batch(request: Request):
    auth_err = _require_auth(request)
    if auth_err:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    files = body.get("files", [])
    log_type = body.get("log_type", "auto")
    exclude_ips = body.get("exclude_ips", "")
    label = body.get("label", "")
    slow_threshold = body.get("slow_threshold", "")
    critical_threshold = body.get("critical_threshold", "")

    if not files:
        raise HTTPException(status_code=400, detail="No files provided")

    skip = [ip.strip() for ip in exclude_ips.split(",") if ip.strip()] if exclude_ips else []

    # Per-request thresholds go straight to the parser; no shared global state is mutated.
    th = _thresholds(slow_threshold, critical_threshold)

    reports = []
    def _parse_batch():
        results = []
        for f in files:
            content = f.get("content", "")
            fname = f.get("name", "unknown")
            if not content.strip():
                results.append({"error": f"No content in {fname}", "filename": fname})
                continue
            r, p = parse_and_analyze(content, log_type, exclude_ips=skip or None, return_parser=True, **th)
            r["filename"] = fname
            results.append((r, p))
        return results
    results = await asyncio.to_thread(_parse_batch)
    for item in results:
        if isinstance(item, dict):
            reports.append(item)
        else:
            r, p = item
            if not r.get("error"):
                aid = _cache_analysis(p, r, log_type=r.get("detected_type"), skip=skip, th=th)
                r["analysis_id"] = aid
                r["slow_threshold"] = p.slow_threshold
                r["critical_threshold"] = p.critical_threshold
            reports.append(r)

    return JSONResponse({"reports": reports, "count": len(reports), "label": label})


@app.post("/api/analyze-correlate")
async def analyze_correlate(request: Request):
    auth_err = _require_auth(request)
    if auth_err:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    files = body.get("files", [])
    if not files:
        raise HTTPException(status_code=400, detail="No files provided")

    skip = []
    exclude_ips = body.get("exclude_ips", "")
    if exclude_ips:
        skip = [ip.strip() for ip in exclude_ips.split(",") if ip.strip()]

    th = _thresholds(body.get("slow_threshold", ""), body.get("critical_threshold", ""))

    parsed_files = []
    def _parse_correlate():
        results = []
        for f in files:
            content = f.get("content", "")
            fname = f.get("name", "unknown")
            log_type = f.get("log_type", "auto")
            if not content.strip():
                continue
            r, p = parse_and_analyze(content, log_type, exclude_ips=skip or None, return_parser=True, **th)
            if r.get("error"):
                continue
            r["filename"] = fname
            results.append({"report": r, "parser": p, "filename": fname})
        return results
    parsed_files = await asyncio.to_thread(_parse_correlate)

    if not parsed_files:
        raise HTTPException(status_code=400, detail="No valid logs to correlate")

    all_entries = []
    for pf in parsed_files:
        report = pf["report"]
        filename = pf["filename"]
        log_type = report.get("detected_type", "unknown")
        for i, entry in enumerate(report.get("_entries", [])):
            all_entries.append({
                "timestamp": entry.get("timestamp", ""),
                "type": log_type,
                "source": filename,
                "entry": entry,
                "line_num": report.get("_line_numbers", [])[i] if i < len(report.get("_line_numbers", [])) else 0,
            })

    # Syslog lines carry no year: borrow the most common year among the other sources' timestamps.
    years = defaultdict(int)
    for entry in all_entries:
        ts = str(entry["timestamp"] or "")
        if len(ts) >= 4 and ts[:4].isdigit():
            years[ts[:4]] += 1
    ref_year = max(years, key=years.get) if years else None
    for entry in all_entries:
        entry["timestamp"] = iso_ts(entry["timestamp"], ref_year)
        entry["_sort_key"] = entry["timestamp"] or "9999"  # undated events go last
    all_entries.sort(key=lambda x: x["_sort_key"])

    timeline = []
    for entry in all_entries:
        ts = entry["timestamp"]
        etype = entry["type"]
        source = entry["source"]
        e = entry["entry"]
        summary = _make_entry_summary(e, etype)
        timeline.append({
            "timestamp": ts,
            "type": etype,
            "source": source,
            "summary": summary,
            "entry": e,
        })

    type_counts = defaultdict(int)
    for entry in all_entries:
        type_counts[entry["type"]] += 1

    return JSONResponse({
        "correlation": {
            "timeline": timeline,
            "total_events": len(all_entries),
            "type_counts": dict(type_counts),
            "sources": [pf["filename"] for pf in parsed_files],
            "reports": [pf["report"] for pf in parsed_files],
        }
    })


def _make_entry_summary(entry: dict, log_type: str) -> str:
    if log_type == "nginx_access":
        return f"{entry.get('method', '?')} {entry.get('path', '?')} → {entry.get('status', '?')}"
    elif log_type == "nginx_error":
        return entry.get("message", str(entry)[:120])
    elif log_type == "syslog":
        return f"{entry.get('process', '?')}: {entry.get('message', str(entry)[:100])}"
    elif log_type == "container":
        return f"[{entry.get('stream', '?')}] {entry.get('message', entry.get('log', str(entry)[:100]))}"
    elif log_type == "api_backend":
        return f"{entry.get('level', '?')}: {entry.get('message', str(entry)[:100])}"
    elif log_type == "postgres":
        return f"{entry.get('level', '?')}: {entry.get('message', str(entry)[:100])}"
    return str(entry)[:120]
