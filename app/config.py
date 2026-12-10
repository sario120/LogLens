import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

# --- Auth ---
KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
DEFAULT_KEY_NAME = "default"
_PLACEHOLDER_KEYS = {"changeme", "your-secure-api-key-here"}


def parse_api_keys(single: str | None, multi: str | None) -> dict[str, str]:
    """Login keys by name.

    `multi` is "name:key,name:key" (LOGS_PORTAL_API_KEYS); `single` (LOGS_PORTAL_API_KEY) is an
    unnamed key that signs in as "default". Raises ValueError on a malformed or ambiguous list.
    """
    keys: dict[str, str] = {}
    if single and single.strip():
        keys[DEFAULT_KEY_NAME] = single.strip()
    for item in (multi or "").split(","):
        item = item.strip()
        if not item:
            continue
        name, sep, key = item.partition(":")
        name, key = name.strip(), key.strip()
        if not sep or not key:
            raise ValueError(f"entry {name or item!r} must look like name:key")
        if not KEY_NAME_RE.match(name):
            raise ValueError(f"key name {name!r} may only use letters, digits, '_', '.' or '-' (max 64)")
        if name in keys:
            raise ValueError(f"key name {name!r} is used more than once"
                             + (" (LOGS_PORTAL_API_KEY already signs in as 'default')" if name == DEFAULT_KEY_NAME else ""))
        if key in keys.values():
            raise ValueError(f"key for {name!r} is the same as another key")
        keys[name] = key
    placeholder = [n for n, k in keys.items() if k in _PLACEHOLDER_KEYS]
    if placeholder:
        raise ValueError(f"key(s) {', '.join(placeholder)} still use a placeholder value")
    return keys


try:
    API_KEYS = parse_api_keys(os.getenv("LOGS_PORTAL_API_KEY"), os.getenv("LOGS_PORTAL_API_KEYS"))
except ValueError as exc:
    print(f"[FATAL] Invalid login keys: {exc}", file=sys.stderr)
    sys.exit(1)
if not API_KEYS:
    print("[FATAL] Refusing to start — set LOGS_PORTAL_API_KEYS (name:key,...) or LOGS_PORTAL_API_KEY", file=sys.stderr)
    sys.exit(1)
# The first configured key; kept for callers that need a single one.
API_KEY = next(iter(API_KEYS.values()))

SECRET_KEY = os.getenv("LOGS_PORTAL_SECRET", "internal-portal-secret-change-in-prod")

# --- Server ---
HOST = os.getenv("LOGS_PORTAL_HOST", "0.0.0.0")
PORT = int(os.getenv("LOGS_PORTAL_PORT", "8600"))
# Analyses, the context cache and the login rate limiter live in process memory, so keep this at 1:
# with more workers a request can land on a process that never saw the analysis.
WORKERS = int(os.getenv("LOGS_PORTAL_WORKERS", "1"))

# Reverse proxies (IPs or CIDRs, comma separated) whose X-Forwarded-For header is trusted.
# Empty (default): the header is ignored, so clients cannot spoof their address.
TRUSTED_PROXIES = [p.strip() for p in os.getenv("LOGS_PORTAL_TRUSTED_PROXIES", "").split(",") if p.strip()]

# --- Rate limiting ---
AUTH_MAX_ATTEMPTS = int(os.getenv("LOGS_PORTAL_AUTH_MAX_ATTEMPTS", "3"))
AUTH_WINDOW_SECONDS = int(os.getenv("LOGS_PORTAL_AUTH_WINDOW_SECONDS", "300"))

# --- Upload ---
UPLOAD_CHUNK_SIZE = int(os.getenv("LOGS_PORTAL_UPLOAD_CHUNK_KB", "1024")) * 1024
# Largest accepted upload (file, paste or batch request body), in megabytes.
MAX_UPLOAD_MB = int(os.getenv("LOGS_PORTAL_MAX_UPLOAD_MB", "500"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

# --- Token ---
TOKEN_TTL = int(os.getenv("LOGS_PORTAL_TOKEN_TTL", "3600"))

# --- Performance thresholds (seconds) ---
SLOW_THRESHOLD = float(os.getenv("LOGS_PORTAL_SLOW_THRESHOLD", "10.0"))
CRITICAL_THRESHOLD = float(os.getenv("LOGS_PORTAL_CRITICAL_THRESHOLD", "30.0"))

# --- Auto-detection ---
DETECT_SAMPLE_SIZE = int(os.getenv("LOGS_PORTAL_DETECT_SAMPLE_SIZE", "50"))

# --- Memory optimization ---
# Max entry objects kept in memory for detail tables/charts.
# ALL lines are still counted in summary stats; entries beyond this cap
# are counted but not stored (keeps memory flat for huge files).
MAX_STORED_ENTRIES = int(os.getenv("LOGS_PORTAL_MAX_STORED_ENTRIES", "200000"))
# Analyses kept for context lookups and time-range re-analysis (oldest evicted first, 5-minute TTL).
MAX_CACHED_ANALYSES = int(os.getenv("LOGS_PORTAL_MAX_CACHED_ANALYSES", "8"))

_INSECURE_DEFAULTS = {
    "LOGS_PORTAL_SECRET": "internal-portal-secret-change-in-prod",
}
_insecure = []
for env_var, default in _INSECURE_DEFAULTS.items():
    if os.getenv(env_var) is None or os.getenv(env_var) == default:
        _insecure.append(env_var)
if _insecure:
    print(f"[FATAL] Refusing to start — set these env vars to non-default values: {', '.join(_insecure)}", file=sys.stderr)
    sys.exit(1)
