# LogLens

Lightweight, self-hosted log analysis portal. Paste or upload log files and get instant interactive reports with charts, metrics, anomaly detection, and cross-references — nothing stored on disk.

## Screenshots

| Log Analysis | Interactive Report |
| :-: | :-: |
| ![Log Analysis](screenshots/analysis.svg) | ![Interactive Report](screenshots/report.svg) |

## Features

### Analysis
- **7 log families, dozens of formats** — web access (nginx, Apache, Traefik, HAProxy, AWS ALB/ELB, Envoy/Istio, Squid, IIS, JSON access logs), web server errors (nginx, Apache, PHP-FPM), containers (Docker/K8s), syslog/auth/journald, application logs (JSON loggers, logfmt, Spring, Python, log4j, Go/klog, MySQL, Redis), PostgreSQL (incl. RDS prefixes) and CSV
- **What to fix first** — the top critical/warning findings, health, error rate and busiest hour at the top of every report
- **Time-window filtering** — zoom into an incident; the whole report is recalculated for the chosen window
- **Compare with the previous run** — entries, errors, error rate and P95 against the last report of the same log type, plus new and resolved problems
- **Compressed uploads** — single-file uploads may be `.gz`
- **Auto-Detection** — identifies log type automatically with confidence scoring; configurable sample size
- **Anomaly Detection** — 11 anomaly types for syslog: kernel warnings, kernel oops/RIP, service failures, display server crashes, application errors, network issues, security events, hardware faults, OOM, livepatch failures, filesystem errors
- **Kernel Trace Grouping** — collapses kernel call trace continuation lines into parent entries
- **Error Fingerprinting** — groups similar errors by pattern for quick triage
- **Severity Extraction** — parses severity from message content (`level=error`, `WARNING:`, etc.)
- **Service Category Classification** — categorizes processes into kernel, system, network, security, cron, mail, package, monitoring, desktop
- **Batch Comparison** — upload multiple files side-by-side with per-file and cross-reference views
- **Cross-Reference** — merges entries from multiple log sources into a unified timeline
- **Raw Log Browser** — click any error or incident to jump to the exact source line

### Large File Support
- **Streaming Architecture** — parses files line-by-line from disk without loading the entire file into memory
- **Entry Cap** — stores up to 200,000 entry objects in memory while counting all lines in summary statistics
- **Upload limit** — 500 MB per request by default (`LOGS_PORTAL_MAX_UPLOAD_MB`), enforced before and while reading
- **Bounded cache** — at most 8 analyses (5-minute TTL) are kept for context lookups and time filtering
- **File Cleanup** — temporary upload files are automatically deleted after analysis or from cache expiry
- **Thread Pool** — blocking parse calls run in `asyncio.to_thread()` to keep the event loop responsive

### Reports & Export
- **Interactive Reports** — timeline charts, status distribution, endpoint performance, IP analysis, hourly aggregation
- **Anomaly Summary Cards** — total anomalies, anomaly types, kernel warnings, errors, warnings, auth failures
- **Anomaly Charts** — anomaly types (donut), anomaly timeline (hourly bar), category distribution, severity breakdown
- **Anomaly Tables** — detected anomaly samples with descriptions, grouped fingerprint table
- **PDF Export** — landscape A3 reports with full charts and tables
- **CSV Export** — tabular export of report data for spreadsheets
- **JSON Export** — machine-readable report data
- **HTML Export** — self-contained report file that opens offline
- **Copy Summary** — plain-text summary copied to the clipboard for team chat and incident reports

### UX
- **Session Labels** — name your analysis runs for easy retrieval
- **Report History** — all past analyses saved locally in your browser (IndexedDB); "Copy Local Link" reopens a report in the same browser
- **Session warning** — a 5-minute countdown with "Stay signed in" before the session expires
- **Accessible** — labelled controls, keyboard-operable tabs, sections and dialogs, live status messages
- **Search & Filter** — full-text search across all tables, click-to-filter, column sorting
- **Collapsible Sections** — expand/collapse report sections for faster navigation
- **Browser Notifications** — get notified when analysis completes
- **Dark / Light Theme** — automatic system preference detection with manual toggle
- **IP Exclusion** — filter out known IPs before analysis
- **Performance Thresholds** — configurable slow/critical thresholds per analysis
- **Percentile Metrics (P50 / P95 / P99)** — median, tail latency, and max response time
- **Server-Side Cache** — 5-minute TTL cache with UUID keys for context lookups

## Supported Log Types

| Parser | Format | Key Features |
|--------|--------|--------------|
| **Web Access** | nginx/Apache common, combined and vhost; IPv6; Traefik; HAProxy; AWS ALB/ELB; Envoy/Istio; Squid; IIS W3C; JSON access logs (nginx, Caddy, Traefik, GCP, Cloudflare, Kong) | Per-IP and per-endpoint errors, peak hours, proxy termination/flag findings, 5xx-aware health |
| **Web Server Error** | nginx, Apache 2.2/2.4 (AH codes), PHP-FPM | Errors grouped by cause with suggested fixes, per-upstream breakdown |
| **Container** | Docker, Kubernetes (CRI), journald, and app formats inside containers | Leading-level detection, stack-trace folding, restart/OOM hints |
| **Syslog / Auth** | BSD syslog, RFC 5424, `<PRI>` prefixes, ISO/journald timestamps, `auth.log` | Brute-force and success-after-failure findings, systemd/OOM/filesystem errors, anomaly detection, kernel trace grouping |
| **Application** | JSON loggers (pino, ECS, Serilog, MongoDB…), logfmt, Spring Boot, Python/gunicorn, log4j, Go/klog, MySQL, Redis | Endpoint templating, exceptions, stack-trace folding, loggers |
| **PostgreSQL** | stderr/csv logs with most `log_line_prefix` styles, incl. AWS RDS | Error categories (deadlock, connection limit, auth, constraints), failing statements, slow queries, checkpoints |
| **CSV / Tabular** | Any CSV file with header row | Auto-maps 50+ column name variants; level or HTTP status ≥ 400 counts as a failure |

## Quick Start

### Docker (recommended)

```bash
# Clone and configure
git clone https://github.com/sario120/LogLens.git
cd LogLens
cp .env.example .env

# Generate random values (run once per key, and once for the secret)
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# In .env set LOGS_PORTAL_API_KEYS=alice:<key>,ops-team:<key> and LOGS_PORTAL_SECRET=<secret>

# Start
docker compose up -d --build
```

Open **http://localhost:8600** and sign in with one of the keys from your `.env`.

### Local (venv)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env with your values

python run.py
```

## Configuration

All settings are controlled via environment variables. See [`.env.example`](.env.example) for the full list with descriptions.

| Variable | Default | Description |
|----------|---------|-------------|
| `LOGS_PORTAL_API_KEYS` | *(one of these two is required)* | Named login keys: `name:key,name:key` (one per person or team) |
| `LOGS_PORTAL_API_KEY` | *(optional)* | Single login key; signs in as `default`. Can be combined with `LOGS_PORTAL_API_KEYS` |
| `LOGS_PORTAL_SECRET` | *(required)* | HMAC signing secret for session tokens |
| `LOGS_PORTAL_HOST` | `0.0.0.0` | Bind address |
| `LOGS_PORTAL_PORT` | `8600` | Listen port |
| `LOGS_PORTAL_WORKERS` | `1` | Uvicorn worker count — keep at 1 (analyses and the login limiter are in process memory) |
| `LOGS_PORTAL_TRUSTED_PROXIES` | *(empty)* | Reverse proxies (IP/CIDR) allowed to set `X-Forwarded-For`; empty = header ignored |
| `LOGS_PORTAL_AUTH_MAX_ATTEMPTS` | `3` | Failed login attempts per IP before lockout (successful logins never count) |
| `LOGS_PORTAL_AUTH_WINDOW_SECONDS` | `300` | Lockout duration (seconds) |
| `LOGS_PORTAL_UPLOAD_CHUNK_KB` | `1024` | Upload chunk size (KB) |
| `LOGS_PORTAL_MAX_UPLOAD_MB` | `500` | Largest accepted upload per request (MB); `.gz` may expand to 10× |
| `LOGS_PORTAL_TOKEN_TTL` | `3600` | Session token lifetime (seconds) |
| `LOGS_PORTAL_SLOW_THRESHOLD` | `10.0` | Slow request threshold (seconds) |
| `LOGS_PORTAL_CRITICAL_THRESHOLD` | `30.0` | Critical request threshold (seconds) |
| `LOGS_PORTAL_DETECT_SAMPLE_SIZE` | `50` | Lines sampled for auto-detection |
| `LOGS_PORTAL_MAX_STORED_ENTRIES` | `200000` | Max entry objects held in memory per analysis |
| `LOGS_PORTAL_MAX_CACHED_ANALYSES` | `8` | Analyses kept for context lookups and time filtering (5-minute TTL, oldest dropped first) |

The server **will not start** if no login key is set, if `LOGS_PORTAL_SECRET` is missing or left at its default, or if the key list is malformed (a repeated name or key, a name with other characters, or a placeholder value).

### Login keys

Give each person or team their own key so access can be traced and revoked one at a time:

```
LOGS_PORTAL_API_KEYS=alice:3vQ...,bob:Xk9...,ops-team:p2L...
```

- Every key gives the same access; the name is only for identification.
- The signed-in name is shown in the header and logged on every sign-in (`Sign-in as 'alice' from 10.0.0.5`); failed attempts are logged with the client address.
- To revoke a key, remove its entry and restart. Sessions already opened with it stop working at once, because each session token records the key it came from.
- Existing setups with only `LOGS_PORTAL_API_KEY` keep working; that key signs in as `default`.

## Security

- **No persistent storage** — uploads go to a temporary file that is deleted when the analysis leaves the cache (at most 5 minutes); reports are kept only in the user's browser
- **HMAC session tokens** — signed server-side, httponly cookies, no JWT library needed; refreshable with `/api/refresh`
- **Rate limiting** — per-IP lockout after failed auth attempts only; `X-Forwarded-For` is trusted only from configured proxies
- **Upload limits** — oversized requests are rejected with `413` before the body is read
- **Hardened container** — runs as a non-root user; security headers (`nosniff`, `DENY` framing, same-origin referrer) on every response
- **No external dependencies at runtime** — all JS/CSS/fonts are self-hosted, zero CDN calls
- **Configurable resource limits** — Docker deployment capped at 1 GB / 1 CPU by default
- **Input validation** — Pydantic models for auth, typed API key validation

## Architecture

```
logs_portal/
├── app/
│   ├── main.py              # FastAPI app — auth, rate limiting, upload, analysis endpoints
│   ├── config.py             # Environment variable loading and startup validation
│   ├── version.py            # Version string
│   ├── parsers/              # Log format parsers
│   │   ├── base.py           # Base parser: streaming, entry cap, filters (IP, time window), context
│   │   ├── access_formats.py # Web access formats (CLF, HAProxy, ALB, Envoy, IIS, JSON…)
│   │   ├── app_formats.py    # Application formats (JSON loggers, logfmt, Spring, Python, klog…)
│   │   ├── nginx_access.py   # Web access logs
│   │   ├── nginx_error.py    # Web server error logs (nginx, Apache, PHP-FPM)
│   │   ├── container.py
│   │   ├── syslog.py         # Anomaly detection, auth findings, kernel traces
│   │   ├── api_backend.py    # Application logs
│   │   ├── postgres.py       # Error categories, slow queries, checkpoints, locks
│   │   └── csv_parser.py     # Auto-mapping, adaptive report, streaming
│   └── analyzers/
│       ├── report.py         # Log type detection and analysis entry points
│       ├── common_findings.py# Shared findings, health and peak-hour helpers
│       └── nginx_findings.py
├── templates/
│   └── index.html            # Single-page Alpine.js markup
├── static/
│   ├── js/app.js             # Alpine stores and the analyzer component
│   ├── js/charts.js          # Chart.js rendering
│   ├── js/storage.js         # IndexedDB report history
│   └── css/                  # Tailwind build (app.css) and theme tokens (theme.css)
├── docs/remote-logs.md       # Design doc for remote log analysis
├── tests/                    # 400+ tests, ~89% coverage
├── .github/workflows/        # CI: tests, coverage gate, Docker build
├── Dockerfile                # Python 3.12-slim, ~240 MB image
├── docker-compose.yml        # Production-ready service definition
├── requirements.txt          # Python dependencies
├── run.py                    # Local development server
├── .env.example              # Configuration template
├── CONTRIBUTING.md           # Development guidelines
└── CODE_OF_CONDUCT.md        # Community guidelines
```

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/auth` | No | Authenticate with API key, receive session token |
| `POST` | `/api/logout` | No | Clear the session cookie |
| `GET` | `/api/session` | No | Check if current session is valid and how long it has left |
| `POST` | `/api/refresh` | Yes | Exchange a valid session token for a fresh one |
| `POST` | `/api/analyze` | Yes | Analyze a single log (JSON body or file upload, `.gz` accepted) |
| `POST` | `/api/reanalyze/{analysis_id}` | Yes | Re-run a cached analysis for a time window (`time_from`, `time_to`) |
| `GET` | `/api/context/{analysis_id}/{entry_idx}` | Yes | Raw log lines around an entry (`before`/`after`, max 50) |
| `POST` | `/api/analyze-batch` | Yes | Analyze multiple log files in one request |
| `POST` | `/api/analyze-correlate` | Yes | Cross-reference multiple log sources into a unified timeline |
| `GET` | `/` | No | Web interface |

## Remote Log Analysis

LogLens can analyze logs from remote servers without storing them. Use the API directly via `curl`, or deploy a lightweight agent script via cron. See [`docs/remote-logs.md`](docs/remote-logs.md) for the full design document and all available commands.

### Quick Example

```bash
# Authenticate
TOKEN=$(curl -s -X POST https://your-server:8600/api/auth \
  -H "Content-Type: application/json" \
  -d '{"api_key":"YOUR_KEY"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# Ship a log file and get the report
curl -s -X POST https://your-server:8600/api/analyze \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(python3 -c "import json; print(json.dumps({'content': open('/var/log/nginx/access.log').read()}))")" \
  | python3 -m json.tool
```

### Supported Approaches

| Approach | Setup | Use Case |
|----------|-------|----------|
| **curl one-liner** | None | Ad-hoc analysis from any server |
| **Agent script + cron** | SCP a bash script | Automated periodic collection across many servers |
| **rsyslog / fluentbit** | Daemon config on each server | Real-time streaming (requires additional LogLens endpoint) |

## Testing

```bash
source venv/bin/activate
python -m pytest tests/ -x -q          # Run all tests (CI runs these on every push and PR)
coverage run -m pytest                 # With coverage report
coverage report --fail-under=80        # Enforce 80% minimum
```

## License

Released under the [GNU General Public License v3.0](LICENSE).
