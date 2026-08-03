# LogLens

Lightweight, self-hosted log analysis portal. Paste or upload log files and get instant interactive reports with charts, metrics, anomaly detection, and cross-references — nothing stored on disk.

## Screenshots

| Log Analysis | Interactive Report |
| :-: | :-: |
| ![Log Analysis](screenshots/analysis.svg) | ![Interactive Report](screenshots/report.svg) |

## Features

### Analysis
- **7 Log Parsers** — nginx access/error, container (Docker/K8s), syslog/auth.log, API backend (JSON/structured), PostgreSQL, CSV/tabular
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
- **Text Summary** — plain-text export for team chat and incident reports

### UX
- **Session Labels** — name your analysis runs for easy retrieval
- **Report History** — all past analyses saved locally in your browser (IndexedDB)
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
| **Nginx Access** | Combined, combined+json, with optional upstream timing fields | Hourly aggregation, endpoint performance, response time scatter plots |
| **Nginx Error** | Standard nginx error log | Error sampling, client IP extraction |
| **Container** | Docker, Kubernetes, systemd-journald, generic `timestamp level message` | Stream distribution (stdout/stderr) |
| **Syslog / Auth** | BSD syslog, rsyslog, `/var/log/auth.log` | Anomaly detection (11 types), kernel trace grouping, error fingerprinting, severity extraction, service categorization |
| **API Backend** | JSON-lines, `timestamp level [component] message`, and structured formats | Query normalization, endpoint details |
| **PostgreSQL** | Standard CSV and stderr log format | Query normalization, lock detection, autovacuum analysis, replication lag monitoring |
| **CSV / Tabular** | Any CSV file with header row | Auto-maps 50+ column name variants, generic table rendering, adaptive report |

## Quick Start

### Docker (recommended)

```bash
# Clone and configure
git clone https://github.com/sario120/LogLens.git
cd LogLens
cp .env.example .env

# Generate a secure secret
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
# Paste the output as both LOGS_PORTAL_API_KEY and LOGS_PORTAL_SECRET in .env

# Start
docker compose up -d --build
```

Open **http://localhost:8600** — enter the API key from your `.env` to log in.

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
| `LOGS_PORTAL_API_KEY` | *(required)* | API key for browser login |
| `LOGS_PORTAL_SECRET` | *(required)* | HMAC signing secret for session tokens |
| `LOGS_PORTAL_HOST` | `0.0.0.0` | Bind address |
| `LOGS_PORTAL_PORT` | `8600` | Listen port |
| `LOGS_PORTAL_WORKERS` | `2` | Uvicorn worker count |
| `LOGS_PORTAL_AUTH_MAX_ATTEMPTS` | `3` | Failed login attempts before lockout |
| `LOGS_PORTAL_AUTH_WINDOW_SECONDS` | `300` | Lockout duration (seconds) |
| `LOGS_PORTAL_UPLOAD_CHUNK_KB` | `1024` | Upload chunk size (KB) |
| `LOGS_PORTAL_TOKEN_TTL` | `3600` | Session token lifetime (seconds) |
| `LOGS_PORTAL_SLOW_THRESHOLD` | `10.0` | Slow request threshold (seconds) |
| `LOGS_PORTAL_CRITICAL_THRESHOLD` | `30.0` | Critical request threshold (seconds) |
| `LOGS_PORTAL_DETECT_SAMPLE_SIZE` | `50` | Lines sampled for auto-detection |
| `LOGS_PORTAL_MAX_STORED_ENTRIES` | `200000` | Max entry objects held in memory per analysis |

The server **will not start** if `LOGS_PORTAL_API_KEY` or `LOGS_PORTAL_SECRET` are missing or left at their default values.

## Security

- **Stateless** — log content is processed in-memory and never written to disk
- **HMAC session tokens** — signed server-side, httponly cookies, no JWT library needed
- **Rate limiting** — per-IP lockout after failed auth attempts
- **No external dependencies at runtime** — all JS/CSS/fonts are self-hosted, zero CDN calls
- **Configurable resource limits** — Docker deployment capped at 256 MB / 0.5 CPU by default
- **Input validation** — Pydantic models for auth, typed API key validation

## Architecture

```
logs_portal/
├── app/
│   ├── main.py              # FastAPI app — auth, rate limiting, upload, analysis endpoints
│   ├── config.py             # Environment variable loading and startup validation
│   ├── version.py            # Version string
│   ├── parsers/              # Log format parsers
│   │   ├── base.py           # Base parser with streaming, entry cap, context extraction
│   │   ├── nginx_access.py
│   │   ├── nginx_error.py
│   │   ├── container.py
│   │   ├── syslog.py         # Enhanced: anomaly detection, kernel traces, fingerprinting
│   │   ├── api_backend.py
│   │   ├── postgres.py       # Advanced: query normalization, locks, autovacuum
│   │   └── csv_parser.py     # Auto-mapping, adaptive report, streaming
│   └── analyzers/
│       └── report.py         # Report generation, log type detection, chart data
├── templates/
│   └── index.html            # Single-page Alpine.js frontend (~4100 lines)
├── static/                   # CSS, JS, favicon
├── tests/                    # 321 tests, 85% coverage
├── Dockerfile                # Python 3.12-slim, ~240 MB image
├── docker-compose.yml        # Production-ready service definition
├── requirements.txt          # Python dependencies
├── run.py                    # Local development server
├── .env.example              # Configuration template
├── CONTRIBUTING.md           # Development guidelines
├── CODE_OF_CONDUCT.md        # Community guidelines
└── remote_logs.txt           # Design doc for remote log analysis
```

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/auth` | No | Authenticate with API key, receive session token |
| `POST` | `/api/logout` | No | Invalidate session |
| `GET` | `/api/session` | No | Check if current session is valid |
| `POST` | `/api/analyze` | Yes | Analyze a single log (JSON body or file upload) |
| `GET` | `/api/context/{analysis_id}/{entry_idx}` | Yes | Retrieve raw log context around a specific entry |
| `POST` | `/api/analyze-batch` | Yes | Analyze multiple log files in one request |
| `POST` | `/api/analyze-correlate` | Yes | Cross-reference multiple log sources into a unified timeline |
| `GET` | `/` | No | Web interface |

## Remote Log Analysis

LogLens can analyze logs from remote servers without storing them. Use the API directly via `curl`, or deploy a lightweight agent script via cron. See [`remote_logs.txt`](remote_logs.txt) for the full design document and all available commands.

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
python -m pytest tests/ -x -q          # Run all tests
coverage run -m pytest                 # With coverage report
coverage report --fail-under=80        # Enforce 80% minimum
```

## License

Released under the [GNU General Public License v3.0](LICENSE).
