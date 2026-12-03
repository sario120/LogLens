"""Web server error logs: nginx, Apache httpd 2.2 / 2.4, PHP-FPM.

Each entry gets a `category` (upstream timeout, connection refused, file not found, ...) so the
report can say *what* is failing and what usually fixes it, instead of only counting lines.
"""
import re
from collections import Counter, defaultdict

from app.analyzers import common_findings as cf
from app.parsers.base import BaseParser, MONTH_MAP

# nginx: 2025/07/18 14:30:00 [error] 1234#5678: *9012 message
PATTERN = re.compile(
    r'(?P<timestamp>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) '
    r'\[(?P<level>\w+)\] '
    r'(?P<pid>\d+)#(?P<tid>\d+):'
    r'(?: \*(?P<cid>\d+))? '
    r'(?P<message>.+)'
)
# Apache 2.4: [Wed Oct 11 14:32:52.123456 2000] [core:error] [pid 1234:tid 5678] [client 1.2.3.4:5678] AH00124: msg
# Apache 2.2: [Wed Oct 11 14:32:52 2000] [error] [client 1.2.3.4] msg
APACHE = re.compile(
    r'^\[(?:\w{3} )?(?P<mon>\w{3}) (?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)? (?P<year>\d{4})\]'
    r' \[(?:(?P<module>[\w-]+):)?(?P<level>\w+)\]'
    r'(?: \[pid (?P<pid>\d+)(?::tid (?P<tid>\d+))?\])?'
    r'(?: \[client (?P<client>[^\]]+?)(?::\d+)?\])?'
    r'(?: (?P<code>AH\d{5}):)?'
    r' ?(?P<message>.*)$'
)
# PHP-FPM: [03-Dec-2026 00:00:00] WARNING: [pool www] child 123 said into stderr: "..."
PHP_FPM = re.compile(
    r'^\[(?P<day>\d{2})-(?P<mon>\w{3})-(?P<year>\d{4}) (?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\] '
    r'(?P<level>NOTICE|WARNING|ERROR|ALERT|DEBUG|CRITICAL|EMERGENCY): (?P<message>.*)$'
)

CLIENT_PATTERNS = [
    re.compile(r'client:\s*(?P<client>\S+)'),
    re.compile(r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'),
]
FIELD = re.compile(r'\b(server|request|upstream|host|referrer): "?([^",]+)"?')

LEVEL_NORMAL = {"warning": "warn", "critical": "crit", "emergency": "emerg", "err": "error", "trace1": "debug",
                "trace2": "debug", "trace3": "debug", "trace4": "debug", "trace5": "debug", "trace6": "debug",
                "trace7": "debug", "trace8": "debug"}
LEVEL_ORDER = {"emerg": 0, "alert": 1, "crit": 2, "error": 3, "warn": 4, "notice": 5, "info": 6, "debug": 7}
FAILURE_LEVELS = {"emerg", "alert", "crit", "error"}
CRITICAL_LEVELS = {"emerg", "alert", "crit"}

# (category, regex, severity, label, hint)
CATEGORIES = [
    ("upstream_timeout", re.compile(r'upstream timed out|upstream response timeout|timed out .* while (?:connecting to|reading .*) upstream|AH01102|proxy: error reading status line', re.I),
     "critical", "Upstream timeouts (504)", "The backend is too slow. Check backend health/latency or raise proxy_read_timeout / ProxyTimeout."),
    ("upstream_refused", re.compile(r'connect\(\) failed \(111|Connection refused\) while connecting to upstream|AH00957|AH01114|failed to make connection to backend', re.I),
     "critical", "Backend refused connection (502)", "Nothing is listening on the upstream address: the backend is down or restarting."),
    ("no_live_upstreams", re.compile(r'no live upstreams', re.I),
     "critical", "No live upstreams (502)", "All servers in the upstream block were marked down. Check max_fails / fail_timeout and the backends."),
    ("upstream_closed", re.compile(r'upstream prematurely closed|recv\(\) failed \(104: Connection reset by peer\) while reading response header|upstream sent (?:invalid|too big)', re.I),
     "critical", "Upstream closed or reset the connection (502)", "The backend crashed mid-request or sent a malformed/too large header."),
    ("upstream_unreachable", re.compile(r'(?:No route to host|Network is unreachable|Host is unreachable).*upstream|could not be resolved|host not found in upstream', re.I),
     "critical", "Upstream unreachable / DNS failure", "Check the upstream address, DNS resolver and network."),
    ("ssl", re.compile(r'SSL_do_handshake|SSL_read|SSL_write|ssl handshake|certificate|AH02032|AH02039', re.I),
     "warning", "TLS / certificate errors", "Usually clients with old TLS versions or scanners. Check certificates if upstream TLS fails."),
    ("body_too_large", re.compile(r'client intended to send too large body|request body is larger than', re.I),
     "warning", "Request body too large (413)", "Raise client_max_body_size / LimitRequestBody if uploads are expected."),
    ("rate_limited", re.compile(r'limiting (?:requests|connections)|AH01797', re.I),
     "warning", "Rate limiting (limit_req / limit_conn)", "Clients hit the configured limits. Check whether it's abuse or limits are too low."),
    ("not_found", re.compile(r'open\(\) ".*" failed \(2: No such file|No such file or directory|File does not exist|AH00128|script .* not found|Primary script unknown', re.I),
     "info", "File not found (404)", "Missing static files or bot scans of paths that don't exist."),
    ("forbidden", re.compile(r'\(13: Permission denied\)|access forbidden by rule|directory index of .* is forbidden|AH01630|AH01797|AH01276|client denied by server configuration', re.I),
     "warning", "Forbidden / permission denied (403)", "File permissions or allow/deny rules block the request."),
    ("too_many_files", re.compile(r'Too many open files|worker_connections are not enough|AH00161|MaxRequestWorkers|server reached MaxClients', re.I),
     "critical", "Worker / file-descriptor limit reached", "Raise worker_connections / worker_rlimit_nofile (nginx) or MaxRequestWorkers (Apache)."),
    ("client_closed", re.compile(r'client prematurely closed|client closed connection|client timed out|while reading client request|recv\(\) failed \(104.*client', re.I),
     "info", "Client closed the connection (499 / timeouts)", "Clients gave up before the response. Frequent when the backend is slow."),
    ("php_error", re.compile(r'PHP (?:Fatal|Parse) error|AH01071|FastCGI sent in stderr|got error .PHP|child \d+ exited on signal|said into stderr', re.I),
     "critical", "PHP / FastCGI errors", "The application (PHP-FPM) failed. Read the PHP message in the samples."),
    ("crash", re.compile(r'exited on signal|Segmentation fault|exit signal|core dumped|worker process \d+ exited', re.I),
     "critical", "Worker crashes", "A worker process died. Check modules, memory and the entries just before."),
    ("buffered", re.compile(r'buffered to a temporary file', re.I),
     "info", "Responses/requests buffered to disk", "Raise proxy_buffers / client_body_buffer_size if this is frequent."),
    ("config", re.compile(r'\[emerg\]|unknown directive|invalid (?:number|value)|duplicate|conflicting server name|bind\(\) to .* failed|AH00526|AH00558', re.I),
     "warning", "Configuration problems", "Run `nginx -t` / `apachectl configtest`."),
    ("modsecurity", re.compile(r'ModSecurity|mod_security', re.I),
     "warning", "WAF (ModSecurity) blocks", "Requests were blocked by WAF rules."),
]
CAT_META = {c: (sev, label, hint) for c, _rx, sev, label, hint in CATEGORIES}


def _parse_nginx_time(ts: str) -> str:
    parts = ts.split()
    if len(parts) >= 2:
        day_parts = parts[0].split("/")
        if len(day_parts) == 3:
            if day_parts[0].isdigit() and len(day_parts[0]) == 4:
                return f"{day_parts[0]}-{int(day_parts[1]):02d}-{int(day_parts[2]):02d}T{parts[1]}"
            return f"{day_parts[2]}-{MONTH_MAP.get(day_parts[1], 0):02d}-{int(day_parts[0]):02d}T{parts[1]}"
    return ts


def _extract_client(message: str) -> str | None:
    for pat in CLIENT_PATTERNS:
        m = pat.search(message)
        if m:
            try:
                val = m.group("client")
            except IndexError:
                val = m.group("ip")
            return val.rstrip(",") if val else None
    return None


def _categorize(message: str) -> str:
    for cat, rx, *_ in CATEGORIES:
        if rx.search(message):
            return cat
    return "other"


class NginxErrorParser(BaseParser):
    name = "nginx_error"
    description = "Web server error logs: nginx, Apache httpd 2.2/2.4, PHP-FPM"

    def _parse_line(self, line: str) -> dict | None:
        m = PATTERN.match(line)
        if m:
            d = m.groupdict()
            e = {
                "timestamp": _parse_nginx_time(d["timestamp"]),
                "level": d["level"].lower(),
                "pid": int(d["pid"]),
                "tid": int(d["tid"]),
                "cid": int(d["cid"]) if d.get("cid") else None,
                "client": _extract_client(d["message"]),
                "message": d["message"],
                "server_type": "nginx",
            }
        else:
            m = APACHE.match(line) or PHP_FPM.match(line)
            if not m:
                return None
            d = m.groupdict()
            mon = MONTH_MAP.get(d["mon"][:3].title(), 0)
            msg = d["message"]
            if d.get("code"):
                msg = f"{d['code']}: {msg}"
            is_apache = "module" in d
            e = {
                "timestamp": f"{d['year']}-{mon:02d}-{int(d['day']):02d}T{d['time']}",
                "level": d["level"].lower(),
                "pid": int(d["pid"]) if d.get("pid") else None,
                "tid": int(d["tid"]) if d.get("tid") else None,
                "cid": None,
                "client": (d.get("client") or None) if is_apache else _extract_client(msg),
                "message": msg,
                "server_type": "apache" if is_apache else "php-fpm",
                "module": d.get("module"),
            }
        e["level"] = LEVEL_NORMAL.get(e["level"], e["level"])
        for k, v in FIELD.findall(e["message"]):
            e[k] = v.strip()
        if e.get("request"):
            parts = e["request"].split()
            if len(parts) >= 2:
                e["method"], e["path"] = parts[0], cf.template_path(parts[1])
        e["category"] = _categorize(e["message"])
        return e

    def _build_report(self, total: int, parsed: int) -> dict:
        entries = self.entries
        level_counter = Counter(e["level"] for e in entries)
        client_counter = Counter(e["client"] for e in entries if e.get("client"))
        cat_counter = Counter(e["category"] for e in entries)
        is_fail = lambda e: e["level"] in FAILURE_LEVELS
        is_warn = lambda e: e["level"] == "warn"
        failures = [e for e in entries if is_fail(e)]
        crit = sum(level_counter.get(k, 0) for k in CRITICAL_LEVELS)

        message_fingerprints = Counter(cf.fingerprint(e["message"].split(", client:")[0]) for e in entries)
        error_fps = Counter(cf.fingerprint(e["message"].split(", client:")[0]) for e in failures)

        hourly = Counter(self._hour_key(e["timestamp"]) for e in entries)
        hourly_rows = cf.hourly_status(entries, self._hour_key, is_fail, is_warn)

        level_table = [
            {"level": k, "count": v, "pct": cf.pct(v, parsed), "severity": LEVEL_ORDER.get(k, 5)}
            for k, v in level_counter.most_common()
        ]
        level_table.sort(key=lambda x: x["severity"])

        # Per upstream / per endpoint breakdown
        upstreams = defaultdict(lambda: Counter())
        endpoints = defaultdict(lambda: Counter())
        for e in failures:
            if e.get("upstream"):
                up = re.sub(r'^(\w+://[^/]+).*', r'\1', e["upstream"])
                upstreams[up][e["category"]] += 1
            if e.get("path"):
                endpoints[f"{e.get('method', '')} {e['path']}".strip()][e["category"]] += 1

        findings = cf.base_findings(parsed, len(failures), level_counter.get("warn", 0), hourly_rows, error_fps,
                                    unit="log entries")

        def add(sev, cat, title, detail):
            findings.append({"severity": sev, "category": cat, "title": title, "detail": detail})

        for cat, c in cat_counter.most_common():
            if cat == "other":
                continue
            sev, label, hint = CAT_META[cat]
            if sev == "critical" and c < 3:
                sev = "warning"
            add(sev, "server", f"{label}: {c:,}", hint)
        for up, cats in sorted(upstreams.items(), key=lambda kv: -sum(kv[1].values()))[:5]:
            n = sum(cats.values())
            add("critical" if n >= 20 else "warning", "upstream", f"Upstream {up}: {n:,} errors",
                ", ".join(f"{CAT_META.get(k, ('', k))[1]} {v:,}" for k, v in cats.most_common(3)))
        for ep, cats in sorted(endpoints.items(), key=lambda kv: -sum(kv[1].values()))[:3]:
            n = sum(cats.values())
            if n >= 3:
                add("warning", "endpoints", f"{ep}: {n:,} errors",
                    ", ".join(f"{CAT_META.get(k, ('', k))[1]} {v:,}" for k, v in cats.most_common(3)))
        if client_counter:
            ip, c = client_counter.most_common(1)[0]
            if c >= 20 and c >= parsed * 0.3:
                add("warning", "clients", f"One client causes {cf.pct(c, parsed)}% of entries: {ip}",
                    f"{c:,} entries. Could be a misbehaving client, scanner or health check.")

        extra = [f"{cat_counter[k]} {CAT_META[k][1].lower()}" for k in
                 ("upstream_timeout", "upstream_refused", "no_live_upstreams", "too_many_files") if cat_counter.get(k)]
        # An error log is mostly [error] lines by design, so a rate says little. Judge by what failed.
        severe = sum(c for k, c in cat_counter.items() if k != "other" and CAT_META[k][0] == "critical")
        reasons = ([f"{crit:,} crit/alert/emerg entries"] if crit else []) + extra
        if crit or severe >= 10:
            health = "critical"
        elif failures:
            health = "degraded"
            reasons.append(f"{len(failures):,} error entries")
        else:
            health = "healthy"
        idx = {id(e): i for i, e in enumerate(entries)}

        return {
            "log_type": "nginx_error",
            "log_type_label": "Web Server Error Log (" + "/".join(sorted({e["server_type"] for e in entries}) or {"nginx"}) + ")",
            "total_lines": total,
            "parsed": parsed,
            "parse_errors": self.errors,
            "processing_ms": self.processing_ms,
            "time_range": {"start": self.start_time, "end": self.end_time},
            "_entries": self.entries,
            "_line_numbers": self._line_numbers,
            "findings": cf.finalize(findings),
            "summary": {
                "total_entries": parsed,
                # error-or-worse entries only; notices/warnings are not errors
                "total_errors": len(failures),
                "unique_clients": len(client_counter),
                "crit_count": crit,
                "error_count": level_counter.get("error", 0),
                "warn_count": level_counter.get("warn", 0),
                "success_count": parsed - len(failures),
                "error_rate": cf.pct(len(failures), parsed),
                "upstream_errors": sum(cat_counter.get(k, 0) for k in
                                       ("upstream_timeout", "upstream_refused", "no_live_upstreams", "upstream_closed", "upstream_unreachable")),
                "unique_upstreams": len(upstreams),
                "health": health,
                "warnings": reasons,
            },
            "charts": {
                "level_distribution": [{"label": k, "value": v} for k, v in level_counter.most_common()],
                "hourly_timeline": [{"label": h, "value": c} for h, c in sorted(hourly.items())],
                "top_clients": [{"label": c, "value": v} for c, v in client_counter.most_common()],
                "top_messages": [
                    {"label": msg[:80] + ("..." if len(msg) > 80 else ""), "value": c}
                    for msg, c in message_fingerprints.most_common()
                ],
                "top_errors": [
                    {"label": CAT_META.get(k, ("", "Other"))[1], "value": v} for k, v in cat_counter.most_common()
                ],
            },
            "tables": {
                "levels": level_table,
                "top_clients": [
                    {"client": c, "count": v, "pct": cf.pct(v, parsed)}
                    for c, v in client_counter.most_common()
                ],
                "top_messages": [
                    {"message": msg[:120], "count": c}
                    for msg, c in message_fingerprints.most_common()
                ],
                "error_categories": [
                    {"category": CAT_META.get(k, ("", "Other"))[1], "count": v, "pct": cf.pct(v, parsed)}
                    for k, v in cat_counter.most_common()
                ],
                "upstreams": [
                    {"upstream": up, "count": sum(c.values()),
                     "breakdown": ", ".join(f"{CAT_META.get(k, ('', k))[1]}: {v}" for k, v in c.most_common())}
                    for up, c in sorted(upstreams.items(), key=lambda kv: -sum(kv[1].values()))
                ],
                "error_samples": [
                    {"timestamp": e["timestamp"], "level": e["level"], "message": e["message"][:300], "_entry_idx": idx[id(e)]}
                    for e in failures
                ][:2000],
                "hourly_status": hourly_rows,
                "peak_hours": cf.peak_hours(hourly_rows),
            },
        }
