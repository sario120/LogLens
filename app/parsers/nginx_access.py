import re
from collections import Counter, defaultdict
from app.parsers.base import BaseParser, MONTH_MAP
from app.parsers.access_formats import parse_access
from app.analyzers.nginx_findings import build_hourly_status, build_findings, peak_hours

PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]*)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
    r'(?: rt=(?P<response_time>\d+(?:\.\d+)?))?'
    r'(?: urt=(?P<upstream_response_time>\d+(?:\.\d+)?))?'
    r'(?: uht=(?P<upstream_header_time>\d+(?:\.\d+)?))?'
    r'(?: uct=(?P<upstream_connect_time>\d+(?:\.\d+)?))?'
)

def _parse_nginx_time(ts: str) -> str:
    parts = ts.split()
    if len(parts) < 2:
        return ts
    day_parts = parts[0].split("/")
    if len(day_parts) == 3:
        date_part = day_parts[2]
        if ":" in date_part:
            year, time = date_part.split(":", 1)
        else:
            year, time = date_part, parts[1] if len(parts) > 1 else "00:00:00"
        try:
            return f"{year}-{MONTH_MAP.get(day_parts[1], 0):02d}-{int(day_parts[0]):02d}T{time}"
        except (ValueError, IndexError):
            return ts
    return ts


def _percentile(sorted_vals: list, p: float) -> float | None:
    if not sorted_vals:
        return None
    idx = int(len(sorted_vals) * p)
    return round(sorted_vals[min(idx, len(sorted_vals) - 1)], 3)


def _stats(values: list) -> dict:
    s = sorted(values)
    return {
        "count": len(s),
        "avg": round(sum(s) / len(s), 3) if s else None,
        "min": round(s[0], 3) if s else None,
        "p50": _percentile(s, 0.50),
        "p95": _percentile(s, 0.95),
        "p99": _percentile(s, 0.99),
        "max": round(s[-1], 3) if s else None,
    }


def _detect_incidents(hourly_rt: dict[str, list[float]], window: str = "hourly",
                      SLOW_THRESHOLD: float = 1.0, CRITICAL_THRESHOLD: float = 3.0) -> list[dict]:
    incidents = []
    sorted_hours = sorted(hourly_rt.keys())
    for h in sorted_hours:
        vals = hourly_rt[h]
        if not vals:
            continue
        avg = sum(vals) / len(vals)
        p95 = _percentile(sorted(vals), 0.95) or 0
        mx = max(vals)
        error_count = sum(1 for v in vals if v > CRITICAL_THRESHOLD)
        if avg > SLOW_THRESHOLD or mx > CRITICAL_THRESHOLD:
            severity = "critical" if mx > CRITICAL_THRESHOLD or avg > CRITICAL_THRESHOLD else "degraded"
            incidents.append({
                "period": h,
                "severity": severity,
                "avg_rt": round(avg, 3),
                "p95_rt": round(p95, 3),
                "max_rt": round(mx, 3),
                "request_count": len(vals),
                "slow_count": error_count,
            })
    return incidents


def _safe_float(v: str | None) -> float | None:
    if not v:
        return None
    try:
        return float(v)
    except (ValueError, TypeError):
        return None


FORMAT_NAMES = {"combined": "combined/CLF", "common": "common/CLF", "traefik": "Traefik", "haproxy": "HAProxy",
                "aws_alb": "AWS ALB", "aws_elb": "AWS ELB", "envoy": "Envoy", "squid": "Squid", "iis_w3c": "IIS/W3C",
                "json_access": "JSON"}


HAPROXY_TERM = {
    "sC": "server-side connect/response timeout", "sH": "server timeout waiting for response headers",
    "SC": "server refused or reset the connection", "SH": "server aborted before sending headers",
    "PR": "proxy blocked the request (http-request deny / bad request)", "PH": "proxy blocked an invalid server response",
    "cD": "client timeout during data transfer", "CD": "client aborted during data transfer",
    "cR": "client timeout sending request", "CR": "client aborted before sending request",
    "sQ": "request timed out in the queue (backend saturated)", "SQ": "server aborted while request was queued",
}
ENVOY_FLAGS = {
    "UH": "no healthy upstream", "UF": "upstream connection failure", "UO": "upstream overflow (circuit breaker)",
    "NR": "no route configured", "URX": "upstream retry limit exceeded", "UT": "upstream request timeout",
    "UC": "upstream connection termination", "LR": "connection local reset", "UR": "upstream remote reset",
    "DC": "downstream connection termination", "RL": "rate limited", "UAEX": "denied by external authorization",
    "NC": "upstream cluster not found", "DT": "request/connection exceeded max duration",
}


def _proxy_findings(entries) -> list[dict]:
    out = []
    term = Counter(e["termination"][:2] for e in entries if e.get("termination") and e["termination"][:2] != "--")
    for code, c in term.most_common(4):
        if code in HAPROXY_TERM:
            out.append({"severity": "critical" if code[0] in "sS" and c >= 5 else "warning", "category": "proxy",
                        "title": f"HAProxy termination {code}: {c:,} sessions", "detail": HAPROXY_TERM[code] + "."})
    flags = Counter()
    for e in entries:
        for f in (e.get("response_flags") or "").split(","):
            if f and f != "-":
                flags[f] += 1
    for f, c in flags.most_common(4):
        out.append({"severity": "critical" if f in ("UH", "UF", "UO", "NC") else "warning", "category": "proxy",
                    "title": f"Envoy response flag {f}: {c:,} requests", "detail": ENVOY_FLAGS.get(f, "See Envoy response flags docs") + "."})
    no_target = sum(1 for e in entries if e.get("format") in ("aws_alb", "aws_elb") and e["status"] >= 500 and not e.get("target_status"))
    if no_target:
        out.append({"severity": "critical", "category": "proxy", "title": f"{no_target:,} load-balancer 5xx with no target response",
                    "detail": "The ALB/ELB could not reach a healthy target (502/503/504 generated by the LB itself)."})
    backends = defaultdict(lambda: [0, 0])
    for e in entries:
        b = e.get("backend") or e.get("upstream")
        if b:
            backends[b][0] += 1
            backends[b][1] += e["status"] >= 500
    worst = sorted(((b, t, f) for b, (t, f) in backends.items() if t >= 10 and f), key=lambda x: -x[2] / x[1])[:3]
    for b, t, f in worst:
        rate = round(f / t * 100, 1)
        if rate >= 5:
            out.append({"severity": "critical" if rate >= 20 else "warning", "category": "proxy",
                        "title": f"Backend {b}: {rate}% 5xx", "detail": f"{f:,} of {t:,} requests failed with 5xx."})
    return out


class NginxAccessParser(BaseParser):
    name = "nginx_access"
    description = ("Web access logs: nginx, Apache, Traefik, HAProxy, AWS ALB/ELB, Envoy/Istio, IIS W3C, Squid, "
                   "and JSON access logs (nginx-json, Caddy, Traefik, Kong, GCP, Cloudflare)")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._w3c_fields = None
        self._formats = Counter()

    def _directive(self, line: str) -> bool:
        if line.startswith("#Fields:"):
            self._w3c_fields = line[len("#Fields:"):].split()
            return True
        return bool(re.match(r'#(?:Software|Version|Date|Remark|Start-Date|End-Date):', line))

    def _parse_line(self, line: str) -> dict | None:
        e = parse_access(line, self._w3c_fields)
        if e:
            self._formats[e["format"]] += 1
        return e

    def _build_report(self, total: int, parsed: int) -> dict:
        SLOW_THRESHOLD, CRITICAL_THRESHOLD = self.slow_threshold, self.critical_threshold
        entries = self.entries
        status_counter = Counter(e["status"] for e in entries)
        ip_counter = Counter(e["ip"] for e in entries)
        method_counter = Counter(e["method"] for e in entries)
        path_counter = Counter(e["path"] for e in entries)

        rt_values = [e["response_time"] for e in entries if e.get("response_time") is not None]
        urt_values = [e["upstream_response_time"] for e in entries if e.get("upstream_response_time") is not None]
        uht_values = [e["upstream_header_time"] for e in entries if e.get("upstream_header_time") is not None]
        uct_values = [e["upstream_connect_time"] for e in entries if e.get("upstream_connect_time") is not None]
        total_bytes = sum(e["bytes"] for e in entries)
        error_count = sum(v for k, v in status_counter.items() if k >= 400)

        hourly = Counter()
        hourly_rt: dict[str, list[float]] = defaultdict(list)
        for e in entries:
            hour = self._hour_key(e["timestamp"])
            hourly[hour] += 1
            if e.get("response_time") is not None:
                hourly_rt[hour].append(e["response_time"])

        endpoint_stats = defaultdict(lambda: {"rt_values": [], "statuses": Counter(), "count": 0})
        for e in entries:
            p = e["path"]
            endpoint_stats[p]["count"] += 1
            endpoint_stats[p]["statuses"][e["status"]] += 1
            if e.get("response_time") is not None:
                endpoint_stats[p]["rt_values"].append(e["response_time"])

        endpoint_table = []
        for path, det in endpoint_stats.items():
            s = _stats(det["rt_values"])
            errs = sum(v for k, v in det["statuses"].items() if k >= 400)
            endpoint_table.append({
                "path": path,
                "count": det["count"],
                "error_rate": round(errs / det["count"] * 100, 2) if det["count"] else 0,
                "rt": s,
            })
        endpoint_table.sort(key=lambda x: x["rt"]["avg"] or 0, reverse=True)

        ip_details = {}
        for e in entries:
            ip = e["ip"]
            if ip not in ip_details:
                ip_details[ip] = {
                    "total": 0, "methods": Counter(), "paths": Counter(),
                    "statuses": Counter(), "rt_values": [], "first_seen": e["timestamp"],
                    "last_seen": e["timestamp"], "total_bytes": 0,
                }
            det = ip_details[ip]
            det["total"] += 1
            det["methods"][e["method"]] += 1
            det["paths"][e["path"]] += 1
            det["statuses"][e["status"]] += 1
            det["total_bytes"] += e["bytes"]
            if e.get("response_time") is not None:
                det["rt_values"].append(e["response_time"])
            if e["timestamp"] > det["last_seen"]:
                det["last_seen"] = e["timestamp"]
            if e["timestamp"] < det["first_seen"]:
                det["first_seen"] = e["timestamp"]

        ip_table = []
        for ip, det in ip_details.items():
            s = _stats(det["rt_values"])
            ip_4xx = sum(v for k, v in det["statuses"].items() if 400 <= k < 500)
            ip_5xx = sum(v for k, v in det["statuses"].items() if k >= 500)
            ip_errs = ip_4xx + ip_5xx
            ip_table.append({
                "ip": ip, "total": det["total"],
                "error_count": ip_errs,
                "error_rate": round(ip_errs / det["total"] * 100, 2) if det["total"] else 0,
                "client_errors": ip_4xx,
                "server_errors": ip_5xx,
                "first_seen": det["first_seen"], "last_seen": det["last_seen"],
                "total_bytes": det["total_bytes"],
                "avg_rt": s["avg"], "min_rt": s["min"], "max_rt": s["max"],
                "p95_rt": s["p95"],
                "status_codes": dict(det["statuses"].most_common()),
            })
        ip_table.sort(key=lambda x: x["total"], reverse=True)

        status_table = [{"code": str(k), "count": v, "pct": round(v / parsed * 100, 2)}
                        for k, v in status_counter.most_common()]

        rt_scatter = []
        step = max(1, len(entries) // 500)
        for i in range(0, len(entries), step):
            e = entries[i]
            if e.get("response_time") is not None:
                rt_scatter.append({
                    "t": e["timestamp"],
                    "rt": round(e["response_time"], 3),
                    "path": e["path"],
                    "status": e["status"],
                })

        hourly_perf = []
        for h in sorted(hourly.keys()):
            vals = hourly_rt.get(h, [])
            s = _stats(vals)
            hourly_perf.append({
                "hour": h,
                "requests": hourly[h],
                "avg_rt": s["avg"],
                "p95_rt": s["p95"],
                "max_rt": s["max"],
                "status": "critical" if (s["max"] or 0) > CRITICAL_THRESHOLD else
                          "degraded" if (s["avg"] or 0) > SLOW_THRESHOLD else "healthy",
            })

        incidents = _detect_incidents(hourly_rt, "hourly", SLOW_THRESHOLD, CRITICAL_THRESHOLD)

        hourly_status = build_hourly_status(entries, self._hour_key)
        hs_by_hour = {h["hour"]: h for h in hourly_status}
        for row in hourly_perf:
            hs = hs_by_hour.get(row["hour"], {})
            row["success"] = hs.get("success", 0)
            row["failures"] = hs.get("failures", 0)
            row["error_rate"] = hs.get("error_rate", 0)
        findings = build_findings(entries, ip_table, hourly_status, SLOW_THRESHOLD, CRITICAL_THRESHOLD)
        findings.extend(_proxy_findings(entries))
        findings.sort(key=lambda f: {"critical": 0, "warning": 1, "info": 2}.get(f.get("severity"), 9))

        p95_all = _percentile(sorted(rt_values), 0.95) or 0
        max_all = max(rt_values) if rt_values else 0
        if max_all > CRITICAL_THRESHOLD:
            health = "critical"
        elif p95_all > SLOW_THRESHOLD or max_all > SLOW_THRESHOLD:
            health = "degraded"
        else:
            health = "healthy"
        # Server-side failures count too, not only latency. 4xx alone is client behaviour, so it only degrades.
        n5xx = sum(v for k, v in status_counter.items() if k >= 500)
        rate5 = n5xx / parsed * 100 if parsed else 0
        rate_all = error_count / parsed * 100 if parsed else 0
        if rate5 >= 5:
            health = "critical"
        elif (rate5 >= 1 or rate_all >= 20) and health == "healthy":
            health = "degraded"

        warnings = []
        if max_all > CRITICAL_THRESHOLD:
            warnings.append(f"Max response time {round(max_all, 3)}s exceeds critical threshold {CRITICAL_THRESHOLD}s")
        elif max_all > SLOW_THRESHOLD:
            warnings.append(f"Max response time {round(max_all, 3)}s exceeds slow threshold {SLOW_THRESHOLD}s")
        if p95_all > SLOW_THRESHOLD:
            warnings.append(f"P95 response time {p95_all}s exceeds slow threshold {SLOW_THRESHOLD}s")
        if error_count:
            err_codes = ", ".join(f"{k}: {v}" for k, v in sorted(status_counter.items()) if k >= 400)
            warnings.append(f"{error_count} error responses ({round(error_count / parsed * 100, 2)}%) — {err_codes}")

        return {
            "log_type": "nginx_access",
            "log_type_label": "Web Access Log (" + ", ".join(FORMAT_NAMES.get(f, f) for f, _ in self._formats.most_common()) + ")"
                              if self._formats else "Web Access Log",
            "formats": dict(self._formats),
            "total_lines": total,
            "parsed": parsed,
            "parse_errors": self.errors,
            "processing_ms": self.processing_ms,
            "time_range": {"start": self.start_time, "end": self.end_time},
            "_entries": self.entries,
            "_line_numbers": self._line_numbers,
            "findings": findings,
            "summary": {
                "total_requests": parsed,
                "success_count": parsed - error_count,
                "unique_ips": len(ip_counter),
                "unique_paths": len(path_counter),
                "total_bytes": total_bytes,
                "total_bytes_human": _human_bytes(total_bytes),
                "error_count": error_count,
                "error_rate": round(error_count / parsed * 100, 2) if parsed else 0,
                "health": health,
                "warnings": warnings,
                "incident_count": len(incidents),
                **_stats(rt_values),
            },
            "upstream_timing": {
                "rt": _stats(rt_values),
                "urt": _stats(urt_values),
                "uht": _stats(uht_values),
                "uct": _stats(uct_values),
            },
            "charts": {
                "status_distribution": [{"label": str(k), "value": v} for k, v in status_counter.most_common()],
                "hourly_timeline": [{"label": h, "value": c} for h, c in sorted(hourly.items())],
                "method_distribution": [{"label": k, "value": v} for k, v in method_counter.most_common()],
                "top_endpoints": [{"label": p, "value": c} for p, c in path_counter.most_common()],
                "top_ips": [{"label": ip, "value": c} for ip, c in ip_counter.most_common()],
                "response_time_histogram": _histogram(rt_values, "Response Time (s)"),
                "bytes_distribution": _histogram([e["bytes"] for e in entries], "Bytes"),
                "rt_scatter": rt_scatter,
                "endpoint_rt": [
                    {"label": e["path"], "avg": e["rt"]["avg"], "p95": e["rt"]["p95"], "max": e["rt"]["max"], "count": e["count"]}
                    for e in endpoint_table
                ],
            },
            "tables": {
                "ip_details": ip_table,
                "status_codes": status_table,
                "top_endpoints": [
                    {"path": p, "count": c, "pct": round(c / parsed * 100, 2)}
                    for p, c in path_counter.most_common()
                ],
                "endpoint_performance": endpoint_table,
                "hourly_performance": hourly_perf,
                "incidents": incidents,
                "peak_hours": peak_hours(hourly_status, 5),
            },
        }


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} PB"


def _histogram(values: list, label: str) -> list:
    if not values:
        return []
    n = min(len(values), 20)
    step = max(1, len(values) // n)
    buckets = []
    sorted_vals = sorted(values)
    for i in range(0, len(sorted_vals), step):
        bucket_end = min(i + step, len(sorted_vals))
        bucket_val = sorted_vals[bucket_end - 1]
        buckets.append({"label": f"≤{round(bucket_val, 2)}", "value": bucket_end - i})
    return buckets
