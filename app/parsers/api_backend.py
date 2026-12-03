"""Application / service log parser (log_type "api_backend").

Understands JSON (pino, bunyan, ECS, Serilog, MongoDB, GCP...), logfmt, Spring Boot, log4j/logback,
Python logging, gunicorn, Flask, MySQL, Redis, Kubernetes klog and generic "timestamp LEVEL message"
lines. Multi-line stack traces are folded into the entry they belong to.
"""
from collections import Counter, defaultdict

from app.analyzers import common_findings as cf
from app.parsers.app_formats import (
    parse_any, parse_json, parse_logfmt, parse_text, is_stack_line, EXCEPTION_NAME, FAILURE_LEVELS, CRITICAL_LEVELS, LEVEL_RANK,
)
from app.parsers.base import BaseParser

# Legacy severity scale (kept for backwards compatibility with existing callers/tests)
LEVEL_MAP = {"trace": 0, "debug": 1, "info": 2, "notice": 2, "warn": 3, "warning": 3,
             "error": 4, "fatal": 5, "critical": 5}
FORMAT_LABELS = {
    "json": "JSON", "logfmt": "logfmt", "spring_boot": "Spring Boot", "python": "Python logging", "flask": "Flask",
    "gunicorn": "Gunicorn", "log4j": "Log4j / Logback", "mysql": "MySQL", "redis": "Redis", "klog": "Kubernetes (klog)",
    "text": "Plain text",
}


def _is_failure(e: dict) -> bool:
    st = e.get("status")
    return e.get("level") in FAILURE_LEVELS or (st is not None and st >= 400)


def _is_warning(e: dict) -> bool:
    return e.get("level") == "warn"


def _pctl(sorted_vals, p):
    if not sorted_vals:
        return None
    return round(sorted_vals[min(int(len(sorted_vals) * p), len(sorted_vals) - 1)], 3)


class ApiBackendParser(BaseParser):
    name = "api_backend"
    description = "Application & service logs: JSON, logfmt, Spring/Java, Python, Go, Node, MySQL, Redis, klog..."

    def _parse_line(self, line: str) -> dict | None:
        e = parse_any(line)
        if e is None:
            return None
        e.setdefault("extra", {})
        return e

    def _parse_json(self, line: str) -> dict | None:
        return parse_json(line.strip())

    def _parse_text(self, line: str) -> dict | None:
        s = line.strip()
        return parse_logfmt(s) or parse_text(s)

    def _continue_entry(self, last: dict, line: str) -> bool:
        # Once a stack trace has started, every line that is not a new entry belongs to it.
        if is_stack_line(line) or last.get("_in_stack"):
            stack = last.setdefault("stack_lines", [])
            if len(stack) < 60:
                stack.append(line[:300])
            last["_in_stack"] = True
            if "exception" not in last:
                m = EXCEPTION_NAME.search(line)
                if m:
                    last["exception"] = m.group(1)
            return True
        return False

    def _build_report(self, total: int, parsed: int) -> dict:
        entries = self.entries
        for e in entries:
            e.pop("_in_stack", None)
        level_counter = Counter(e["level"] for e in entries)
        format_counter = Counter(e.get("format", "text") for e in entries)
        method_counter = Counter(e["method"] for e in entries if e.get("method"))
        status_counter = Counter(e["status"] for e in entries if e.get("status") is not None)
        logger_counter = Counter(str(e["logger"]) for e in entries if e.get("logger"))

        # Duration unit: explicit when the field said so; otherwise infer from the distribution.
        raw_durs = [e["duration"] for e in entries if e.get("duration") is not None]
        explicit = Counter(e["duration_unit"] for e in entries if e.get("duration_unit"))
        if explicit:
            unit = explicit.most_common(1)[0][0]
        else:
            med = sorted(raw_durs)[len(raw_durs) // 2] if raw_durs else 0
            unit = "s" if med and med < 5 else "ms"
        dur_ms = []
        for e in entries:
            d = e.get("duration")
            if d is None:
                continue
            u = e.get("duration_unit") or unit
            e["duration_ms"] = round(d * 1000, 3) if u == "s" else round(d, 3)
            dur_ms.append(e["duration_ms"])
        dur_sorted = sorted(dur_ms)

        failures = [e for e in entries if _is_failure(e)]
        warn_count = sum(1 for e in entries if _is_warning(e) and not _is_failure(e))
        critical_count = sum(1 for e in entries if e["level"] in CRITICAL_LEVELS)
        c4 = sum(v for k, v in status_counter.items() if 400 <= k < 500)
        c5 = sum(v for k, v in status_counter.items() if k >= 500)
        level_errors = sum(1 for e in entries if e["level"] in FAILURE_LEVELS)

        fp_counter = Counter(cf.fingerprint(e.get("exception") and f"{e['exception']}: {e['message']}" or e["message"])
                             for e in failures if e.get("message") or e.get("exception"))
        exc_counter = Counter(e["exception"] for e in entries if e.get("exception"))

        endpoint_stats = defaultdict(lambda: {"count": 0, "errors": 0, "client_errors": 0, "server_errors": 0,
                                              "durations": [], "statuses": Counter()})
        for e in entries:
            if not e.get("path"):
                continue
            key = f"{e['method']} {cf.template_path(e['path'])}" if e.get("method") else cf.template_path(e["path"])
            st = endpoint_stats[key]
            st["count"] += 1
            if _is_failure(e):
                st["errors"] += 1
            s = e.get("status")
            if s is not None:
                st["statuses"][s] += 1
                if 400 <= s < 500:
                    st["client_errors"] += 1
                elif s >= 500:
                    st["server_errors"] += 1
            if e.get("duration_ms") is not None:
                st["durations"].append(e["duration_ms"])
        endpoint_table = []
        for ep, st in endpoint_stats.items():
            durs = sorted(st["durations"])
            endpoint_table.append({
                "endpoint": ep, "count": st["count"], "total": st["count"], "errors": st["errors"], "error_count": st["errors"],
                "client_errors": st["client_errors"], "server_errors": st["server_errors"],
                "error_rate": cf.pct(st["errors"], st["count"]),
                "avg_duration": round(sum(durs) / len(durs), 3) if durs else None,
                "p95_duration": _pctl(durs, 0.95), "max_duration": round(durs[-1], 3) if durs else None,
                "status_codes": {str(k): v for k, v in st["statuses"].most_common()},
            })
        endpoint_table.sort(key=lambda x: x["count"], reverse=True)

        hourly = cf.hourly_status(entries, self._hour_key, _is_failure, _is_warning)
        findings = cf.base_findings(parsed, len(failures), warn_count, hourly, fp_counter, unit="entries", failure_word="errors")

        def add(sev, cat, title, detail):
            findings.append({"severity": sev, "category": cat, "title": title, "detail": detail})

        if status_counter:
            http_total = sum(status_counter.values())
            if c5:
                add("critical" if cf.pct(c5, http_total) >= 5 else "warning", "errors",
                    f"{c5:,} server errors (5xx) out of {http_total:,} HTTP requests ({cf.pct(c5, http_total)}%)",
                    "Codes: " + ", ".join(f"{k}: {v}" for k, v in sorted(status_counter.items()) if k >= 500) + ".")
            if c4:
                add("warning" if cf.pct(c4, http_total) >= 10 else "info", "errors",
                    f"{c4:,} client errors (4xx) ({cf.pct(c4, http_total)}%)",
                    "Codes: " + ", ".join(f"{k}: {v}" for k, v in sorted(status_counter.items()) if 400 <= k < 500) + ".")
            hidden = sum(1 for e in entries if (e.get("status") or 0) >= 500 and e["level"] not in FAILURE_LEVELS)
            if hidden:
                add("warning", "errors", f"{hidden:,} HTTP 5xx responses were logged below ERROR level",
                    "They are counted as errors here. Consider logging 5xx responses at ERROR so alerts based on log level catch them.")
        for name, c in exc_counter.most_common(3):
            add("critical" if c >= 10 else "warning", "errors", f"Exception {name} raised {c:,} times",
                "Stack traces are attached to the entries; open them from Error Samples.")
        for row in sorted(endpoint_table, key=lambda r: r["errors"], reverse=True)[:3]:
            if row["count"] >= 10 and row["error_rate"] >= 20:
                add("critical" if row["error_rate"] >= 50 else "warning", "endpoints",
                    f"{row['endpoint']} fails {row['error_rate']}% of the time",
                    f"{row['errors']:,} of {row['count']:,} requests failed "
                    f"({row['client_errors']:,} 4xx, {row['server_errors']:,} 5xx).")
        slow_ms = self.slow_threshold * 1000
        if dur_sorted:
            slow = sum(1 for v in dur_sorted if v > slow_ms)
            if slow:
                add("warning", "latency", f"{slow:,} requests slower than {self.slow_threshold:g}s",
                    f"p95 {_pctl(dur_sorted, 0.95)} ms, max {dur_sorted[-1]} ms.")
            for row in sorted((r for r in endpoint_table if r["count"] >= 10 and r["p95_duration"]),
                              key=lambda r: r["p95_duration"], reverse=True)[:2]:
                if row["p95_duration"] > max(slow_ms / 10, 500):
                    add("warning", "latency", f"{row['endpoint']} is the slowest endpoint (p95 {row['p95_duration']} ms)",
                        f"avg {row['avg_duration']} ms over {row['count']:,} requests.")

        health, reasons = cf.health(len(failures), parsed, critical_count)
        fmt_label = ", ".join(FORMAT_LABELS.get(f, f) for f, _ in format_counter.most_common(3))

        return {
            "log_type": "api_backend",
            "log_type_label": f"Application Log ({fmt_label})" if fmt_label else "Application Log",
            "total_lines": total, "parsed": parsed,
            "parse_errors": self.errors,
            "processing_ms": self.processing_ms,
            "time_range": {"start": self.start_time, "end": self.end_time},
            "_entries": self.entries,
            "_line_numbers": self._line_numbers,
            "findings": cf.finalize(findings),
            "summary": {
                "total_entries": parsed,
                "error_count": len(failures),
                "success_count": parsed - len(failures),
                "warn_count": warn_count,
                "critical_count": critical_count,
                "level_error_count": level_errors,
                "http_4xx": c4, "http_5xx": c5,
                "unique_endpoints": len(endpoint_stats),
                "error_rate": cf.pct(len(failures), parsed),
                "duration_unit": "ms",
                "avg_duration": round(sum(dur_sorted) / len(dur_sorted), 3) if dur_sorted else None,
                "p95_duration": _pctl(dur_sorted, 0.95),
                "p99_duration": _pctl(dur_sorted, 0.99),
                "max_duration": round(dur_sorted[-1], 3) if dur_sorted else None,
                "health": health,
                "warnings": reasons,
                "formats": dict(format_counter),
            },
            "charts": {
                "level_distribution": [{"label": k, "value": v} for k, v in level_counter.most_common()],
                "hourly_timeline": [{"label": h["hour"], "value": h["requests"]} for h in hourly],
                "top_endpoints": [{"label": r["endpoint"], "value": r["count"]} for r in endpoint_table],
                "method_distribution": [{"label": k, "value": v} for k, v in method_counter.most_common()],
                "status_distribution": [{"label": str(k), "value": v} for k, v in status_counter.most_common()],
                "duration_histogram": _histogram(dur_sorted),
                "top_errors": [{"label": fp[:80] + ("..." if len(fp) > 80 else ""), "value": c} for fp, c in fp_counter.most_common()],
            },
            "tables": {
                "levels": [
                    {"level": k, "count": v, "pct": cf.pct(v, parsed), "severity": LEVEL_MAP.get(k, 2)}
                    for k, v in sorted(level_counter.items(), key=lambda kv: -LEVEL_RANK.get(kv[0], 2))
                ],
                "endpoint_details": endpoint_table,
                "exceptions": [{"exception": k, "count": v} for k, v in exc_counter.most_common()],
                "loggers": [{"logger": k, "count": v, "pct": cf.pct(v, parsed)} for k, v in logger_counter.most_common(50)],
                "error_samples": [
                    {"timestamp": e["timestamp"], "level": e["level"], "message": e["message"][:200],
                     "status": e.get("status"), "exception": e.get("exception"),
                     "stack": "\n".join(e.get("stack_lines", []))[:2000] or e.get("stack"), "_entry_idx": i}
                    for i, e in enumerate(entries) if _is_failure(e)
                ][:2000],
                "hourly_status": hourly,
                "peak_hours": cf.peak_hours(hourly),
            },
        }


def _histogram(sorted_vals: list) -> list:
    if not sorted_vals:
        return []
    step = max(1, len(sorted_vals) // 20)
    return [
        {"label": f"≤{round(sorted_vals[min(i + step, len(sorted_vals)) - 1], 1)}ms", "value": min(i + step, len(sorted_vals)) - i}
        for i in range(0, len(sorted_vals), step)
    ]


def _safe_int(v):
    """Kept for backwards compatibility."""
    from app.parsers.app_formats import _int
    return _int(v)


def _safe_float(v):
    """Kept for backwards compatibility."""
    from app.parsers.app_formats import _num
    return _num(v)
