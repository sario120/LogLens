"""Findings shared by every log type: hourly success/failure counters, peak hours,
error spikes, silent gaps, recurring errors and an overall health verdict.

Parsers classify each entry as a failure / warning / ok and add their own
type-specific findings on top (see `finalize`).
"""
import re
from collections import Counter, defaultdict
from statistics import mean, pstdev

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

_UUID = re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.I)
_HEX = re.compile(r'\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b', re.I)
_IP = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b')
_NUM = re.compile(r'\d+')
_QUOTED = re.compile(r'"[^"]{0,200}"|\'[^\']{0,200}\'')
_PATH_ID = re.compile(r'/(?:\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f-]{27})(?=/|$)', re.I)


def fingerprint(msg: str, limit: int = 160) -> str:
    """Collapse variable parts so repeated errors group together."""
    s = _UUID.sub('<uuid>', msg or '')
    s = _IP.sub('<ip>', s)
    s = _HEX.sub('<hex>', s)
    s = _QUOTED.sub('"…"', s)
    s = _NUM.sub('N', s)
    return re.sub(r'\s+', ' ', s).strip()[:limit]


def template_path(path: str) -> str:
    """/users/123/orders/abc123def456 -> /users/{id}/orders/{id}; query string dropped."""
    if not path:
        return path
    return _PATH_ID.sub('/{id}', path.split('?', 1)[0])


def pct(part, whole) -> float:
    return round(part / whole * 100, 2) if whole else 0.0


def hourly_status(entries, hour_key, is_failure, is_warning=None) -> list[dict]:
    b = defaultdict(lambda: {"total": 0, "failures": 0, "warnings": 0})
    for e in entries:
        h = b[hour_key(e.get("timestamp"))]
        h["total"] += 1
        if is_failure(e):
            h["failures"] += 1
        elif is_warning and is_warning(e):
            h["warnings"] += 1
    rows = []
    for hour in sorted(b):
        h = b[hour]
        rows.append({
            "hour": hour, "requests": h["total"],
            "success": h["total"] - h["failures"] - h["warnings"],
            "failures": h["failures"], "warnings": h["warnings"],
            "error_rate": pct(h["failures"], h["total"]),
        })
    return rows


def peak_hours(hourly: list[dict], n: int = 5) -> list[dict]:
    return sorted((h for h in hourly if h["hour"] != "unknown"), key=lambda r: r["requests"], reverse=True)[:n]


def base_findings(total: int, failures: int, warnings: int, hourly: list[dict],
                  error_fingerprints: Counter | None = None, unit: str = "entries",
                  failure_word: str = "errors") -> list[dict]:
    out = []

    def add(sev, cat, title, detail):
        out.append({"severity": sev, "category": cat, "title": title, "detail": detail})

    if not total:
        return out
    rate = pct(failures, total)
    if failures:
        sev = "critical" if rate >= 20 else "warning" if rate >= 2 else "info"
        add(sev, "errors", f"{rate}% of {unit} are {failure_word} ({failures:,} of {total:,})",
            f"{warnings:,} warnings and {total - failures - warnings:,} normal {unit}.")
    else:
        add("info", "errors", f"No {failure_word} found", f"None of the {total:,} {unit} are {failure_word}.")

    if error_fingerprints:
        for fp, c in error_fingerprints.most_common(5):
            share = pct(c, failures or total)
            sev = "critical" if share >= 40 and c >= 10 else "warning" if c >= 3 else "info"
            add(sev, "errors", f"Recurring: {fp[:110]}", f"Seen {c:,} times ({share}% of all {failure_word}).")

    active = [h for h in hourly if h["hour"] != "unknown" and h["requests"] > 0]
    for i, h in enumerate(peak_hours(active, 3)):
        add("info", "traffic", f"Peak hour #{i + 1}: {h['hour']} with {h['requests']:,} {unit}",
            f"{h['success']:,} ok, {h['failures']:,} {failure_word} ({h['error_rate']}%), {h['warnings']:,} warnings.")
    if len(active) >= 4:
        vols = [h["requests"] for h in active]
        m, sd = mean(vols), pstdev(vols)
        for h in active:
            if sd and (h["requests"] - m) / sd >= 2:
                add("warning", "traffic", f"Volume spike at {h['hour']}",
                    f"{h['requests']:,} {unit} vs an hourly average of {round(m):,} ({round(h['requests'] / m, 1)}x).")
        rates = [h["error_rate"] for h in active if h["requests"] >= 10]
        if len(rates) >= 4:
            em, esd = mean(rates), pstdev(rates)
            for h in active:
                if h["requests"] >= 10 and esd and (h["error_rate"] - em) / esd >= 2 and h["error_rate"] - em >= 5:
                    add("critical" if h["error_rate"] >= 50 else "warning", "errors",
                        f"{failure_word.capitalize()} spike at {h['hour']} ({h['error_rate']}%)",
                        f"{h['failures']:,} of {h['requests']:,} {unit}, vs an hourly average of {round(em, 1)}%.")
        worst = max(active, key=lambda h: h["failures"])
        if worst["failures"]:
            add("info", "errors", f"Most {failure_word} at {worst['hour']}",
                f"{worst['failures']:,} {failure_word} ({worst['error_rate']}%) out of {worst['requests']:,} {unit}.")
        gaps = _hour_gaps([h["hour"] for h in active])
        if gaps:
            add("warning", "traffic", f"{len(gaps)} silent gap(s) in the timeline",
                "No entries between " + "; ".join(f"{a} and {b}" for a, b in gaps[:3])
                + ". A gap can mean the service was down, the logs rotated, or nothing was logged.")
    return out


def _hour_gaps(hours: list[str]) -> list[tuple[str, str]]:
    """Find runs of >= 2 missing hours between hourly buckets keyed 'YYYY-MM-DD HH:00'."""
    from datetime import datetime, timedelta
    parsed = []
    for h in hours:
        try:
            parsed.append(datetime.strptime(h, "%Y-%m-%d %H:%M"))
        except ValueError:
            return []
    parsed.sort()
    gaps = []
    for a, b in zip(parsed, parsed[1:]):
        if b - a > timedelta(hours=2):
            gaps.append((a.strftime("%Y-%m-%d %H:00"), b.strftime("%Y-%m-%d %H:00")))
    return gaps


def health(failures: int, total: int, critical_count: int = 0, extra_reasons: list[str] | None = None,
           warn_rate: float = 2.0, crit_rate: float = 20.0) -> tuple[str, list[str]]:
    rate = pct(failures, total)
    reasons = list(extra_reasons or [])
    if critical_count:
        reasons.insert(0, f"{critical_count:,} critical/fatal entries")
    if failures:
        reasons.append(f"{failures:,} errors ({rate}%)")
    if critical_count or rate >= crit_rate:
        level = "critical"
    elif rate >= warn_rate or extra_reasons:
        level = "degraded"
    else:
        level = "healthy"
    return level, reasons


def finalize(findings: list[dict]) -> list[dict]:
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return findings
