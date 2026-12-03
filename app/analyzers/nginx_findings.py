"""Rule-based findings / anomaly commentary for nginx access logs.

Produces human-readable observations ("findings") from parsed entries plus a
per-hour success/failure breakdown and the peak traffic hours.
"""
from collections import Counter, defaultdict
from statistics import mean, pstdev

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

STATUS_HINTS = {
    400: "Bad Request: the server rejected the request as malformed (bad headers, body, query params or "
         "an oversized cookie/header). This usually comes from the client or the request format, not a backend crash.",
    401: "Unauthorized: requests without valid credentials.",
    403: "Forbidden: requests denied by auth or ACL rules.",
    404: "Not Found: clients requesting paths that don't exist.",
    408: "Request Timeout: clients too slow to send their request.",
    413: "Payload Too Large: request bodies over client_max_body_size.",
    429: "Too Many Requests: rate limiting is kicking in.",
    499: "Client Closed Request: the client gave up and disconnected before nginx answered, "
         "usually because the client timed out waiting for a slow upstream.",
    500: "Internal Server Error from the upstream application.",
    502: "Bad Gateway: the upstream was unreachable or returned an invalid response.",
    503: "Service Unavailable: the upstream was overloaded or down.",
    504: "Gateway Timeout: the upstream did not answer within proxy_read_timeout.",
}


def _pct(part: int | float, whole: int | float) -> float:
    return round(part / whole * 100, 2) if whole else 0.0


def _p95(vals: list[float]) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    return round(s[min(int(len(s) * 0.95), len(s) - 1)], 3)


def _avg(vals: list[float]) -> float | None:
    return round(sum(vals) / len(vals), 3) if vals else None


def _strip_query(path: str) -> str:
    return path.split("?", 1)[0]


def build_hourly_status(entries: list[dict], hour_key) -> list[dict]:
    """Per-hour counters: requests, success (<400), failures (>=400), 4xx/5xx/499 split."""
    buckets: dict[str, dict] = defaultdict(lambda: {"requests": 0, "success": 0, "failures": 0,
                                                     "client_errors": 0, "server_errors": 0,
                                                     "statuses": Counter(), "rt": []})
    for e in entries:
        b = buckets[hour_key(e["timestamp"])]
        st = e["status"]
        b["requests"] += 1
        b["statuses"][st] += 1
        if st >= 400:
            b["failures"] += 1
            if st >= 500:
                b["server_errors"] += 1
            else:
                b["client_errors"] += 1
        else:
            b["success"] += 1
        if e.get("response_time") is not None:
            b["rt"].append(e["response_time"])
    rows = []
    for h in sorted(buckets):
        b = buckets[h]
        rows.append({
            "hour": h,
            "requests": b["requests"],
            "success": b["success"],
            "failures": b["failures"],
            "client_errors": b["client_errors"],
            "server_errors": b["server_errors"],
            "error_rate": _pct(b["failures"], b["requests"]),
            "status_codes": {str(k): v for k, v in sorted(b["statuses"].items())},
            "avg_rt": _avg(b["rt"]),
            "p95_rt": _p95(b["rt"]),
        })
    return rows


def peak_hours(hourly: list[dict], n: int = 3) -> list[dict]:
    return sorted(hourly, key=lambda r: r["requests"], reverse=True)[:n]


def build_findings(entries: list[dict], ip_table: list[dict], hourly: list[dict],
                   slow_threshold: float, critical_threshold: float) -> list[dict]:
    findings: list[dict] = []
    total = len(entries)
    if not total:
        return findings

    def add(severity, category, title, detail):
        findings.append({"severity": severity, "category": category, "title": title, "detail": detail})

    status = Counter(e["status"] for e in entries)
    fails = sum(v for k, v in status.items() if k >= 400)
    c4 = sum(v for k, v in status.items() if 400 <= k < 500)
    c5 = sum(v for k, v in status.items() if k >= 500)
    overall_rate = _pct(fails, total)

    # --- Overall error picture ---
    if fails:
        sev = "critical" if overall_rate >= 25 or _pct(c5, total) >= 5 else "warning" if overall_rate >= 5 else "info"
        add(sev, "errors", f"{overall_rate}% of requests failed ({fails:,} of {total:,})",
            f"{c4:,} client-side 4xx and {c5:,} server-side 5xx responses; {total - fails:,} succeeded."
            + (" No 5xx at all, so nginx and the backend didn't crash; the failures are rejected or abandoned requests."
               if c4 and not c5 else ""))
    else:
        add("info", "errors", "No error responses", f"All {total:,} requests returned a status below 400.")

    # --- Per status code commentary (codes making up >=1% or any 5xx) ---
    for code, cnt in sorted(status.items()):
        if code < 400:
            continue
        share = _pct(cnt, total)
        if share < 1 and code < 500:
            continue
        hint = STATUS_HINTS.get(code, "")
        sev = "critical" if share >= 20 or (code >= 500 and share >= 2) else "warning"
        code_entries = [e for e in entries if e["status"] == code]
        paths = Counter(_strip_query(e["path"]) for e in code_entries).most_common(3)
        top = ", ".join(f"{p} ({c:,})" for p, c in paths)
        add(sev, "errors", f"{code} responses: {cnt:,} ({share}%)",
            f"{hint} Top endpoints: {top}.".strip())

    # --- 499 deep-dive: how long did clients wait before giving up? ---
    e499 = [e for e in entries if e["status"] == 499 and e.get("response_time") is not None]
    if len(e499) >= 5:
        waits = sorted(e["response_time"] for e in e499)
        med = waits[len(waits) // 2]
        ok_rt = [e["response_time"] for e in entries if e["status"] < 400 and e.get("response_time") is not None]
        no_hdr = sum(1 for e in entries if e["status"] == 499 and e.get("upstream_header_time") is None)
        detail = (f"Clients waited a median of {round(med, 2)}s (max {round(waits[-1], 2)}s) before disconnecting"
                  + (f", vs a median of {round(sorted(ok_rt)[len(ok_rt) // 2], 2)}s for successful requests" if ok_rt else "")
                  + ".")
        close = sum(1 for w in waits if abs(w - med) <= max(1.0, med * 0.05))
        if med > 5 and close / len(waits) >= 0.5:
            detail += (f" {_pct(close, len(waits))}% of them cluster around {round(med)}s, which looks like a fixed "
                       f"client or load-balancer timeout. The upstream is slower than the client is willing to wait.")
        if no_hdr:
            detail += f" {no_hdr:,} of the 499s never received a response header from the upstream."
        add("warning", "latency", "Clients are abandoning slow requests (499)", detail)

    # --- Latency ceiling / timeouts ---
    rts = [e["response_time"] for e in entries if e.get("response_time") is not None]
    if rts:
        mx = max(rts)
        over_crit = sum(1 for v in rts if v > critical_threshold)
        over_slow = sum(1 for v in rts if v > slow_threshold)
        if over_slow:
            add("critical" if over_crit else "warning", "latency",
                f"{over_slow:,} requests ({_pct(over_slow, len(rts))}%) took longer than {slow_threshold:g}s",
                f"{over_crit:,} took longer than {critical_threshold:g}s. The slowest took {round(mx, 3)}s.")
        near = sum(1 for v in rts if v >= mx * 0.97)
        if mx > slow_threshold and near >= max(10, len(rts) * 0.01):
            add("warning", "latency", f"Response times hit a ceiling around {round(mx)}s",
                f"{near:,} requests finished within 3% of the maximum ({round(mx, 3)}s). A cluster like this "
                f"usually means a timeout (proxy_read_timeout, an app worker timeout, or the client's own) "
                f"is cutting requests off, not that they finished naturally.")

    # --- Upstream breakdown ---
    pairs = [(e["upstream_header_time"], e["upstream_response_time"]) for e in entries
             if e.get("upstream_header_time") is not None and e.get("upstream_response_time")]
    ucts = [e["upstream_connect_time"] for e in entries if e.get("upstream_connect_time") is not None]
    if pairs:
        hdr_share = sum(h for h, _ in pairs) / max(sum(u for _, u in pairs), 1e-9)
        if hdr_share >= 0.7 and (_avg([u for _, u in pairs]) or 0) > 1:
            add("warning", "upstream", "Time is spent inside the backend, not on the network",
                f"On average {round(hdr_share * 100)}% of upstream time passes before the first response byte (uht). "
                f"The application is slow to process requests, so check DB queries, external calls and worker saturation."
                + (f" Upstream connect time averages only {_avg(ucts)}s, so the network and connection setup are fine."
                   if ucts and (_avg(ucts) or 0) < 0.05 else ""))
    missing_up = sum(1 for e in entries if e.get("upstream_response_time") is not None
                     and e.get("upstream_header_time") is None)
    if missing_up:
        add("info", "upstream", f"{missing_up:,} requests have no upstream header time",
            "The upstream never sent a response header for these requests, either because the client "
            "disconnected first or nginx handled the request itself.")

    # --- Client / IP analysis ---
    if ip_table:
        rates = [r["error_rate"] for r in ip_table if r["total"] >= 20]
        if len(rates) >= 3:
            sd = pstdev(rates)
            if fails and sd < 10 and min(rates) > 0:
                add("warning", "clients", "Errors are spread evenly across all clients",
                    f"Every active IP has an error rate between {min(rates)}% and {max(rates)}% "
                    f"(std dev {round(sd, 1)} pts). The cause is systemic (a backend or config issue), not one misbehaving client.")
        for r in ip_table:
            if r["total"] < 20:
                continue
            if r["error_rate"] >= max(overall_rate + 20, overall_rate * 1.5) and r["error_rate"] >= 10:
                add("warning", "clients", f"{r['ip']} has an unusually high error rate ({r['error_rate']}%)",
                    f"{r['error_count']:,} of {r['total']:,} requests failed, vs {overall_rate}% overall. "
                    f"Status codes: {', '.join(f'{k}: {v}' for k, v in sorted(r['status_codes'].items()))}.")
        top = ip_table[0]
        if len(ip_table) > 1 and top["total"] / total >= 0.5:
            add("info", "clients", f"{top['ip']} generates {_pct(top['total'], total)}% of all traffic",
                "A single client dominates the traffic. Check whether this is expected, e.g. a proxy, health checker or batch job.")

    # --- Endpoint analysis ---
    ep = defaultdict(lambda: {"n": 0, "f": 0, "rt": []})
    for e in entries:
        d = ep[_strip_query(e["path"])]
        d["n"] += 1
        if e["status"] >= 400:
            d["f"] += 1
        if e.get("response_time") is not None:
            d["rt"].append(e["response_time"])
    bad = sorted(((p, d) for p, d in ep.items() if d["n"] >= 20 and _pct(d["f"], d["n"]) >= 50),
                 key=lambda x: x[1]["f"], reverse=True)[:5]
    for p, d in bad:
        add("critical" if _pct(d["f"], d["n"]) >= 90 else "warning", "endpoints",
            f"{p} fails {_pct(d['f'], d['n'])}% of the time",
            f"{d['f']:,} of {d['n']:,} requests to this endpoint returned >=400.")
    slow = sorted(((p, d) for p, d in ep.items() if d["n"] >= 20 and (_p95(d["rt"]) or 0) > slow_threshold),
                  key=lambda x: _p95(x[1]["rt"]) or 0, reverse=True)[:3]
    for p, d in slow:
        add("warning", "endpoints", f"{p} is slow (p95 {_p95(d['rt'])}s)",
            f"avg {_avg(d['rt'])}s across {d['n']:,} requests.")

    # --- Hourly: peaks and anomalies ---
    active = [h for h in hourly if h["requests"] > 0]
    if active:
        for i, h in enumerate(peak_hours(active, 3)):
            add("info", "traffic", f"Peak hour #{i + 1}: {h['hour']} with {h['requests']:,} requests",
                f"{h['success']:,} succeeded, {h['failures']:,} failed ({h['error_rate']}%): "
                f"{h['client_errors']:,} 4xx, {h['server_errors']:,} 5xx. "
                f"Status codes: {', '.join(f'{k}: {v}' for k, v in h['status_codes'].items())}."
                + (f" avg RT {h['avg_rt']}s, p95 {h['p95_rt']}s." if h["avg_rt"] is not None else ""))
    if len(active) >= 4:
        reqs = [h["requests"] for h in active]
        m, sd = mean(reqs), pstdev(reqs)
        for h in active:
            if sd and (h["requests"] - m) / sd >= 2:
                add("warning", "traffic", f"Traffic spike at {h['hour']}",
                    f"{h['requests']:,} requests vs an hourly average of {round(m):,} ({round(h['requests'] / m, 1)}x).")
        erates = [h["error_rate"] for h in active if h["requests"] >= 20]
        if len(erates) >= 4:
            em, esd = mean(erates), pstdev(erates)
            for h in active:
                if h["requests"] >= 20 and esd and (h["error_rate"] - em) / esd >= 2 and h["error_rate"] - em >= 10:
                    add("critical" if h["error_rate"] >= 50 else "warning", "errors",
                        f"Error spike at {h['hour']} ({h['error_rate']}%)",
                        f"{h['failures']:,} of {h['requests']:,} requests failed, vs an hourly average error rate of {round(em, 1)}%.")
        worst = max(active, key=lambda h: (h["failures"], h["requests"]))
        if worst["failures"]:
            add("info", "errors", f"Most failures happened at {worst['hour']}",
                f"{worst['failures']:,} failures ({worst['error_rate']}%) out of {worst['requests']:,} requests.")

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return findings
