import csv
import io
import re
from app.parsers import PARSERS
from app.config import DETECT_SAMPLE_SIZE

_M = lambda rx, w=1, flags=0: (re.compile(rx, flags), w)

# (pattern, weight). Specific format markers weigh 2 so they beat generic ones (e.g. a HAProxy line carried
# by syslog, or a PostgreSQL line that also "starts with a timestamp" like many app logs).
TYPE_MARKERS = {
    "nginx_access": [
        _M(r'^(?:[\w.-]+(?::\d+)? )?\S+ \S+ \S+ \[\d{1,2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}[^\]]*\] "', 2),          # CLF / combined / vhost
        _M(r'\d+:\d+ \[\d{2}/\w{3}/\d{4}:[\d:.]+\] \S+ \S+/\S+ -?\d+/-?\d+/-?\d+/', 3),                          # HAProxy
        _M(r'^(?:https?|h2|grpcs|wss?) \d{4}-\d{2}-\d{2}T[\d:.]+Z \S+ [\d.:a-f]+:\d+ \S+ -?[\d.]+ -?[\d.]+ -?[\d.]+ \d{3}', 3),  # AWS ALB
        _M(r'^\d{4}-\d{2}-\d{2}T[\d:.]+Z \S+ [\d.]+:\d+ \S+ -?[\d.]+ -?[\d.]+ -?[\d.]+ \d{3} \d{3} \d+ \d+ "', 3),  # classic ELB
        _M(r'^\[\d{4}-\d{2}-\d{2}T[^\]]+\] "[A-Z]+ \S+ [^"]*" \d{3} ', 3),                                          # Envoy / Istio
        _M(r'^\d{9,10}\.\d{3}\s+\d+ \S+ [A-Z_]+/\d{3} \d+ [A-Z]+ ', 3),                                              # Squid
        _M(r'^#Fields: .*\bsc-status\b', 5),                                                                         # IIS / W3C
        _M(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ (?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) /\S* \S+ \d+ ', 3),
        _M(r'"logger"\s*:\s*"http\.log\.access', 3),                                                            # Caddy
        # JSON access line: has an HTTP status + method/request, and is not an app log line (level + message)
        _M(r'^\{(?!(?=.*"(?:level|severity|lvl|log\.level)"\s*:)(?=.*"(?:msg|message)"\s*:))'
           r'(?=.*"(?:status|status_code|statusCode|DownstreamStatus|EdgeResponseStatus)"\s*:\s*"?\d{3}\b)'
           r'(?=.*"(?:request|request_method|RequestMethod|method|ClientRequestMethod|uri|request_uri)"\s*:)', 2),     # JSON access
        _M(r'"httpRequest"\s*:\s*\{.*"requestMethod"', 3),                                                         # GCP LB
    ],
    "nginx_error": [
        _M(r'\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[\w+\]\s+\d+#\d+:', 3),
        _M(r'^\[(?:\w{3} )?\w{3} \d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4}\] \[(?:[\w-]+:)?\w+\]', 3),              # Apache
        _M(r'^\[\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?\] (?:NOTICE|WARNING|ERROR|ALERT):', 3),               # PHP-FPM
    ],
    "container": [
        _M(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\s+(stdout|stderr)\s', 3, re.I),
    ],
    "syslog": [
        _M(r'^(?:<\d{1,3}>)?\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+?(\[\d+\])?:\s', 2),
        _M(r'^(?:<\d{1,3}>)?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*\s+\S+\s+[\w./@-]+(\[\d+\])?:\s', 2),
        _M(r'^<\d{1,3}>1 \d{4}-\d{2}-\d{2}T', 3),                                                                    # RFC 5424
    ],
    "postgres": [
        _M(r'^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:[A-Z]{2,5}|[+-]\d{2}(?::?\d{2})?)?.{0,160}?\b'
           r'(?:LOG|ERROR|FATAL|WARNING|PANIC|STATEMENT|DETAIL|HINT|CONTEXT):  ', 3),
        _M(r'duration:\s*[\d.]+\s*ms\s+(?:statement|execute|parse|bind)', 3),
        _M(r'checkpoint (?:starting|complete):', 3),
        _M(r'database system (?:is ready|was)', 3),
    ],
    "api_backend": [
        _M(r'^\{'),
        _M(r'^\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}'),
        _M(r'^\d{4}-\d{2}-\d{2}[ T][\d:.,]+\s+(?:ERROR|WARN|INFO|DEBUG|TRACE)\s+\d+ --- ', 3),                       # Spring Boot
        _M(r'^\d{4}-\d{2}-\d{2} [\d:,.]+ - [\w.]+ - (?:ERROR|WARNING|INFO|DEBUG|CRITICAL) - ', 3),                   # Python logging
        _M(r'^\[\d{4}-\d{2}-\d{2} [\d:]+ [+-]\d{4}\] \[\d+\] \[(?:INFO|ERROR|WARNING|DEBUG|CRITICAL)\]', 3),         # gunicorn
        _M(r'(?:^|\s)level=(?:debug|info|warn|warning|error|fatal|panic|trace)\b', 2, re.I),                        # logfmt
        _M(r'^[IWEF]\d{4} \d{2}:\d{2}:\d{2}\.\d+\s+\d+ [\w.-]+:\d+\]', 3),                                           # klog
        _M(r'^\d+:[MSCX] \d{1,2} \w{3} \d{4} \d{2}:\d{2}:\d{2}\.\d+ [.\-*#] ', 3),                                    # Redis
        _M(r'\[(?:ERROR|Warning|Note|System)\] \[MY-\d+\]', 3),                                                       # MySQL 8
    ],
    "csv": [
        _M(r'^"?[a-zA-Z_][a-zA-Z0-9_]*"?\s*,\s*"?[a-zA-Z_][a-zA-Z0-9_]*"?\s*,\s*"?[a-zA-Z_][a-zA-Z0-9_]*"?'),
        _M(r'^(?:"[^"]*"|[^",]+)(?:\s*,\s*(?:"[^"]*"|[^",]+)){3,}'),
    ],
}


def detect_csv(raw: str) -> bool:
    """Secondary validation: confirm content is actually CSV."""
    lines = raw.strip().splitlines()
    if len(lines) < 2:
        return False

    try:
        reader = csv.reader(io.StringIO(lines[0].strip()))
        header = [h.strip() for h in next(reader)]
    except Exception:
        return False

    if len(header) < 2:
        return False

    alpha_count = sum(
        1 for f in header
        if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', f)
    )
    if alpha_count < len(header) * 0.5:
        return False

    expected = len(header)
    consistent = 0
    for line in lines[1:min(11, len(lines))]:
        line = line.strip()
        if not line:
            continue
        try:
            reader = csv.reader(io.StringIO(line))
            fields = next(reader)
            if len(fields) == expected:
                consistent += 1
        except Exception:
            continue

    return consistent >= min(3, len(lines) - 1)


def detect_log_type(raw: str) -> tuple[str | None, float, dict[str, int]]:
    """Returns (detected_type, confidence, all_scores)."""
    lines = raw.strip().splitlines()
    sample = lines[:DETECT_SAMPLE_SIZE] if len(lines) > DETECT_SAMPLE_SIZE else lines
    scores = {lt: 0 for lt in TYPE_MARKERS}
    hits = {lt: 0 for lt in TYPE_MARKERS}   # matching lines, unweighted

    for line in sample:
        line = line.strip()
        if not line:
            continue
        for lt, patterns in TYPE_MARKERS.items():
            best_w = 0
            for pat, w in patterns:
                if w > best_w and pat.search(line):
                    best_w = w
            scores[lt] += best_w
            hits[lt] += best_w > 0

    if scores.get("csv", 0) > 0:
        if not detect_csv(raw):
            scores["csv"] = 0
            hits["csv"] = 0

    total_matched = sum(scores.values())
    if not total_matched:
        return None, 0.0, scores

    best = max(scores, key=scores.get)
    if hits[best] < 2 or hits[best] < len(sample) * 0.1:
        return None, 0.0, scores

    # confidence = share of the weighted score that went to the winner
    confidence = round(min(1.0, scores[best] / max(total_matched, 1)), 2)
    return best, confidence, scores


AUTO_DETECT_ERROR = "Could not auto-detect log type. Please select the log type manually."
NO_LOG_LINES_HINT = (
    " No recognizable log lines were found in the file. If you exported it with `docker logs`, note that"
    " many services (PostgreSQL, nginx, MySQL, Redis) write their logs to stderr, which `>` does not capture:"
    " use `docker logs <container> > file.log 2>&1`."
)


def auto_detect_error(scores: dict[str, int] | None) -> str:
    """Error for a failed auto-detect; adds the stderr hint when no line looked like any known format."""
    if scores is not None and not any(scores.values()):
        return AUTO_DETECT_ERROR + NO_LOG_LINES_HINT
    return AUTO_DETECT_ERROR


def parse_and_analyze(raw: str, log_type: str | None = None, exclude_ips: list[str] | None = None, return_parser: bool = False,
                      slow_threshold: float | None = None, critical_threshold: float | None = None,
                      time_from: str | None = None, time_to: str | None = None):
    detection_confidence = None
    detection_scores = None
    if not log_type or log_type == "auto":
        log_type, detection_confidence, detection_scores = detect_log_type(raw)

    if not log_type:
        result = {"error": auto_detect_error(detection_scores), "log_type": None}
        return (result, None) if return_parser else result

    if log_type not in PARSERS:
        result = {"error": f"Unknown log type: {log_type}", "log_type": None}
        return (result, None) if return_parser else result

    try:
        parser = PARSERS[log_type](slow_threshold=slow_threshold, critical_threshold=critical_threshold)
        report = parser.parse(raw, exclude_ips=exclude_ips, time_from=time_from, time_to=time_to)
        report["detected_type"] = log_type
        if detection_confidence is not None:
            report["detection_confidence"] = detection_confidence
            report["detection_scores"] = {k: v for k, v in detection_scores.items() if v > 0}
        if exclude_ips:
            report["excluded_ips"] = exclude_ips
        if time_from or time_to:
            report["time_filter"] = {"from": time_from or "", "to": time_to or ""}
        return (report, parser) if return_parser else report
    except Exception as exc:
        result = {"error": f"Failed to parse {log_type} logs: {exc}", "log_type": log_type}
        return (result, None) if return_parser else result


def detect_log_type_from_file(filepath: str) -> tuple[str | None, float, dict[str, int]]:
    """Detect log type by reading a sample from a file."""
    sample_lines = []
    try:
        with open(filepath, "r", errors="replace") as f:
            for i, line in enumerate(f):
                if i >= DETECT_SAMPLE_SIZE:
                    break
                sample_lines.append(line)
    except Exception:
        return None, 0.0, {}

    if not sample_lines:
        return None, 0.0, {}

    raw_sample = "".join(sample_lines)
    return detect_log_type(raw_sample)


def parse_and_analyze_file(filepath: str, log_type: str | None = None, exclude_ips: list[str] | None = None, return_parser: bool = False,
                      slow_threshold: float | None = None, critical_threshold: float | None = None,
                      time_from: str | None = None, time_to: str | None = None):
    """Parse and analyze from a file path (streaming, memory-efficient)."""
    detection_confidence = None
    detection_scores = None

    if not log_type or log_type == "auto":
        log_type, detection_confidence, detection_scores = detect_log_type_from_file(filepath)

    if not log_type:
        result = {"error": auto_detect_error(detection_scores), "log_type": None}
        return (result, None) if return_parser else result

    if log_type not in PARSERS:
        result = {"error": f"Unknown log type: {log_type}", "log_type": None}
        return (result, None) if return_parser else result

    try:
        parser = PARSERS[log_type](slow_threshold=slow_threshold, critical_threshold=critical_threshold)
        report = parser.parse_file(filepath, exclude_ips=exclude_ips, time_from=time_from, time_to=time_to)
        report["detected_type"] = log_type
        if detection_confidence is not None:
            report["detection_confidence"] = detection_confidence
            report["detection_scores"] = {k: v for k, v in detection_scores.items() if v > 0}
        if exclude_ips:
            report["excluded_ips"] = exclude_ips
        if time_from or time_to:
            report["time_filter"] = {"from": time_from or "", "to": time_to or ""}
        return (report, parser) if return_parser else report
    except Exception as exc:
        result = {"error": f"Failed to parse {log_type} logs: {exc}", "log_type": log_type}
        return (result, None) if return_parser else result
