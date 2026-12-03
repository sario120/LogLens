"""Line-format recognisers for application / service logs.

Each recogniser returns a normalised dict or None:
    timestamp  ISO-like 'YYYY-MM-DDTHH:MM:SS[.fff]' (best effort)
    level      trace|debug|info|notice|warn|error|critical|fatal
    message, logger, thread, pid, format
    method, path, status, duration (+ duration_unit 'ms'|'s') when the line describes an HTTP request
"""
import json
import re
from datetime import datetime, timezone

LEVEL_ALIASES = {
    "trace": "trace", "trc": "trace", "verbose": "debug", "debug": "debug", "dbg": "debug", "fine": "debug",
    "finer": "trace", "finest": "trace", "config": "info",
    "info": "info", "inf": "info", "information": "info", "informational": "info", "note": "info", "system": "info",
    "notice": "notice", "warn": "warn", "warning": "warn", "wrn": "warn",
    "error": "error", "err": "error", "eror": "error", "severe": "error",
    "crit": "critical", "critical": "critical", "alert": "critical", "emerg": "critical", "emergency": "critical",
    "fatal": "fatal", "panic": "fatal", "dpanic": "fatal",
}
# pino / bunyan numeric levels
NUMERIC_LEVELS = {10: "trace", 20: "debug", 30: "info", 40: "warn", 50: "error", 60: "fatal"}
# syslog numeric severities (GELF etc.)
SYSLOG_LEVELS = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warn", 5: "notice", 6: "info", 7: "debug"}
LETTER_LEVELS = {"I": "info", "W": "warn", "E": "error", "F": "fatal", "D": "debug", "T": "trace", "C": "critical"}
REDIS_LEVELS = {".": "debug", "-": "info", "*": "notice", "#": "warn"}

FAILURE_LEVELS = {"error", "critical", "fatal"}
CRITICAL_LEVELS = {"critical", "fatal"}
LEVEL_RANK = {"trace": 0, "debug": 1, "info": 2, "notice": 3, "warn": 4, "error": 5, "critical": 6, "fatal": 7}

_LV = r'(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|CRIT(?:ICAL)?|FATAL|PANIC|ALERT|EMERG)'
_TS = r'(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s?(?:Z|[+-]\d{2}:?\d{2}|UTC))?)'

SPRING = re.compile(_TS + r'\s+' + _LV + r'\s+(?P<pid>\d+)\s+---\s+\[(?P<thread>[^\]]*)\]\s+(?P<logger>\S+)\s*:\s?(?P<msg>.*)$', re.I)
PY_DASH = re.compile(_TS + r'\s+-\s+(?P<logger>\S+)\s+-\s+' + _LV + r'\s+-\s+(?P<msg>.*)$', re.I)
FLASK = re.compile(r'^\[' + _TS + r'\]\s+' + _LV + r'\s+in\s+(?P<logger>\S+?):\s(?P<msg>.*)$', re.I)
GUNICORN = re.compile(r'^\[' + _TS + r'\]\s+\[(?P<pid>\d+)\]\s+\[' + _LV + r'\]\s+(?P<msg>.*)$', re.I)
LOG4J = re.compile(_TS + r'\s+(?:\[(?P<thread>[^\]]+)\]\s+)?\[?' + _LV + r'\]?\s+(?:\[(?P<thread2>[^\]]+)\]\s+)?'
                   r'(?:(?P<logger>[A-Za-z_][\w.$]*(?:\.[\w$]+)+|[A-Za-z_]\w*)\s*(?:-|:)\s+)?(?P<msg>.*)$', re.I)
MYSQL = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?P<thread>\d+)\s+\[(?P<level>Note|Warning|ERROR|Error|System)\]'
                   r'\s+(?:\[(?P<code>MY-\d+)\]\s+)?(?:\[(?P<logger>\w+)\]\s+)?(?P<msg>.*)$')
REDIS = re.compile(r'^(?P<pid>\d+):(?P<role>[XCSM])\s+(?P<ts>\d{1,2} \w{3} \d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<sym>[.\-*#])\s+(?P<msg>.*)$')
KLOG = re.compile(r'^(?P<lvl>[IWEF])(?P<md>\d{4})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<pid>\d+)\s+(?P<logger>[^\]]+)\]\s(?P<msg>.*)$')
GENERIC = re.compile(r'^\[?' + _TS + r'\]?\s+(?:\[[^\]]*\]\s+){0,2}[\[(<]?' + _LV + r'[\])>]?[:\s]\s*(?P<msg>.*)$', re.I)
LOGFMT_PAIR = re.compile(r'(\w[\w.\-]*)=("(?:[^"\\]|\\.)*"|\S*)')

HTTP_IN_TEXT = re.compile(r'"?\b(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<path>/\S*?)(?:\s+HTTP/[\d.]+)?"?'
                          r'(?:\s+(?:->|=>|status[=:]?|returned|-)?\s*)(?P<status>[1-5]\d{2})\b')
DURATION_IN_TEXT = re.compile(r'\b(?:in|took|duration[=:]?|elapsed[=:]?|latency[=:]?)?\s*(?P<v>\d+(?:\.\d+)?)\s*(?P<u>ms|s|µs|us)\b')

STACK_START = re.compile(r'^(?:Traceback \(most recent call last\)|at\s+[\w$.<>]+\(|at\s+\S+\s+\(|Caused by:|\.\.\. \d+ (?:more|common frames)'
                         r'|goroutine \d+ \[|panic:|File ".+", line \d+|[\w$.]+(?:Exception|Error)(?::|$))')
EXCEPTION_NAME = re.compile(r'\b((?:[\w$]+\.)*[A-Za-z_$][\w$]*?(?:Exception|Error))\b(?!\s+(?:on|in|receiving|while|from)\b)')
_GENERIC_EXC = {"Exception", "Error"}


def norm_level(raw) -> str:
    if raw is None:
        return "info"
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        n = int(raw)
        return NUMERIC_LEVELS.get(n) or SYSLOG_LEVELS.get(n, "info")
    s = str(raw).strip().lower()
    if s.isdigit():
        return norm_level(int(s))
    if len(s) <= 2 and s[:1].upper() in LETTER_LEVELS:  # mongo "E", "W", "D1"
        return LETTER_LEVELS[s[:1].upper()]
    return LEVEL_ALIASES.get(s, "info")


def norm_ts(v) -> str:
    """Best-effort conversion to 'YYYY-MM-DDTHH:MM:SS[.fff]'."""
    if v is None or v == "":
        return ""
    if isinstance(v, dict):  # mongo {"$date": "..."}
        v = v.get("$date") or next(iter(v.values()), "")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        x = float(v)
        if x > 1e17:
            x /= 1e9   # ns
        elif x > 1e14:
            x /= 1e6   # us
        elif x > 1e11:
            x /= 1e3   # ms
        try:
            return datetime.fromtimestamp(x, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23]
        except (OverflowError, OSError, ValueError):
            return str(v)
    s = str(v).strip()
    if re.fullmatch(r'\d{10,19}(?:\.\d+)?', s):
        return norm_ts(float(s))
    s = s.replace(",", ".", 1) if re.match(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2},', s) else s
    m = re.match(r'(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)', s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}"
    for fmt in ("%d %b %Y %H:%M:%S.%f", "%d %b %Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(s.split(" +")[0].split(" -")[0], fmt).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    return s


def _num(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _int(v):
    n = _num(v)
    return int(n) if n is not None else None


def _dig(d: dict, *paths):
    """First non-empty value among dotted paths. A literal dotted key (ECS style "log.level")
    wins over nesting ({"log": {"level": ...}}); both are supported."""
    for p in paths:
        if p in d and d[p] not in (None, ""):
            return d[p]
        cur = d
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, "") and not isinstance(cur, dict):
            return cur
    return None


def _duration_from(d: dict):
    for key, unit in (("duration_ms", "ms"), ("latency_ms", "ms"), ("elapsed_ms", "ms"), ("response_time_ms", "ms"),
                      ("took_ms", "ms"), ("durationMs", "ms"), ("responseTime", "ms"), ("response_time", None),
                      ("duration", None), ("latency", None), ("elapsed", None), ("took", None),
                      ("http.response.duration", None), ("event.duration", "ns")):
        v = _dig(d, key)
        if v is None:
            continue
        if isinstance(v, str):
            m = re.fullmatch(r'\s*(\d+(?:\.\d+)?)\s*(ms|s|us|µs|ns)?\s*', v)
            if not m:
                continue
            val, u = float(m.group(1)), m.group(2)
            unit = unit or {"us": "us", "µs": "us"}.get(u, u)
        else:
            val = _num(v)
            if val is None:
                continue
        if unit == "ns":
            return val / 1e6, "ms"
        if unit == "us":
            return val / 1e3, "ms"
        return val, unit  # unit may be None -> decided later from the distribution
    return None, None


def parse_json(line: str) -> dict | None:
    try:
        d = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(d, dict):
        return None
    level_raw = _dig(d, "level", "lvl", "severity", "loglevel", "log_level", "log.level", "@l", "s", "levelname", "Level")
    ts = _dig(d, "timestamp", "time", "ts", "@timestamp", "@t", "t", "date", "datetime", "asctime", "Timestamp")
    msg = _dig(d, "message", "msg", "@m", "@mt", "log", "error.message", "err.message", "error", "event", "Message")
    if isinstance(msg, (dict, list)):
        msg = json.dumps(msg)[:500]
    status = _int(_dig(d, "status", "status_code", "statusCode", "http.status_code", "http.response.status_code",
                       "res.statusCode", "response.status", "attr.status"))
    duration, unit = _duration_from(d)
    err = _dig(d, "error.stack_trace", "err.stack", "stack", "exception", "exc_info", "stack_trace")
    entry = {
        "timestamp": norm_ts(ts), "level": norm_level(level_raw), "message": str(msg or ""),
        "logger": _dig(d, "logger", "logger_name", "name", "c", "log.logger", "component", "module"),
        "thread": _dig(d, "thread", "thread_name"), "pid": _dig(d, "pid", "process.pid"),
        "method": _dig(d, "method", "http_method", "req_method", "req.method", "http.method", "http.request.method", "request.method"),
        "path": _dig(d, "path", "url", "uri", "endpoint", "route", "req.url", "http.url", "http.target", "url.path", "request.uri"),
        "status": status, "duration": duration, "duration_unit": unit,
        "request_id": _dig(d, "request_id", "req_id", "requestId", "trace_id", "traceId", "correlation_id"),
        "format": "json",
    }
    if level_raw is None and status is not None:
        entry["level"] = "error" if status >= 500 else "warn" if status >= 400 else "info"
    if err:
        entry["stack"] = str(err)[:4000]
        m = EXCEPTION_NAME.search(str(err))
        if m:
            entry["exception"] = m.group(1)
    known = {"level", "lvl", "severity", "loglevel", "log_level", "timestamp", "time", "ts", "@timestamp", "message", "msg",
             "method", "path", "url", "uri", "status", "duration", "request_id", "s", "t", "c", "@t", "@l", "@m", "@mt"}
    entry["extra"] = {k: v for k, v in d.items() if k not in known and not isinstance(v, (dict, list))}
    return entry


def parse_logfmt(line: str) -> dict | None:
    if "=" not in line or not re.search(r'\b(?:level|lvl|severity)=', line):
        return None
    pairs = {k: (v[1:-1].replace('\\"', '"') if v.startswith('"') else v) for k, v in LOGFMT_PAIR.findall(line)}
    if not pairs:
        return None
    duration, unit = _duration_from(pairs)
    return {
        "timestamp": norm_ts(pairs.get("time") or pairs.get("ts") or pairs.get("timestamp") or pairs.get("t")),
        "level": norm_level(pairs.get("level") or pairs.get("lvl") or pairs.get("severity")),
        "message": pairs.get("msg") or pairs.get("message") or pairs.get("err") or pairs.get("error") or line,
        "logger": pairs.get("logger") or pairs.get("caller") or pairs.get("component") or pairs.get("module"),
        "method": pairs.get("method"), "path": pairs.get("path") or pairs.get("uri") or pairs.get("url"),
        "status": _int(pairs.get("status") or pairs.get("status_code")),
        "duration": duration, "duration_unit": unit, "request_id": pairs.get("request_id") or pairs.get("trace_id"),
        "format": "logfmt",
    }


def _text_entry(fmt: str, ts, level, msg, logger=None, thread=None, pid=None) -> dict:
    e = {"timestamp": norm_ts(ts), "level": level, "message": (msg or "").strip(), "logger": logger,
         "thread": thread, "pid": pid, "method": None, "path": None, "status": None,
         "duration": None, "duration_unit": None, "request_id": None, "format": fmt}
    m = HTTP_IN_TEXT.search(e["message"])
    if m:
        e["method"], e["path"], e["status"] = m.group("method"), m.group("path"), int(m.group("status"))
        dm = DURATION_IN_TEXT.search(e["message"], m.end())
        if dm:
            v, u = float(dm.group("v")), dm.group("u")
            e["duration"], e["duration_unit"] = (v / 1000, "ms") if u in ("us", "µs") else (v, u)
    ex = EXCEPTION_NAME.search(e["message"])
    if ex and level in FAILURE_LEVELS:
        e["exception"] = ex.group(1)
    return e


def parse_text(line: str) -> dict | None:
    for fmt, rx in (("spring_boot", SPRING), ("python", PY_DASH), ("flask", FLASK), ("gunicorn", GUNICORN)):
        m = rx.match(line)
        if m:
            g = m.groupdict()
            return _text_entry(fmt, g["ts"], norm_level(g["level"]), g["msg"], g.get("logger"), g.get("thread"), g.get("pid"))
    m = MYSQL.match(line)
    if m:
        g = m.groupdict()
        e = _text_entry("mysql", g["ts"], norm_level(g["level"]), g["msg"], g.get("logger") or "mysqld", g.get("thread"))
        if g.get("code"):
            e["code"] = g["code"]
        return e
    m = REDIS.match(line)
    if m:
        g = m.groupdict()
        return _text_entry("redis", g["ts"], REDIS_LEVELS[g["sym"]], g["msg"], "redis-" + {"M": "master", "S": "replica", "C": "child", "X": "sentinel"}[g["role"]], pid=g["pid"])
    m = KLOG.match(line)
    if m:
        g = m.groupdict()
        ts = f"{datetime.now().year}-{g['md'][:2]}-{g['md'][2:]}T{g['time']}"
        return _text_entry("klog", ts, LETTER_LEVELS[g["lvl"]], g["msg"], g["logger"].strip(), pid=g["pid"])
    m = LOG4J.match(line)
    if m:
        g = m.groupdict()
        return _text_entry("log4j", g["ts"], norm_level(g["level"]), g["msg"], g.get("logger"), g.get("thread") or g.get("thread2"))
    m = GENERIC.match(line)
    if m:
        g = m.groupdict()
        return _text_entry("text", g["ts"], norm_level(g["level"]), g["msg"])
    return None


def parse_any(line: str) -> dict | None:
    s = line.strip()
    if s.startswith("{"):
        return parse_json(s)
    return parse_logfmt(s) or parse_text(s)


def is_stack_line(line: str) -> bool:
    return bool(STACK_START.match(line.strip()))
