"""Access-log line formats from many web servers, proxies and load balancers.

Every parser returns the same entry shape the access-log report uses:
ip, timestamp (ISO), method, path, protocol, status, bytes, referrer, user_agent,
response_time (seconds), upstream_* (seconds), plus `format`, and optionally
host / upstream / backend / request_id.
"""
import json
import re

from app.parsers.app_formats import norm_ts
from app.parsers.base import MONTH_MAP

# ---------------------------------------------------------------- CLF family
# nginx combined / Apache common+combined, optional vhost prefix (Apache vhost_combined, nginx "$host ..."),
# IPv4/IPv6/hostnames, optional trailing request time / key=value timings / Traefik router fields.
CLF = re.compile(
    r'^(?:(?P<vhost>[\w.-]+(?::\d+)?) (?=\S+ \S+ \S+ \[))?'
    r'(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
    r'(?P<rest>.*)$'
)
KV_TIME = re.compile(r'\b(rt|request_time|urt|upstream_response_time|uht|upstream_header_time|uct|upstream_connect_time)[=:]"?([\d.]+|-)')
TRAEFIK_REST = re.compile(r'^ (?P<count>\d+) "(?P<router>[^"]*)" "(?P<backend>[^"]*)" (?P<ms>\d+)ms')
BARE_NUM = re.compile(r'^\s+"?(?P<num>\d+(?:\.\d+)?)"?(?:\s|$)')

# ---------------------------------------------------------------- HAProxy HTTP log (optionally behind a syslog prefix)
HAPROXY = re.compile(
    r'(?:^|\s)(?:haproxy\[\d+\]:\s+)?(?P<ip>[\da-fA-F.:]+):(?P<port>\d+) '
    r'\[(?P<timestamp>\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)?)\] '
    r'(?P<frontend>\S+) (?P<backend>[^/\s]+)/(?P<server>\S+) '
    r'(?P<tq>-?\d+)/(?P<tw>-?\d+)/(?P<tc>-?\d+)/(?P<tr>-?\d+)/(?P<ta>\+?-?\d+) '
    r'(?P<status>\d{3}) (?P<bytes>\+?\d+) \S+ \S+ (?P<term>\S{4}) '
    r'\S+ \S+(?: \{[^}]*\})?(?: \{[^}]*\})? "(?P<request>[^"]*)"'
)

# ---------------------------------------------------------------- AWS ALB / classic ELB
ALB = re.compile(
    r'^(?:(?P<type>https?|h2|grpcs|ws|wss) )?(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) (?P<elb>\S+) '
    r'(?P<ip>[\da-fA-F.:]+):\d+ (?P<target>\S+) '
    r'(?P<req_t>-?[\d.]+) (?P<target_t>-?[\d.]+) (?P<resp_t>-?[\d.]+) '
    r'(?P<status>\d{3}|-) (?P<target_status>\d{3}|-) (?P<rx>\d+) (?P<bytes>\d+) '
    r'"(?P<request>[^"]*)" "(?P<user_agent>[^"]*)"'
)

# ---------------------------------------------------------------- Envoy / Istio default format
ENVOY = re.compile(
    r'^\[(?P<timestamp>\d{4}-\d{2}-\d{2}T[^\]]+)\] "(?P<request>[^"]*)" (?P<status>\d{3}) (?P<flags>\S+) '
    r'(?:\S+ \S+ "[^"]*" )?(?P<rx>\d+) (?P<bytes>\d+) (?P<duration>\d+) (?P<upstream_t>\S+) '
    r'"(?P<xff>[^"]*)" "(?P<user_agent>[^"]*)" "(?P<request_id>[^"]*)" "(?P<host>[^"]*)" "(?P<upstream>[^"]*)"'
)

# ---------------------------------------------------------------- Squid native
SQUID = re.compile(
    r'^(?P<epoch>\d{9,10}\.\d{3})\s+(?P<elapsed>\d+) (?P<ip>\S+) (?P<result>[A-Z_]+)/(?P<status>\d{3}) '
    r'(?P<bytes>\d+) (?P<method>[A-Z]+) (?P<url>\S+) (?P<user>\S+) (?P<hier>\S+)'
)

# ---------------------------------------------------------------- IIS / W3C extended (needs the #Fields header)
W3C_DEFAULT_FIELDS = ["date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username",
                      "c-ip", "cs(User-Agent)", "cs(Referer)", "sc-status", "sc-substatus", "sc-win32-status", "time-taken"]
W3C_LINE = re.compile(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ')

METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE", "PROPFIND", "PRI"}


def clf_time(ts: str) -> str:
    """18/Jul/2025:14:30:00 +0000 -> 2025-07-18T14:30:00"""
    m = re.match(r'(\d{1,2})/(\w{3})/(\d{4}):(\d{2}:\d{2}:\d{2}(?:\.\d+)?)', ts)
    if not m:
        return norm_ts(ts) or ts
    return f"{m.group(3)}-{MONTH_MAP.get(m.group(2), 0):02d}-{int(m.group(1)):02d}T{m.group(4)}"


def _f(v):
    if v in (None, "", "-"):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _bytes(v) -> int:
    try:
        return int(str(v).lstrip("+"))
    except (TypeError, ValueError):
        return 0


def _split_request(req: str):
    parts = (req or "").split()
    if len(parts) >= 2 and parts[0].upper() in METHODS:
        path = parts[1]
        path = re.sub(r'^\w+://[^/]+', '', path) or "/"   # absolute-form (ALB, proxies)
        return parts[0].upper(), path, parts[2] if len(parts) > 2 else ""
    if req and req != "-":
        return "-", "<invalid>", ""        # garbage / TLS-on-plain-port / scanner payloads
    return "-", "-", ""


def _entry(fmt, ip, ts, method, path, proto, status, nbytes, ref="-", ua="-", rt=None, **extra) -> dict:
    e = {
        "ip": ip or "-", "timestamp": ts, "method": method, "path": path, "protocol": proto,
        "status": int(status), "bytes": nbytes, "referrer": ref or "-", "user_agent": ua or "-",
        "response_time": rt, "upstream_response_time": None, "upstream_header_time": None,
        "upstream_connect_time": None, "format": fmt,
    }
    e.update({k: v for k, v in extra.items() if v is not None})
    return e


def parse_clf(line: str) -> dict | None:
    m = CLF.match(line)
    if not m:
        return None
    d = m.groupdict()
    method, path, proto = _split_request(d["request"])
    rest = d.get("rest") or ""
    fmt = "combined" if d.get("user_agent") is not None else "common"
    rt = urt = uht = uct = None
    extra = {}
    kv = dict(KV_TIME.findall(rest))
    if kv:
        rt = _f(kv.get("rt") or kv.get("request_time"))
        # upstream times may be a list "0.1, 0.2" when nginx retried; KV_TIME keeps the first
        urt = _f(kv.get("urt") or kv.get("upstream_response_time"))
        uht = _f(kv.get("uht") or kv.get("upstream_header_time"))
        uct = _f(kv.get("uct") or kv.get("upstream_connect_time"))
    else:
        t = TRAEFIK_REST.match(rest)
        if t:
            fmt = "traefik"
            rt = int(t.group("ms")) / 1000.0
            extra = {"router": t.group("router"), "upstream": t.group("backend")}
        else:
            b = BARE_NUM.match(rest)
            if b:
                n = b.group("num")
                # nginx $request_time is fractional seconds; Apache %D is integer microseconds
                rt = float(n) if "." in n else (int(n) / 1e6 if len(n) >= 4 else float(n))
    if d.get("vhost"):
        extra["host"] = d["vhost"]
    if d.get("user") not in (None, "-"):
        extra["remote_user"] = d["user"]
    e = _entry(fmt, d["ip"], clf_time(d["timestamp"]), method, path, proto, d["status"], _bytes(d["bytes"]),
               d.get("referrer"), d.get("user_agent"), rt, **extra)
    e["upstream_response_time"], e["upstream_header_time"], e["upstream_connect_time"] = urt, uht, uct
    return e


def parse_haproxy(line: str) -> dict | None:
    m = HAPROXY.search(line)
    if not m:
        return None
    d = m.groupdict()
    method, path, proto = _split_request(d["request"])
    ta = int(d["ta"].lstrip("+"))
    tr = int(d["tr"])
    tc = int(d["tc"])
    e = _entry("haproxy", d["ip"], clf_time(d["timestamp"]), method, path, proto, d["status"], _bytes(d["bytes"]),
               rt=ta / 1000.0 if ta >= 0 else None, backend=f"{d['backend']}/{d['server']}",
               termination=d["term"], frontend=d["frontend"])
    e["upstream_response_time"] = tr / 1000.0 if tr >= 0 else None
    e["upstream_connect_time"] = tc / 1000.0 if tc >= 0 else None
    return e


def parse_alb(line: str) -> dict | None:
    m = ALB.match(line)
    if not m:
        return None
    d = m.groupdict()
    method, path, proto = _split_request(d["request"])
    times = [_f(d["req_t"]), _f(d["target_t"]), _f(d["resp_t"])]
    rt = None if any(t is None or t < 0 for t in times) else sum(times)
    status = d["status"] if d["status"] != "-" else (d["target_status"] if d["target_status"] != "-" else "502")
    e = _entry("aws_alb" if d.get("type") else "aws_elb", d["ip"], norm_ts(d["timestamp"]), method, path, proto,
               status, _bytes(d["bytes"]), ua=d["user_agent"], rt=rt,
               upstream=d["target"] if d["target"] != "-" else None,
               target_status=d["target_status"] if d["target_status"] != "-" else None)
    e["upstream_response_time"] = times[1] if times[1] is not None and times[1] >= 0 else None
    return e


def parse_envoy(line: str) -> dict | None:
    m = ENVOY.match(line)
    if not m:
        return None
    d = m.groupdict()
    method, path, proto = _split_request(d["request"])
    ip = (d["xff"].split(",")[0].strip() if d["xff"] not in ("", "-") else "-")
    e = _entry("envoy", ip, norm_ts(d["timestamp"]), method, path, proto, d["status"], _bytes(d["bytes"]),
               ua=d["user_agent"], rt=int(d["duration"]) / 1000.0,
               host=d["host"] if d["host"] != "-" else None,
               upstream=d["upstream"] if d["upstream"] != "-" else None,
               request_id=d["request_id"] if d["request_id"] != "-" else None,
               response_flags=d["flags"] if d["flags"] != "-" else None)
    e["upstream_response_time"] = int(d["upstream_t"]) / 1000.0 if d["upstream_t"].isdigit() else None
    return e


def parse_squid(line: str) -> dict | None:
    m = SQUID.match(line)
    if not m:
        return None
    d = m.groupdict()
    path = re.sub(r'^\w+://[^/]+', '', d["url"]) or d["url"]
    return _entry("squid", d["ip"], norm_ts(float(d["epoch"])), d["method"], path, "", d["status"], _bytes(d["bytes"]),
                  rt=int(d["elapsed"]) / 1000.0, cache_result=d["result"],
                  remote_user=None if d["user"] == "-" else d["user"])


def parse_w3c(line: str, fields: list[str]) -> dict | None:
    if not W3C_LINE.match(line):
        return None
    vals = line.split(" ")
    if len(vals) != len(fields):
        return None
    r = dict(zip(fields, vals))
    status = r.get("sc-status")
    if not status or not status.isdigit():
        return None
    path = r.get("cs-uri-stem", "-")
    q = r.get("cs-uri-query", "-")
    if q not in ("-", ""):
        path += "?" + q
    tt = _f(r.get("time-taken"))
    ua = (r.get("cs(User-Agent)") or "-").replace("+", " ")
    return _entry("iis_w3c", r.get("c-ip"), f"{r.get('date')}T{r.get('time')}", (r.get("cs-method") or "-").upper(),
                  path, r.get("cs-version", ""), status, _bytes(r.get("sc-bytes", 0)), r.get("cs(Referer)"), ua,
                  rt=tt / 1000.0 if tt is not None else None, host=r.get("cs-host"),
                  substatus=r.get("sc-substatus"), win32_status=r.get("sc-win32-status"))


# ---------------------------------------------------------------- JSON access logs
def _first(d: dict, *paths):
    for p in paths:
        cur = d
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, "", "-"):
            return cur
    return None


def _duration_seconds(d: dict):
    """Find a request duration in JSON and return seconds."""
    for key, scale in (
        ("request_time", 1), ("duration_s", 1), ("time_taken_s", 1),
        ("Duration", 1e-9),            # Traefik: ns
        ("duration_ms", 1e-3), ("responseTime", 1e-3), ("response_time_ms", 1e-3), ("latency_ms", 1e-3),
        ("elapsed_ms", 1e-3), ("time_ms", 1e-3), ("request_duration_ms", 1e-3),
        ("latencies.request", 1e-3),   # Kong
        ("duration_us", 1e-6), ("duration_ns", 1e-9),
        ("duration", None), ("latency", None), ("response_time", None), ("elapsed", None), ("took", None),
        ("httpRequest.latency", None),
    ):
        v = _first(d, key)
        if v is None:
            continue
        if isinstance(v, str):
            m = re.fullmatch(r'\s*([\d.]+)\s*(ns|us|µs|ms|s|m)?\s*', v)
            if not m:
                continue
            n, unit = float(m.group(1)), m.group(2)
            if unit:
                return n * {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60}[unit]
            v = n
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        if scale is None:
            # unit-less "duration": Caddy/zap use seconds (float); most Node/Go loggers use ms ints
            scale = 1 if isinstance(v, float) and v < 100 else 1e-3
        return float(v) * scale
    return None


def parse_json_access(line: str) -> dict | None:
    if not line.startswith("{"):
        return None
    try:
        d = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict):
        return None
    status = _first(d, "status", "status_code", "statusCode", "DownstreamStatus", "OriginStatus", "response.status",
                    "res.statusCode", "response.status_code", "http.response.status_code", "httpRequest.status",
                    "EdgeResponseStatus", "elb_status_code", "sc-status", "http.status_code", "response_code")
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    if not 100 <= status <= 599:
        return None
    request = _first(d, "request") if isinstance(d.get("request"), str) else None
    method = _first(d, "method", "request_method", "RequestMethod", "request.method", "req.method",
                    "http.request.method", "httpRequest.requestMethod", "ClientRequestMethod", "http.method")
    path = _first(d, "path", "uri", "request_uri", "RequestPath", "request.uri", "req.url", "url.path", "url.original",
                  "httpRequest.requestUrl", "ClientRequestURI", "http.target", "http.url", "url", "request.url")
    proto = _first(d, "protocol", "server_protocol", "RequestProtocol", "request.proto", "httpRequest.protocol",
                   "ClientRequestProtocol", "http.flavor") or ""
    if request and not (method and path):
        method, path, proto = _split_request(request)
    if not method or not path:
        return None
    if isinstance(path, str):
        path = re.sub(r'^\w+://[^/]+', '', path) or "/"
    ip = _first(d, "remote_addr", "client_ip", "ClientHost", "ClientAddr", "request.remote_ip", "request.client_ip",
                "remote_ip", "ip", "client", "source.ip", "client.ip", "httpRequest.remoteIp", "ClientIP",
                "req.remoteAddress", "x_forwarded_for", "http_x_forwarded_for")
    if isinstance(ip, str):
        ip = ip.split(",")[0].strip()
        if re.fullmatch(r'[\d.]+:\d+', ip):
            ip = ip.rsplit(":", 1)[0]
    ua = _first(d, "http_user_agent", "user_agent", "userAgent", "request-User-Agent", "request.headers.User-Agent",
                "user_agent.original", "httpRequest.userAgent", "ClientRequestUserAgent", "req.headers.user-agent")
    if isinstance(ua, list):
        ua = ua[0] if ua else None
    ref = _first(d, "http_referer", "referrer", "referer", "request.headers.Referer", "httpRequest.referer",
                 "ClientRequestReferer")
    if isinstance(ref, list):
        ref = ref[0] if ref else None
    ts = _first(d, "time_iso8601", "time_local", "timestamp", "@timestamp", "time", "ts", "StartUTC", "StartLocal",
                "date", "EdgeStartTimestamp", "started_at", "datetime")
    ts = clf_time(ts) if isinstance(ts, str) and re.match(r'\d{1,2}/\w{3}/\d{4}:', ts) else norm_ts(ts)
    nbytes = _first(d, "body_bytes_sent", "bytes_sent", "size", "DownstreamContentSize", "bytes", "response_size",
                    "httpRequest.responseSize", "EdgeResponseBytes", "http.response.body.bytes", "res.contentLength")
    e = _entry("json_access", ip or "-", ts, str(method).upper(), str(path), str(proto), status, _bytes(nbytes),
               ref, ua, _duration_seconds(d),
               host=_first(d, "host", "http_host", "RequestHost", "request.host", "server_name", "ClientRequestHost"),
               upstream=_first(d, "upstream_addr", "upstream", "BackendURL", "BackendAddr", "service.name"),
               request_id=_first(d, "request_id", "requestId", "RequestId", "req_id", "trace_id"))
    for k, key in (("upstream_response_time", "upstream_response_time"), ("upstream_connect_time", "upstream_connect_time"),
                   ("upstream_header_time", "upstream_header_time")):
        v = d.get(key)
        if isinstance(v, str):
            v = v.split(",")[0].strip()
        e[k] = _f(v)
    return e


TEXT_PARSERS = (parse_clf, parse_alb, parse_envoy, parse_haproxy, parse_squid)


def parse_access(line: str, w3c_fields: list[str] | None = None) -> dict | None:
    if line.startswith("{"):
        return parse_json_access(line)
    if w3c_fields:
        e = parse_w3c(line, w3c_fields)
        if e:
            return e
    for p in TEXT_PARSERS:
        e = p(line)
        if e:
            return e
    if W3C_LINE.match(line):
        return parse_w3c(line, W3C_DEFAULT_FIELDS)
    return None
