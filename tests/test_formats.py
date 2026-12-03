"""Multi-format coverage: every access / app / error / system format the parsers claim to support."""
from pathlib import Path

import pytest

from app.analyzers.report import detect_log_type, parse_and_analyze
from app.parsers.access_formats import parse_access
from app.parsers.api_backend import ApiBackendParser
from app.parsers.csv_parser import CsvParser
from app.parsers.nginx_access import NginxAccessParser
from app.parsers.postgres import PostgresParser
from app.parsers.syslog import SyslogParser

FIX = Path(__file__).parent / "fixtures"


# ------------------------------------------------------------------ access logs
ACCESS_CASES = [
    ('10.0.0.1 - - [18/Jul/2025:14:30:00 +0000] "GET /a HTTP/1.1" 200 512 "-" "curl" rt=0.120 urt=0.110',
     "combined", "10.0.0.1", 200, 0.12),
    ('2001:db8::1 - alice [18/Jul/2025:14:30:01 +0000] "POST /login HTTP/2.0" 401 0 "-" "Mozilla"',
     "combined", "2001:db8::1", 401, None),
    ('example.com:443 10.0.0.2 - - [18/Jul/2025:14:30:02 +0000] "GET / HTTP/1.1" 200 1 "-" "ua" 2345',
     "combined", "10.0.0.2", 200, 0.002345),                          # Apache vhost_combined + %D (µs)
    ('10.0.0.4 - - [18/Jul/2025:14:30:04 +0000] "GET /svc HTTP/1.1" 502 0 "-" "ua" 12 "api@docker" "http://10.1.0.5:80" 30ms',
     "traefik", "10.0.0.4", 502, 0.03),
    ('Jul 18 14:30:06 lb1 haproxy[123]: 10.0.0.6:51234 [18/Jul/2025:14:30:06.123] www~ api/srv1 10/0/30/69/109 503 2750 - - sC-- 1/1/1/1/0 0/0 "GET /x HTTP/1.1"',
     "haproxy", "10.0.0.6", 503, 0.109),
    ('http 2025-07-18T14:30:07.123456Z app/lb/50dc 10.0.0.7:2817 10.1.0.1:80 0.000 0.501 0.000 504 504 34 366 "GET http://lb:80/y?q=1 HTTP/1.1" "curl" - -',
     "aws_alb", "10.0.0.7", 504, 0.501),
    ('[2025-07-18T14:30:08.000Z] "GET /p HTTP/1.1" 200 - via_upstream - "-" 0 5293 35 34 "10.0.0.8" "ua" "id" "host:9080" "10.1.0.9:9080" outbound',
     "envoy", "10.0.0.8", 200, 0.035),
    ('1752849009.123    120 10.0.0.9 TCP_MISS/200 1234 GET http://example.com/a - HIER_DIRECT/1.2.3.4 text/html',
     "squid", "10.0.0.9", 200, 0.12),
    ('{"time_local":"18/Jul/2025:14:30:10 +0000","remote_addr":"10.0.0.10","request":"GET /j HTTP/1.1","status":"500","request_time":"1.234"}',
     "json_access", "10.0.0.10", 500, 1.234),
    ('{"level":"info","ts":1752849011.5,"logger":"http.log.access","request":{"remote_ip":"10.0.0.11","method":"GET","uri":"/c"},"duration":0.0123,"status":200}',
     "json_access", "10.0.0.11", 200, 0.0123),                         # Caddy
    ('{"ClientHost":"10.0.0.12","RequestMethod":"PUT","RequestPath":"/t","DownstreamStatus":404,"Duration":2500000}',
     "json_access", "10.0.0.12", 404, 0.0025),                         # Traefik JSON (ns)
    ('{"httpRequest":{"requestMethod":"GET","requestUrl":"https://x.com/g","status":503,"remoteIp":"10.0.0.13","latency":"0.250s"}}',
     "json_access", "10.0.0.13", 503, 0.25),                           # GCP
]


@pytest.mark.parametrize("line,fmt,ip,status,rt", ACCESS_CASES)
def test_access_formats(line, fmt, ip, status, rt):
    e = parse_access(line)
    assert e is not None, line
    assert (e["format"], e["ip"], e["status"]) == (fmt, ip, status)
    if rt is None:
        assert e["response_time"] is None
    else:
        assert e["response_time"] == pytest.approx(rt)
    if "14:30" in line or "1752849" in line:
        assert e["timestamp"].startswith("2025-07-18T14:30")


def test_absolute_form_request_is_reduced_to_path():
    e = parse_access(ACCESS_CASES[5][0])
    assert e["path"] == "/y?q=1"


def test_iis_w3c_uses_fields_header():
    log = "\n".join([
        "#Software: Microsoft Internet Information Services 10.0",
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status time-taken",
        "2025-07-18 14:30:15 10.0.0.15 GET /iis id=5 500 812",
        "2025-07-18 14:30:16 10.0.0.16 GET /ok - 200 3",
    ])
    r = NginxAccessParser().parse(log)
    assert r["parsed"] == 2 and r["parse_errors"] == 0   # directive lines are not parse errors
    assert r["summary"]["error_count"] == 1
    assert "IIS/W3C" in r["log_type_label"]


def test_multi_format_access_file_parses_completely():
    r = NginxAccessParser().parse((FIX / "access_multi.log").read_text())
    assert r["parse_errors"] == 0
    assert r["parsed"] == 16
    assert r["log_type"] == "nginx_access"


def test_haproxy_termination_finding():
    r = NginxAccessParser().parse("\n".join([ACCESS_CASES[4][0]] * 6))
    assert any("HAProxy termination sC" in f["title"] for f in r["findings"])


def test_access_thresholds_are_per_parser():
    line = '10.0.0.1 - - [18/Jul/2025:14:30:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "ua" rt=2.000'
    strict = NginxAccessParser(slow_threshold=0.5, critical_threshold=1.0).parse(line)
    relaxed = NginxAccessParser(slow_threshold=5, critical_threshold=10).parse(line)
    assert strict["summary"]["health"] == "critical"
    assert relaxed["summary"]["health"] != "critical"


# ------------------------------------------------------------------ application logs
def test_application_formats():
    p = ApiBackendParser()
    r = p.parse((FIX / "app_multi.log").read_text())
    assert r["parsed"] == 12 and r["parse_errors"] == 0
    formats = {e["format"] for e in p.entries}
    assert {"spring_boot", "python", "log4j", "gunicorn", "logfmt", "mysql", "redis", "klog", "json"} <= formats
    assert r["summary"]["error_count"] == 9
    spring, py = p.entries[0], p.entries[1]
    assert spring["exception"] == "java.lang.NullPointerException" and len(spring["stack_lines"]) == 3
    assert py["exception"] == "ValueError"
    # "Exception on startup" is a sentence, not an exception class
    assert p.entries[2].get("exception") is None
    eps = {x["endpoint"] for x in r["tables"]["endpoint_details"]}
    assert "POST /api/orders/{id}" in eps and "GET /api/users/{id}" in eps


# ------------------------------------------------------------------ detection
DETECT = {
    "nginx_access": [ACCESS_CASES[0][0], ACCESS_CASES[1][0], ACCESS_CASES[4][0], ACCESS_CASES[5][0],
                     ACCESS_CASES[6][0], ACCESS_CASES[7][0], ACCESS_CASES[9][0]],
    "nginx_error": ['2025/07/18 14:30:00 [error] 1#0: *1 upstream timed out',
                    '[Wed Oct 11 14:32:52.123456 2025] [proxy:error] [pid 1:tid 2] [client 1.1.1.1:5] AH00957: x',
                    '[03-Dec-2025 00:00:00] WARNING: [pool www] server reached pm.max_children setting (5)'],
    "syslog": ['<34>1 2025-07-18T14:30:00.003Z web01 sshd 4321 - - Invalid user admin from 1.2.3.4 port 22',
               '2025-07-18T14:30:00+0000 web01 systemd[1]: Failed to start Redis.',
               'Jul 18 14:30:00 web01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2'],
    "postgres": ['2025-07-18 14:30:00.123 UTC [123] app@shop ERROR:  relation "x" does not exist',
                 '2025-07-18 14:30:01 UTC:10.0.0.5(5432):app@shop:[124]:LOG:  connection received: host=1.2.3.4'],
    "api_backend": ['2025-07-18 14:30:00.123  ERROR 4242 --- [main] c.e.Svc : boom',
                    'time=2025-07-18T14:30:04Z level=warn msg="slow" path=/a',
                    'E0718 14:30:07.000000       1 reflector.go:138] Failed to watch',
                    '1:M 18 Jul 2025 14:30:06.000 # Background saving error',
                    '{"level":50,"time":1752849008000,"msg":"db down"}',
                    # app JSON with HTTP fields stays an application log
                    '{"timestamp":"2026-12-03T00:00:00Z","level":"info","method":"GET","path":"/a","status":200,"message":"ok"}'],
}


@pytest.mark.parametrize("expected,line", [(k, l) for k, ls in DETECT.items() for l in ls])
def test_detection(expected, line):
    typ, conf, scores = detect_log_type("\n".join([line] * 5))
    assert typ == expected, scores


def test_auto_parse_reports_formats():
    r = parse_and_analyze((FIX / "access_multi.log").read_text(), "auto")
    assert r["log_type"] == "nginx_access"
    assert r["formats"]["json_access"] == 5


# ------------------------------------------------------------------ syslog / postgres / csv accuracy
def test_syslog_users_and_brute_force():
    lines = [f"Jul 18 14:{i // 60:02d}:{i % 60:02d} web01 sshd[{i}]: Failed password for invalid user admin from 45.33.1.9 port 22 ssh2"
             for i in range(12)]
    lines.append("Jul 18 14:59:00 web01 sshd[99]: Accepted password for admin from 45.33.1.9 port 22 ssh2")
    lines.append("Jul 18 14:59:30 web01 systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE")
    r = SyslogParser().parse("\n".join(lines))
    assert r["charts"]["top_targeted_users"][0]["label"] == "admin"
    assert r["summary"]["auth_failures"] == 12
    assert r["summary"]["error_count"] == 1
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "brute force" in titles
    assert "successful login(s) from IPs that had failed attempts" in titles
    assert "nginx.service failed" in titles


def test_systemd_failed_to_start_is_not_an_auth_failure():
    e = SyslogParser()._parse_line("Jul 18 14:30:00 web01 systemd[1]: Failed to start nginx.service")
    assert e["is_auth_failure"] is False and e["severity"] == "ERROR"


def test_postgres_errors_include_deadlocks_and_fatal():
    log = "\n".join([
        '2025-07-18 14:30:00.000 UTC [1] ERROR:  deadlock detected',
        '2025-07-18 14:30:00.000 UTC [1] DETAIL:  Process 1 waits for ShareLock on transaction 2',
        '2025-07-18 14:30:00.000 UTC [1] STATEMENT:  UPDATE t SET x = 1 WHERE id = 5',
        '2025-07-18 14:30:01.000 UTC [2] FATAL:  remaining connection slots are reserved for non-replication superuser connections',
        '2025-07-18 14:30:02.000 UTC [3] LOG:  checkpoint complete: wrote 10 buffers (0.1%); total=45.1 s write=40.0 s sync=5.0 s',
    ])
    r = PostgresParser().parse(log)
    assert r["parsed"] == 3 and r["parse_errors"] == 0   # DETAIL/STATEMENT folded into the error
    assert r["summary"]["errors"] == 2
    assert r["summary"]["deadlocks"] == 1 and r["summary"]["connection_limit_errors"] == 1
    sample = r["tables"]["error_samples"][0]
    assert sample["statement"].startswith("UPDATE t") and "ShareLock" in sample["stack"]
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "Deadlocks" in titles and "checkpoints took 30s" in titles


def test_csv_counts_http_errors_not_only_levels():
    log = "timestamp,level,ip,endpoint,status\n" + "\n".join([
        "2025-07-18 14:00:00,INFO,1.1.1.1,/a,200",
        "2025-07-18 14:00:01,WARN,1.1.1.1,/a,404",
        "2025-07-18 14:00:02,ERROR,1.1.1.2,/b,500",
    ])
    r = CsvParser().parse(log)
    assert r["summary"]["error_count"] == 2
    ip = {x["ip"]: x for x in r["tables"]["ip_details"]}
    assert ip["1.1.1.1"]["error_count"] == 1
    assert ip["1.1.1.1"]["status_codes"] == {"200": 1, "404": 1}
    assert r["findings"]
