from app.parsers.nginx_error import (
    NginxErrorParser, _parse_nginx_time, _extract_client,
)

NGINX_ERROR = '2025/07/18 14:30:00 [error] 1234#5678: *9012 client: 192.168.1.1, server: example.com, request: "GET / HTTP/1.1", upstream: "http://backend:8080"'
NGINX_ERROR_NO_CLIENT = '2025/07/18 14:30:00 [crit] 1234#5678: accept() failed (24: Too many open files)'
NGINX_ERROR_WITH_CONNECTION = '2025/07/18 14:30:00 [warn] 1234#5678: 10.0.0.1 closed connection'
NGINX_ERROR_DDMMYYYY = '2025/07/18 14:30:00 [error] 1234#5678: something failed'


def test_parse_nginx_time_yyyymmdd():
    result = _parse_nginx_time("2025/07/18 14:30:00")
    assert result == "2025-07-18T14:30:00"


def test_parse_nginx_time_ddmmyyyy():
    result = _parse_nginx_time("18/Jul/2025 14:30:00")
    assert result == "2025-07-18T14:30:00"


def test_parse_nginx_time_short():
    assert _parse_nginx_time("bad") == "bad"


def test_extract_client_with_keyword():
    msg = 'client: 192.168.1.1, server: example.com'
    assert _extract_client(msg) == "192.168.1.1"


def test_extract_client_ip_only():
    msg = 'connection from 10.0.0.1'
    assert _extract_client(msg) == "10.0.0.1"


def test_extract_client_none():
    assert _extract_client("no ip here") is None


def test_extract_client_strips_comma():
    msg = 'client: 10.0.0.1,'
    assert _extract_client(msg) == "10.0.0.1"


def test_parse_line_valid():
    parser = NginxErrorParser()
    entry = parser._parse_line(NGINX_ERROR)
    assert entry is not None
    assert entry["level"] == "error"
    assert entry["pid"] == 1234
    assert entry["tid"] == 5678
    assert entry["cid"] == 9012
    assert entry["client"] == "192.168.1.1"


def test_parse_line_no_client():
    parser = NginxErrorParser()
    entry = parser._parse_line(NGINX_ERROR_NO_CLIENT)
    assert entry is not None
    assert entry["client"] is None
    assert entry["level"] == "crit"


def test_parse_line_with_connection():
    parser = NginxErrorParser()
    entry = parser._parse_line(NGINX_ERROR_WITH_CONNECTION)
    assert entry["client"] == "10.0.0.1"


def test_parse_line_invalid():
    parser = NginxErrorParser()
    assert parser._parse_line("not nginx error") is None


def test_parse_full_report():
    raw = NGINX_ERROR + "\n" + NGINX_ERROR_NO_CLIENT + "\n" + NGINX_ERROR_WITH_CONNECTION
    parser = NginxErrorParser()
    report = parser.parse(raw)
    assert report["log_type"] == "nginx_error"
    assert report["parsed"] == 3
    assert report["summary"]["total_entries"] == 3
    # warn lines are not errors
    assert report["summary"]["total_errors"] == 2
    assert report["summary"]["crit_count"] == 1
    assert report["summary"]["error_count"] == 1
    assert report["summary"]["warn_count"] == 1


def test_unique_clients():
    raw = NGINX_ERROR + "\n" + NGINX_ERROR_NO_CLIENT
    parser = NginxErrorParser()
    report = parser.parse(raw)
    assert report["summary"]["unique_clients"] == 1


def test_level_distribution():
    raw = NGINX_ERROR + "\n" + NGINX_ERROR_NO_CLIENT + "\n" + NGINX_ERROR_WITH_CONNECTION
    parser = NginxErrorParser()
    report = parser.parse(raw)
    levels = {d["label"]: d["value"] for d in report["charts"]["level_distribution"]}
    assert "error" in levels
    assert "crit" in levels
    assert "warn" in levels


def test_level_table_sorted_by_severity():
    raw = NGINX_ERROR + "\n" + NGINX_ERROR_NO_CLIENT + "\n" + NGINX_ERROR_WITH_CONNECTION
    parser = NginxErrorParser()
    report = parser.parse(raw)
    severities = [t["severity"] for t in report["tables"]["levels"]]
    assert severities == sorted(severities)


def test_message_fingerprints():
    raw = (
        '2025/07/18 14:30:00 [error] 1234#5678: connection to 10.0.0.1 failed\n'
        '2025/07/18 14:30:01 [error] 1234#5678: connection to 10.0.0.2 failed'
    )
    parser = NginxErrorParser()
    report = parser.parse(raw)
    assert len(report["tables"]["top_messages"]) >= 1


def test_hourly_timeline():
    parser = NginxErrorParser()
    report = parser.parse(NGINX_ERROR)
    assert len(report["charts"]["hourly_timeline"]) == 1
    assert report["charts"]["hourly_timeline"][0]["value"] == 1


def test_ddmmmyyyy_timestamp():
    parser = NginxErrorParser()
    entry = parser._parse_line(NGINX_ERROR_DDMMYYYY)
    assert entry is not None
    assert "2025" in entry["timestamp"]


def test_error_report_charts():
    parser = NginxErrorParser()
    report = parser.parse(NGINX_ERROR)
    assert "top_clients" in report["charts"]
    assert "top_messages" in report["charts"]


APACHE24 = '[Wed Oct 11 14:32:52.123456 2025] [proxy:error] [pid 1234:tid 5678] [client 10.1.1.1:5678] AH00957: HTTP: attempt to connect to 127.0.0.1:8080 (*) failed'
APACHE22 = '[Wed Oct 11 14:32:52 2025] [error] [client 10.1.1.2] File does not exist: /var/www/favicon.ico'
PHPFPM = '[03-Dec-2025 00:00:00] WARNING: [pool www] server reached pm.max_children setting (5), consider raising it'


def test_apache_and_php_fpm_formats():
    p = NginxErrorParser()
    a = p._parse_line(APACHE24)
    assert a["server_type"] == "apache" and a["level"] == "error" and a["client"] == "10.1.1.1"
    assert a["category"] == "upstream_refused" and a["timestamp"] == "2025-10-11T14:32:52"
    b = p._parse_line(APACHE22)
    assert b["client"] == "10.1.1.2" and b["category"] == "not_found"
    c = p._parse_line(PHPFPM)
    assert c["server_type"] == "php-fpm" and c["level"] == "warn"


def test_upstream_findings():
    lines = [
        f'2025/07/18 14:30:0{i} [error] 1#0: *{i} upstream timed out (110: Connection timed out) while reading response header '
        f'from upstream, client: 1.1.1.{i}, server: x, request: "GET /api/users/{i} HTTP/1.1", upstream: "http://10.0.0.2:8000/api/users/{i}", host: "x"'
        for i in range(5)
    ]
    r = NginxErrorParser().parse("\n".join(lines))
    titles = [f["title"] for f in r["findings"]]
    assert any("Upstream timeouts" in t for t in titles)
    assert any("http://10.0.0.2:8000" in t for t in titles)
    assert any("GET /api/users/{id}" in t for t in titles)
    assert r["summary"]["upstream_errors"] == 5
