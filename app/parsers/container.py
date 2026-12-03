import re
from collections import Counter

from app.analyzers import common_findings as cf
from app.parsers.app_formats import parse_any, is_stack_line, EXCEPTION_NAME
from app.parsers.base import BaseParser

# Docker json-file / CRI (containerd, CRI-O) line: "<ts> <stream> <P|F> <message>"
DOCKER_TS = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)'
    r'\s+(?P<stream>stdout|stderr)'
    r'(?:\s+(?P<flag>[A-Z]))?'
    r'\s+(?P<message>.+)'
)
# `docker logs --timestamps` / kubectl --timestamps: "<ts> <message>"
TS_PREFIX = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<message>.+)$')

# Level must be the leading token of the message ("ERROR ...", "[warn] ...", "level=error", "E1203 ..."),
# not any occurrence of the word: "completed with no error" is not an error.
LEADING_LEVEL = re.compile(
    r'^\W{0,2}(?P<lvl>FATAL|PANIC|CRIT(?:ICAL)?|ERROR|ERR|WARN(?:ING)?|INFO|NOTICE|DEBUG|DBG|TRACE)\b[\]):\s]', re.I)
PANIC_LINE = re.compile(r'^(?:panic:|fatal error:|Segmentation fault|Killed$|OOMKilled|Traceback \(most recent call last\))')
LEVEL_NAMES = {"fatal": "FATAL", "panic": "FATAL", "critical": "FATAL", "crit": "FATAL", "error": "ERROR", "err": "ERROR",
               "warn": "WARN", "warning": "WARN", "info": "INFO", "notice": "INFO", "debug": "DEBUG", "dbg": "DEBUG",
               "trace": "TRACE"}
RESTART_HINT = re.compile(r'\b(?:Back-off restarting|CrashLoopBackOff|OOMKilled|exited with code [1-9]\d*|Killed|signal: killed|SIGTERM|SIGKILL|shutting down|Shutting down)\b', re.I)


def _detect_level(message: str) -> str:
    m = LEADING_LEVEL.match(message)
    if m:
        return LEVEL_NAMES.get(m.group("lvl").lower(), "INFO")
    if PANIC_LINE.match(message):
        return "FATAL"
    return "UNKNOWN"


def _classify(message: str) -> tuple[str, dict | None]:
    """Level of a container message, using the inner application's own log format when recognisable."""
    inner = parse_any(message)
    if inner:
        lvl = inner["level"]
        return {"critical": "FATAL", "fatal": "FATAL", "error": "ERROR", "warn": "WARN", "debug": "DEBUG",
                "trace": "TRACE"}.get(lvl, "INFO"), inner
    return _detect_level(message), inner


class ContainerLogParser(BaseParser):
    name = "container"
    description = "Docker / containerd / CRI-O / Kubernetes pod logs (inner JSON, Spring, Python... understood)"

    def _parse_line(self, line: str) -> dict | None:
        m = DOCKER_TS.match(line)
        if m:
            d = m.groupdict()
            stream, ts, msg, flag = d["stream"], d["timestamp"], d["message"], d.get("flag")
        else:
            fb = TS_PREFIX.match(line) if len(line) > 20 else None
            if not fb:
                return None
            stream, ts, msg, flag = "stdout", fb.group("ts"), fb.group("message"), None
        level, inner = _classify(msg)
        e = {
            "timestamp": ts.replace("Z", "").replace(" ", "T", 1)[:26],
            "stream": stream, "flag": flag, "level": level, "message": msg,
        }
        if inner:
            for k in ("status", "method", "path", "logger", "exception"):
                if inner.get(k) is not None:
                    e[k] = inner[k]
            e["inner_format"] = inner.get("format")
        return e

    def _fold_stacks(self):
        folded, lines = [], []
        for e, ln in zip(self.entries, self._line_numbers):
            if folded and e["level"] in ("UNKNOWN", "INFO") and is_stack_line(e["message"]) and folded[-1]["level"] in ("ERROR", "FATAL", "WARN"):
                folded[-1].setdefault("stack_lines", []).append(e["message"][:300])
                if "exception" not in folded[-1]:
                    x = EXCEPTION_NAME.search(e["message"])
                    if x:
                        folded[-1]["exception"] = x.group(1)
                continue
            folded.append(e)
            lines.append(ln)
        self.entries, self._line_numbers = folded, lines

    def _build_report(self, total: int, parsed: int) -> dict:
        self._fold_stacks()
        entries = self.entries
        parsed = len(entries)
        level_counter = Counter(e["level"] for e in entries)
        stream_counter = Counter(e["stream"] for e in entries)
        is_fail = lambda e: e["level"] in ("ERROR", "FATAL") or (e.get("status") or 0) >= 500
        is_warn = lambda e: e["level"] == "WARN"
        error_entries = [e for e in entries if is_fail(e)]
        fatal = level_counter.get("FATAL", 0)

        error_fingerprints = Counter(cf.fingerprint(e["message"]) for e in error_entries)
        hourly = cf.hourly_status(entries, self._hour_key, is_fail, is_warn)
        findings = cf.base_findings(parsed, len(error_entries), level_counter.get("WARN", 0), hourly, error_fingerprints)

        def add(sev, cat, title, detail):
            findings.append({"severity": sev, "category": cat, "title": title, "detail": detail})

        stderr = stream_counter.get("stderr", 0)
        stderr_err = sum(1 for e in entries if e["stream"] == "stderr" and is_fail(e))
        if stderr and stderr > len(error_entries) * 2:
            add("info", "errors", f"{stderr:,} lines on stderr, only {stderr_err:,} of them are errors",
                "Many apps (Python logging, Go, nginx) write normal output to stderr, so stderr on its own is not treated as an error.")
        if fatal:
            add("critical", "errors", f"{fatal:,} fatal / panic entries", "The process probably crashed or restarted. Check the entries around them.")
        restarts = [e for e in entries if RESTART_HINT.search(e["message"])]
        if restarts:
            add("warning", "lifecycle", f"{len(restarts):,} restart / kill / shutdown signals",
                "e.g. " + restarts[0]["message"][:120])
        exc = Counter(e["exception"] for e in entries if e.get("exception"))
        for name, c in exc.most_common(3):
            add("critical" if c >= 10 else "warning", "errors", f"Exception {name} raised {c:,} times", "")
        unknown = level_counter.get("UNKNOWN", 0)
        if unknown > parsed * 0.5:
            add("info", "parsing", f"{cf.pct(unknown, parsed)}% of lines carry no recognisable log level",
                "They are counted as normal output. If the app uses a custom format, log levels can be added to the parser.")

        health, reasons = cf.health(len(error_entries), parsed, fatal, [f"{len(restarts)} restart signals"] if restarts else None)

        return {
            "log_type": "container",
            "log_type_label": "Container / Docker / Kubernetes Log",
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
                "stdout_count": stream_counter.get("stdout", 0),
                "stderr_count": stderr,
                "error_count": len(error_entries),
                "success_count": parsed - len(error_entries),
                "warn_count": level_counter.get("WARN", 0),
                "fatal_count": fatal,
                "error_rate": cf.pct(len(error_entries), parsed),
                "health": health,
                "warnings": reasons,
            },
            "charts": {
                "level_distribution": [{"label": k, "value": v} for k, v in level_counter.most_common()],
                "stream_distribution": [{"label": k, "value": v} for k, v in stream_counter.most_common()],
                "hourly_timeline": [{"label": h["hour"], "value": h["requests"]} for h in hourly],
                "top_errors": [
                    {"label": msg[:80] + ("..." if len(msg) > 80 else ""), "value": c}
                    for msg, c in error_fingerprints.most_common()
                ],
            },
            "tables": {
                "levels": [
                    {"level": k, "count": v, "pct": cf.pct(v, parsed)}
                    for k, v in level_counter.most_common()
                ],
                "error_samples": [
                    {"timestamp": e["timestamp"], "level": e["level"], "message": e["message"][:200],
                     "stack": "\n".join(e.get("stack_lines", []))[:2000] or None, "_entry_idx": i}
                    for i, e in enumerate(entries) if is_fail(e)
                ][:2000],
                "hourly_status": hourly,
                "peak_hours": cf.peak_hours(hourly),
            },
        }
