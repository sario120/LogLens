import re
from collections import Counter, defaultdict
from app.analyzers import common_findings as cf
from app.parsers.base import BaseParser

# Any log_line_prefix that starts with a timestamp: "%m [%p] ", "%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
# RDS "%t:%r:%u@%d:[%p]:", "%m [%p] %q%u@%d ", Docker image default, etc.
PG_LINE = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)'
    r'\s*(?P<tz>[A-Z]{2,5}|[+-]\d{2}(?::?\d{2})?)?'
    r'(?P<prefix>[^\n]{0,240}?)'
    r'\b(?P<level>LOG|WARNING|ERROR|FATAL|PANIC|DEBUG\d?|INFO|NOTICE|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION)'
    r':\s+'
    r'(?P<message>.*)$'
)
PREFIX_PID = re.compile(r'\[(\d+)\]|\bpid=(\d+)')
PREFIX_USERDB = re.compile(r'(?:\buser=(?P<u1>[^,\s]*),\s*db=(?P<d1>[^,\s]*))|(?P<u2>[\w.-]+)@(?P<d2>[\w.-]+)')
PREFIX_CLIENT = re.compile(r'\b(?:client|host)=(?P<c>[^,\s\]]+)|:(?P<c2>\d{1,3}(?:\.\d{1,3}){3})\(\d+\):')
CONTINUATION_LEVELS = {"DETAIL", "HINT", "STATEMENT", "CONTEXT", "QUERY", "LOCATION"}
ERROR_LEVELS = ("ERROR", "FATAL", "PANIC")

# message -> (category, label, severity)
ERROR_CATEGORIES = [
    (re.compile(r'deadlock detected', re.I), "deadlock", "Deadlocks", "critical"),
    (re.compile(r'(?:remaining connection slots are reserved|too many connections|sorry, too many clients)', re.I),
     "connections", "Connection limit reached", "critical"),
    (re.compile(r'password authentication failed|no pg_hba\.conf entry|authentication failed|role ".*" does not exist', re.I),
     "auth", "Authentication failures", "warning"),
    (re.compile(r'duplicate key value violates unique constraint', re.I), "unique_violation", "Unique-constraint violations", "warning"),
    (re.compile(r'violates foreign key constraint', re.I), "fk_violation", "Foreign-key violations", "warning"),
    (re.compile(r'violates (?:not-null|check) constraint', re.I), "constraint", "NOT NULL / CHECK violations", "warning"),
    (re.compile(r'canceling statement due to (?:statement|lock) timeout', re.I), "timeout", "Statement / lock timeouts", "warning"),
    (re.compile(r'could not serialize access|could not obtain lock|lock timeout', re.I), "lock", "Serialization / lock failures", "warning"),
    (re.compile(r'syntax error at or near|does not exist|column .* is ambiguous|invalid input syntax', re.I),
     "query_error", "Query errors (syntax / missing objects / bad input)", "warning"),
    (re.compile(r'out of memory|could not resize shared memory|No space left on device|could not (?:write|extend|fsync)', re.I),
     "resources", "Memory / disk errors", "critical"),
    (re.compile(r'was terminated by signal|terminating any other active server processes|database system is in recovery mode|'
                r'server process .* exited|PANIC', re.I), "crash", "Server crashes / restarts", "critical"),
    (re.compile(r'terminating connection due to (?:administrator command|idle|conflict)', re.I), "terminated", "Terminated connections", "info"),
    (re.compile(r'the database system is (?:starting up|shutting down|in recovery)', re.I), "unavailable", "Connections refused during startup / shutdown", "warning"),
]
TEMP_FILE = re.compile(r'temporary file: path ".*?", size (\d+)')
CONN_AUTH = re.compile(r'connection authorized: user=(\S+)(?: database=(\S+))?')
SHUTDOWN_REQ = re.compile(r'received (?:smart|fast|immediate) shutdown request')
CKPT_TOO_FREQ = re.compile(r'checkpoints are occurring too frequently', re.I)

NON_PG_LINE = re.compile(r'^(?:PostgreSQL\s|LOG:\s)')
# `docker logs --timestamps` / `kubectl logs --timestamps` put an RFC 3339 timestamp before every line,
# including blank lines and continuation lines of multi-line SQL.
DOCKER_TS = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))(?:\s+|$)')
# "statement: SQL" (simple protocol) or "execute <name>: SQL" (extended protocol), both from log_statement
STMT_MSG = re.compile(r'^(?:statement|execute [^:]+):\s*(?P<sql>.*)', re.S)

STMT_TYPE = re.compile(
    r'\b(SELECT|INSERT|UPDATE|DELETE|BEGIN|COMMIT|ROLLBACK|SET|CREATE|ALTER|DROP|TRUNCATE|COPY|'
    r'SAVEPOINT|RELEASE|DECLARE|FETCH|CLOSE|RESET)\b',
    re.I,
)

TABLE_EXTRACT = re.compile(
    r'(?:FROM|INTO|UPDATE|JOIN)\s+"?([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)?)"?',
    re.I,
)

CKPT_TOTAL = re.compile(r'total=(\d+\.\d+)\s*s')
CKPT_WRITE = re.compile(r'write=(\d+\.\d+)\s*s')
CKPT_SYNC = re.compile(r'sync=(\d+\.\d+)\s*s')
CKPT_BUFFERS = re.compile(r'wrote\s+(\d+)\s+buffers')

DURATION_EXTRACT = re.compile(r'duration:\s*([\d.]+)\s*ms')

# --- Advanced PG patterns ---
LOCK_PATTERN = re.compile(
    r'(?:deadlock detected|lock (?:timeout|wait)|waiting for (?:Lock|relation)|'
    r'lock .* on (?:relation|tuple)|process \d+ conflicts with process \d+|'
    r'could not (?:serialize|obtain) lock)',
    re.I,
)

AUTOVACUUM_PATTERN = re.compile(
    r'autovacuum(?:\s+launcher)?(?:\s+worker)?(?:\s+\d+)?:?\s+(?:'
    r'for table\s+"?(?P<table>\S+?)"?\s*:?\s*(?P<av_info>.+)?|'
    r'(?:Launching|started|completed|removed)\s+.+)',
    re.I,
)

AUTOVACUUM_TABLE = re.compile(
    r'autovacuum(?:\s+launcher)?(?:\s+worker)?(?:\s+\d+)?:?\s+for table\s+"?(?P<table>[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)?)"?\s*:?\s*(?P<info>.*)',
    re.I,
)

REPLICATION_PATTERN = re.compile(
    r'(?:replication (?:slot|origin|lag|timeout|checkpoint)|'
    r'wal (?:sender|receiver|segment|archive|level)|'
    r'standby (?:mode|connected|sync)|'
    r'remote (?:write|flush|apply|replay))',
    re.I,
)

REPLICATION_LAG_VALUE = re.compile(
    r'(?:replication lag|lag)\s*[=:]\s*(?P<value>[\d.]+)\s*(?P<unit>ms|s|min|m|h|bytes|kB|MB|GB)?',
    re.I,
)

PG_LOCK_PATTERN = re.compile(
    r'(?:Lock|lock)\s+(?:type|mode)?\s*[=:]\s*(\S+)',
    re.I,
)

DEAD_TUPLES_PATTERN = re.compile(
    r'(\d+)\s+dead\s+tuples',
    re.I,
)

LIVE_TUPLES_PATTERN = re.compile(
    r'(\d+)\s+live\s+tuples',
    re.I,
)


def _normalize_query(stmt: str) -> str:
    """Replace literals in SQL with ? placeholders for grouping."""
    s = stmt.strip()
    # String literals
    s = re.sub(r"'[^']*'", "'?'", s)
    # Numeric literals
    s = re.sub(r'\b\d+\.?\d*\b', '?', s)
    # IN lists: IN (?,?,?,...) → IN (?)
    s = re.sub(r'IN\s*\(\?(?:,\s*\?)*\)', 'IN (?)', s, flags=re.I)
    # Multiple consecutive ? from collapsed values
    s = re.sub(r'(\?\s*,\s*){2,}', '?, ', s)
    return s.strip()


class PostgresParser(BaseParser):
    name = "postgres"
    description = "PostgreSQL logs (stderr format with timestamps)"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._lock_events = []
        self._autovacuum_events = []
        self._replication_events = []
        self._normalized_queries = Counter()

    @staticmethod
    def _split_docker_ts(line: str) -> tuple[str, str]:
        """Return (docker timestamp or "", the rest of the line)."""
        m = DOCKER_TS.match(line)
        if not m:
            return "", line
        return m.group("ts")[:26].rstrip("Z"), line[m.end():].strip()

    def _parse_line(self, line: str) -> dict | None:
        docker_ts, line = self._split_docker_ts(line)
        if not line:
            return None  # blank line that only carried a docker timestamp; swallowed by _continue_entry
        if NON_PG_LINE.match(line):
            return {
                "timestamp": docker_ts,
                "pid": 0,
                "level": "INFO",
                "event": "startup",
                "message": line.strip(),
                "table": None,
                "stmt_type": None,
                "duration_ms": None,
                "slow": False,
                "normalized": None,
            }

        m = PG_LINE.match(line)
        if not m:
            return None

        d = m.groupdict()
        message = d["message"].strip()
        level = d["level"]
        if level.startswith("DEBUG"):
            level = "DEBUG"
        if level in CONTINUATION_LEVELS:
            return None  # attached to the previous entry by _continue_entry
        prefix = d.get("prefix") or ""
        pm = PREFIX_PID.search(prefix)
        d["pid"] = (pm.group(1) or pm.group(2)) if pm else "0"
        um = PREFIX_USERDB.search(prefix)
        db_user = (um.group("u1") or um.group("u2")) if um else None
        db_name = (um.group("d1") or um.group("d2")) if um else None
        cm = PREFIX_CLIENT.search(prefix)
        client = (cm.group("c") or cm.group("c2")) if cm else None

        event = "other"
        table = None
        stmt_type = None
        duration_ms = None
        normalized = None

        dm = DURATION_EXTRACT.search(message)
        if dm:
            duration_ms = float(dm.group(1))
            stmt_match = re.search(r'(?:statement|execute [^:]+):\s*(.+)', message)
            if stmt_match:
                raw_stmt = stmt_match.group(1).strip()
                sm = STMT_TYPE.search(raw_stmt)
                stmt_type = sm.group(1).upper() if sm else "OTHER"
                table_m = TABLE_EXTRACT.search(raw_stmt)
                table = table_m.group(1) if table_m else None
                normalized = _normalize_query(raw_stmt)
                event = "statement"
            else:
                event = "duration"
        elif (stm := STMT_MSG.match(message)):
            raw_stmt = stm.group("sql").strip()
            sm = STMT_TYPE.search(raw_stmt)
            stmt_type = sm.group(1).upper() if sm else "OTHER"
            table_m = TABLE_EXTRACT.search(raw_stmt)
            table = table_m.group(1) if table_m else None
            normalized = _normalize_query(raw_stmt)
            event = "statement"
        elif LOCK_PATTERN.search(message):
            event = "lock"
            self._lock_events.append({
                "timestamp": d["timestamp"].replace(" ", "T", 1),
                "pid": int(d["pid"]),
                "level": level,
                "message": message[:300],
            })
        elif AUTOVACUUM_TABLE.search(message):
            event = "autovacuum"
            av_m = AUTOVACUUM_TABLE.search(message)
            av_table = av_m.group("table") if av_m else None
            av_info = av_m.group("info") if av_m else ""
            dead_match = DEAD_TUPLES_PATTERN.search(av_info) if av_info else None
            live_match = LIVE_TUPLES_PATTERN.search(av_info) if av_info else None
            self._autovacuum_events.append({
                "timestamp": d["timestamp"].replace(" ", "T", 1),
                "pid": int(d["pid"]),
                "table": av_table,
                "dead_tuples": int(dead_match.group(1)) if dead_match else None,
                "live_tuples": int(live_match.group(1)) if live_match else None,
                "message": message[:300],
            })
        elif REPLICATION_PATTERN.search(message):
            event = "replication"
            lag_m = REPLICATION_LAG_VALUE.search(message)
            self._replication_events.append({
                "timestamp": d["timestamp"].replace(" ", "T", 1),
                "pid": int(d["pid"]),
                "level": level,
                "message": message[:300],
                "lag_value": lag_m.group("value") if lag_m else None,
                "lag_unit": lag_m.group("unit") if lag_m else None,
            })
        elif message.startswith("checkpoint"):
            event = "checkpoint"
        elif "database system is ready" in message:
            event = "ready"
        elif SHUTDOWN_REQ.search(message):
            event = "shutdown"
        elif "database system was" in message and "recovery" in message:
            event = "recovery"
        elif "listening on" in message:
            event = "listen"
        elif level in ("ERROR", "FATAL", "PANIC"):
            event = "error"
        elif level == "WARNING":
            event = "warning"

        slow = duration_ms is not None and duration_ms >= self.slow_threshold * 1000.0
        error_category = None
        if level in ERROR_LEVELS or event == "lock":
            for rx, cat, _label, _sev in ERROR_CATEGORIES:
                if rx.search(message):
                    error_category = cat
                    break
            else:
                error_category = "other" if level in ERROR_LEVELS else None
        if level in ERROR_LEVELS and event in ("other", "error"):
            event = "error"

        return {
            "timestamp": d["timestamp"].replace(" ", "T", 1),
            "pid": int(d["pid"]),
            "level": level,
            "event": event,
            "error_category": error_category,
            "db_user": db_user or None,
            "database": db_name or None,
            "client": client,
            "message": message[:500],
            "table": table,
            "stmt_type": stmt_type,
            "duration_ms": duration_ms,
            "slow": slow,
            "normalized": normalized,
        }

    def _continue_entry(self, last: dict, line: str) -> bool:
        had_ts, line = self._split_docker_ts(line)
        if had_ts and not line:
            return True  # blank line with only a docker timestamp
        m = PG_LINE.match(line)
        if m and m.group("level") in CONTINUATION_LEVELS:
            key = m.group("level").lower()
            if key == "statement" and last.get("level") in ERROR_LEVELS:
                last["failed_statement"] = m.group("message")[:500]
            else:
                last.setdefault("details", []).append(f"{m.group('level')}: {m.group('message')[:300]}")
            return True
        if not m and last and (line[:1] in ("\t", " ") or not re.match(r'^\d{4}-\d{2}-\d{2}', line)):
            # multi-line SQL statement continued on the next physical line
            last["message"] = (last["message"] + " " + line.strip())[:500]
            return True
        return False

    def _hour_key(self, ts: str) -> str:
        if not ts:
            return "unknown"
        if "T" in ts:
            date_part, time_part = ts.split("T", 1)
            hour = time_part[:2] if len(time_part) >= 2 else "00"
            return f"{date_part} {hour}:00"
        parts = ts.split()
        if len(parts) >= 2:
            hour = parts[1][:2] if len(parts[1]) >= 2 else "00"
            return f"{parts[0]} {hour}:00"
        return "unknown"

    def _build_report(self, total: int, parsed: int) -> dict:
        entries = self.entries
        level_counter = Counter(e["level"] for e in entries)
        event_counter = Counter(e["event"] for e in entries)
        stmt_counter = Counter(e["stmt_type"] for e in entries if e.get("stmt_type"))
        table_counter = Counter(e["table"] for e in entries if e.get("table"))

        hourly = Counter()
        for e in entries:
            hourly[self._hour_key(e["timestamp"])] += 1

        hourly_stmts = Counter()
        hourly_errors = Counter()
        for e in entries:
            hk = self._hour_key(e["timestamp"])
            if e.get("stmt_type"):
                hourly_stmts[hk] += 1
            if e.get("level") in ("ERROR", "FATAL", "PANIC"):
                hourly_errors[hk] += 1

        checkpoints = [e for e in entries if e["event"] == "checkpoint"]
        ckpt_metrics = None
        hourly_ckpt = Counter()
        if checkpoints:
            write_times = []
            sync_times = []
            total_times = []
            buffers_written = []
            for e in checkpoints:
                msg = e["message"]
                wm = CKPT_WRITE.search(msg)
                sm_c = CKPT_SYNC.search(msg)
                tm = CKPT_TOTAL.search(msg)
                bm = CKPT_BUFFERS.search(msg)
                if wm:
                    write_times.append(float(wm.group(1)))
                if sm_c:
                    sync_times.append(float(sm_c.group(1)))
                if tm:
                    total_times.append(float(tm.group(1)))
                    hourly_ckpt[self._hour_key(e["timestamp"])] += 1
                if bm:
                    buffers_written.append(int(bm.group(1)))
            if total_times:
                ckpt_metrics = {
                    "count": len(total_times),
                    "total_avg": round(sum(total_times) / len(total_times), 3),
                    "total_max": round(max(total_times), 3),
                    "write_avg": round(sum(write_times) / len(write_times), 3) if write_times else 0,
                    "sync_avg": round(sum(sync_times) / len(sync_times), 3) if sync_times else 0,
                    "buffers_avg": round(sum(buffers_written) / len(buffers_written)) if buffers_written else 0,
                }

        durations = [e["duration_ms"] for e in entries if e.get("duration_ms") is not None]
        duration_stats = None
        if durations:
            durations_sorted = sorted(durations)
            n = len(durations_sorted)
            duration_stats = {
                "count": n,
                "avg": round(sum(durations) / n, 2),
                "min": round(durations_sorted[0], 2),
                "p50": round(durations_sorted[n // 2], 2),
                "p95": round(durations_sorted[int(n * 0.95)], 2) if n > 1 else round(durations_sorted[0], 2),
                "p99": round(durations_sorted[int(n * 0.99)], 2) if n > 1 else round(durations_sorted[0], 2),
                "max": round(durations_sorted[-1], 2),
            }

        slow_queries = [e for e in entries if e.get("slow")]
        slow_queries.sort(key=lambda e: e.get("duration_ms", 0), reverse=True)

        error_entries = [e for e in entries if e["level"] in ("ERROR", "FATAL", "PANIC")]
        warning_entries = [e for e in entries if e["level"] == "WARNING"]
        warning_fingerprints = Counter()
        for e in warning_entries:
            simplified = re.sub(r'\d+', 'N', e["message"])
            simplified = re.sub(r'"[^"]*"', '"X"', simplified)
            warning_fingerprints[simplified] += 1

        statement_entries = [e for e in entries if e["event"] == "statement"]
        unique_tables = set(e["table"] for e in statement_entries if e.get("table"))
        unique_pids = set(e["pid"] for e in entries if e["pid"])
        read_stmts = sum(1 for e in entries if e.get("stmt_type") == "SELECT")
        write_stmts = sum(1 for e in entries if e.get("stmt_type") in ("INSERT", "UPDATE", "DELETE", "COPY"))
        tx_stmts = sum(1 for e in entries if e.get("stmt_type") in ("BEGIN", "COMMIT", "ROLLBACK"))

        top_tables_by_duration = Counter()
        for e in statement_entries:
            if e.get("table") and e.get("duration_ms") is not None:
                top_tables_by_duration[e["table"]] += e["duration_ms"]

        # Query normalization — group by normalized form
        norm_counter = Counter()
        norm_examples = {}
        for e in statement_entries:
            if e.get("normalized"):
                nkey = e["normalized"][:200]
                norm_counter[nkey] += 1
                if nkey not in norm_examples:
                    norm_examples[nkey] = {
                        "normalized": nkey,
                        "count": 0,
                        "avg_duration_ms": 0,
                        "total_duration_ms": 0,
                        "sample_table": e.get("table"),
                        "sample_stmt_type": e.get("stmt_type"),
                    }
                norm_examples[nkey]["count"] += 1
                if e.get("duration_ms") is not None:
                    norm_examples[nkey]["total_duration_ms"] += e["duration_ms"]
        normalized_queries = []
        for nkey, data in norm_counter.most_common():
            ex = norm_examples[nkey]
            if ex["count"] > 0 and ex["total_duration_ms"] > 0:
                ex["avg_duration_ms"] = round(ex["total_duration_ms"] / ex["count"], 2)
            del ex["total_duration_ms"]
            normalized_queries.append(ex)

        # Lock analysis
        lock_events = self._lock_events
        lock_by_type = Counter()
        lock_by_hour = Counter()
        for le in lock_events:
            msg_lower = le["message"].lower()
            if "deadlock" in msg_lower:
                lock_by_type["deadlock"] += 1
            elif "timeout" in msg_lower:
                lock_by_type["timeout"] += 1
            elif "waiting" in msg_lower:
                lock_by_type["wait"] += 1
            else:
                lock_by_type["other"] += 1
            lock_by_hour[self._hour_key(le["timestamp"])] += 1

        # Autovacuum analysis
        av_events = self._autovacuum_events
        av_by_table = Counter(e["table"] for e in av_events if e.get("table"))
        av_by_hour = Counter()
        for e in av_events:
            av_by_hour[self._hour_key(e["timestamp"])] += 1

        # Replication analysis
        rep_events = self._replication_events
        rep_by_hour = Counter()
        lag_values = []
        for e in rep_events:
            rep_by_hour[self._hour_key(e["timestamp"])] += 1
            if e.get("lag_value"):
                try:
                    lag_values.append(float(e["lag_value"]))
                except (ValueError, TypeError):
                    pass

        rep_stats = None
        if lag_values:
            rep_stats = {
                "count": len(lag_values),
                "avg": round(sum(lag_values) / len(lag_values), 2),
                "max": round(max(lag_values), 2),
                "min": round(min(lag_values), 2),
            }

        idx = {id(e): i for i, e in enumerate(entries)}
        is_fail = lambda e: e["level"] in ERROR_LEVELS
        hourly_rows = cf.hourly_status(entries, self._hour_key, is_fail, lambda e: e["level"] == "WARNING")
        err_fps = Counter(cf.fingerprint(e["message"]) for e in error_entries)
        cat_counter = Counter(e["error_category"] for e in error_entries if e.get("error_category"))
        findings = cf.base_findings(parsed, len(error_entries), len(warning_entries), hourly_rows, err_fps)

        def add(sev, cat, title, detail):
            findings.append({"severity": sev, "category": cat, "title": title, "detail": detail})

        hints = {
            "deadlock": "Two transactions lock the same rows in opposite order. Lock rows in a consistent order, keep transactions short.",
            "connections": "max_connections is exhausted. Use a pooler (PgBouncer), fix connection leaks, or raise max_connections.",
            "auth": "Check credentials of the connecting apps and pg_hba.conf rules.",
            "unique_violation": "The app inserts rows that already exist. Use INSERT ... ON CONFLICT or check before insert.",
            "fk_violation": "Rows reference missing parents. Check insert order / deletes.",
            "timeout": "Queries exceed statement_timeout / lock_timeout. Look at slow queries and long-held locks.",
            "lock": "Concurrent transactions conflict. Retry serialization failures in the app.",
            "query_error": "Application sends invalid SQL or references missing tables/columns (often after a migration).",
            "resources": "The server is short on memory or disk. Check work_mem, shared_buffers and free disk space.",
            "crash": "A backend crashed and the server restarted. Check the entries just before it.",
            "unavailable": "Clients connected while the server was starting or stopping.",
        }
        for cat, c in cat_counter.most_common():
            meta = next(((lbl, sev) for _rx, k, lbl, sev in ERROR_CATEGORIES if k == cat), (cat, "warning"))
            if cat == "other":
                continue
            sev = meta[1] if c >= 3 or meta[1] == "critical" else "info"
            add(sev, "database", f"{meta[0]}: {c:,}", hints.get(cat, ""))
        failed_stmts = Counter(_normalize_query(e["failed_statement"])[:160] for e in error_entries if e.get("failed_statement"))
        for q, c in failed_stmts.most_common(3):
            add("warning" if c >= 3 else "info", "database", f"Failing statement ({c:,}x): {q[:100]}", "Taken from the STATEMENT line after each error.")

        if slow_queries:
            add("warning" if len(slow_queries) >= 10 else "info", "performance",
                f"{len(slow_queries):,} slow statements (>= {self.slow_threshold:g}s)",
                f"Slowest {slow_queries[0]['duration_ms']:,.0f} ms: {slow_queries[0]['message'][:120]}")
        slow_norm = Counter(e["normalized"][:160] for e in slow_queries if e.get("normalized"))
        for q, c in slow_norm.most_common(2):
            add("info", "performance", f"Slow query pattern ({c:,}x): {q[:100]}", "Check EXPLAIN (ANALYZE, BUFFERS) and indexes.")
        if ckpt_metrics:
            long_ckpt = sum(1 for e in checkpoints if (m := CKPT_TOTAL.search(e["message"])) and float(m.group(1)) >= 30)
            if long_ckpt:
                add("warning", "performance", f"{long_ckpt:,} checkpoints took 30s or longer (max {ckpt_metrics['total_max']}s)",
                    "Long checkpoints mean heavy write I/O. Review checkpoint_timeout, max_wal_size and checkpoint_completion_target.")
        freq = sum(1 for e in warning_entries if CKPT_TOO_FREQ.search(e["message"]))
        if freq:
            add("warning", "performance", f"Checkpoints occurring too frequently ({freq:,}x)", "Increase max_wal_size.")
        temp = [int(m.group(1)) for e in entries if (m := TEMP_FILE.search(e["message"]))]
        if temp:
            add("warning" if len(temp) >= 10 else "info", "performance",
                f"{len(temp):,} temporary files written (max {max(temp) / 1048576:,.1f} MB)",
                "Sorts/hashes spill to disk. Consider raising work_mem for those queries.")
        starts = event_counter.get("ready", 0)
        if starts:
            shutdowns = event_counter.get("shutdown", 0)
            add("info", "availability", f"Server started {starts:,} time(s) in this log ({shutdowns:,} requested shutdown(s))",
                "Each start drops all client connections. Expected after deploys or config changes; otherwise check what stops the container.")
        recoveries = event_counter.get("recovery", 0)
        if recoveries:
            add("critical", "availability", f"Database recovery ran {recoveries:,} time(s)", "The server was not shut down cleanly.")
        if lock_by_type.get("wait"):
            add("info", "database", f"{lock_by_type['wait']:,} lock waits logged", "log_lock_waits: sessions waited longer than deadlock_timeout.")
        warn_fp = Counter(cf.fingerprint(e["message"]) for e in warning_entries)
        for fp, c in warn_fp.most_common(2):
            add("info", "database", f"Warning ({c:,}x): {fp[:100]}", "")

        crit = level_counter.get("FATAL", 0) + level_counter.get("PANIC", 0)
        extra = [f"{cat_counter[k]} {k.replace('_', ' ')}" for k in ("deadlock", "connections", "crash", "resources") if cat_counter.get(k)]
        health, reasons = cf.health(len(error_entries), parsed, crit, extra)
        users = Counter(m.group(1) for e in entries if (m := CONN_AUTH.search(e["message"])))

        return {
            "log_type": "postgres",
            "findings": cf.finalize(findings),
            "log_type_label": "PostgreSQL Log",
            "total_lines": total,
            "parsed": parsed,
            "parse_errors": self.errors,
            "processing_ms": self.processing_ms,
            "time_range": {"start": self.start_time, "end": self.end_time},
            "_entries": self.entries,
            "_line_numbers": self._line_numbers,
            "summary": {
                "total_entries": parsed,
                "statements": event_counter.get("statement", 0),
                "errors": len(error_entries),
                "error_count": len(error_entries),
                "fatal_count": crit,
                "success_count": parsed - len(error_entries),
                "error_rate": cf.pct(len(error_entries), parsed),
                "warning_count": len(warning_entries),
                "deadlocks": cat_counter.get("deadlock", 0),
                "connection_limit_errors": cat_counter.get("connections", 0),
                "auth_failures": cat_counter.get("auth", 0),
                "connections": sum(users.values()),
                "health": health,
                "warnings": reasons,
                "checkpoints": event_counter.get("checkpoint", 0),
                "slow_queries": len(slow_queries),
                "read_queries": read_stmts,
                "write_queries": write_stmts,
                "tx_ops": tx_stmts,
                "unique_tables": len(unique_tables),
                "unique_pids": len(unique_pids),
                "lock_events": len(lock_events),
                "autovacuum_events": len(av_events),
                "replication_events": len(rep_events),
            },
            "charts": {
                "level_distribution": [
                    {"label": k, "value": v}
                    for k, v in level_counter.most_common()
                ],
                "stmt_type_distribution": [
                    {"label": k, "value": v}
                    for k, v in stmt_counter.most_common()
                ],
                "top_tables": [
                    {"label": t[:60], "value": c}
                    for t, c in table_counter.most_common()
                ],
                "hourly_timeline": [
                    {"label": h, "value": c}
                    for h, c in sorted(hourly.items())
                ],
                "hourly_stmts": [
                    {"label": h, "value": c}
                    for h, c in sorted(hourly_stmts.items())
                ],
                "hourly_errors": [
                    {"label": h, "value": c}
                    for h, c in sorted(hourly_errors.items())
                ],
                "top_warnings": [
                    {"label": msg[:80] + ("..." if len(msg) > 80 else ""), "value": c}
                    for msg, c in warning_fingerprints.most_common()
                ],
                "top_errors": [
                    {"label": fp[:80] + ("..." if len(fp) > 80 else ""), "value": c}
                    for fp, c in err_fps.most_common(20)
                ],
                "error_categories": [{"label": k, "value": v} for k, v in cat_counter.most_common()],
                "duration_histogram": _build_duration_histogram(durations) if durations else None,
                "top_tables_by_duration": [
                    {"label": t[:60], "value": round(v, 2)}
                    for t, v in top_tables_by_duration.most_common()
                ],
                "hourly_ckpt": [
                    {"label": h, "value": c}
                    for h, c in sorted(hourly_ckpt.items())
                ],
                "lock_by_type": [
                    {"label": k, "value": v}
                    for k, v in lock_by_type.most_common()
                ],
                "lock_by_hour": [
                    {"label": h, "value": c}
                    for h, c in sorted(lock_by_hour.items())
                ],
                "autovacuum_by_table": [
                    {"label": (t or "unknown")[:60], "value": v}
                    for t, v in av_by_table.most_common()
                ],
                "autovacuum_by_hour": [
                    {"label": h, "value": c}
                    for h, c in sorted(av_by_hour.items())
                ],
                "replication_by_hour": [
                    {"label": h, "value": c}
                    for h, c in sorted(rep_by_hour.items())
                ],
            },
            "checkpoint_metrics": ckpt_metrics,
            "duration_stats": duration_stats,
            "slow_queries": [
                {
                    "timestamp": e["timestamp"],
                    "pid": e["pid"],
                    "duration_ms": e["duration_ms"],
                    "table": e.get("table"),
                    "stmt_type": e.get("stmt_type"),
                    "message": e["message"][:300],
                }
                for e in slow_queries
            ],
            "normalized_queries": normalized_queries,
            "lock_events": [
                {
                    "timestamp": le["timestamp"],
                    "pid": le["pid"],
                    "level": le["level"],
                    "message": le["message"][:200],
                }
                for le in lock_events
            ],
            "lock_summary": {
                "total": len(lock_events),
                "by_type": dict(lock_by_type),
            },
            "autovacuum_events": [
                {
                    "timestamp": e["timestamp"],
                    "pid": e["pid"],
                    "table": e.get("table"),
                    "dead_tuples": e.get("dead_tuples"),
                    "live_tuples": e.get("live_tuples"),
                    "message": e["message"][:200],
                }
                for e in av_events
            ],
            "autovacuum_summary": {
                "total": len(av_events),
                "by_table": dict(av_by_table.most_common()),
            },
            "replication_events": [
                {
                    "timestamp": e["timestamp"],
                    "pid": e["pid"],
                    "level": e["level"],
                    "message": e["message"][:200],
                    "lag_value": e.get("lag_value"),
                    "lag_unit": e.get("lag_unit"),
                }
                for e in rep_events
            ],
            "replication_summary": {
                "total": len(rep_events),
                "lag_stats": rep_stats,
            },
            "tables": {
                "levels": [
                    {"level": k, "count": v, "pct": round(v / parsed * 100, 2) if parsed else 0}
                    for k, v in level_counter.most_common()
                ],
                "statement_types": [
                    {"stmt_type": k, "count": v, "pct": round(v / sum(stmt_counter.values()) * 100, 2) if stmt_counter else 0}
                    for k, v in stmt_counter.most_common()
                ],
                "top_tables": [
                    {"table": t, "count": c, "pct": round(c / sum(table_counter.values()) * 100, 2) if table_counter else 0}
                    for t, c in table_counter.most_common()
                ],
                "error_samples": [
                    {"timestamp": e["timestamp"], "level": e["level"], "category": e.get("error_category"),
                     "message": e["message"][:200], "statement": e.get("failed_statement"),
                     "stack": "\n".join(e.get("details", [])) or None, "_entry_idx": idx[id(e)]}
                    for e in error_entries
                ][:2000],
                "error_categories": [
                    {"category": k, "count": v, "pct": cf.pct(v, len(error_entries))} for k, v in cat_counter.most_common()
                ],
                "hourly_status": hourly_rows,
                "peak_hours": cf.peak_hours(hourly_rows),
                "warning_samples": [
                    {"timestamp": e["timestamp"], "level": "WARNING", "message": e["message"][:200]}
                    for e in warning_entries
                ],
            },
        }


def _build_duration_histogram(durations: list[float]) -> list[dict]:
    buckets = [
        ("< 1ms", 0, 1),
        ("1-10ms", 1, 10),
        ("10-50ms", 10, 50),
        ("50-100ms", 50, 100),
        ("100-500ms", 100, 500),
        ("500ms-1s", 500, 1000),
        ("1-5s", 1000, 5000),
        ("> 5s", 5000, float("inf")),
    ]
    result = []
    for label, lo, hi in buckets:
        count = sum(1 for d in durations if lo <= d < hi)
        if count > 0:
            result.append({"label": label, "value": count})
    return result
