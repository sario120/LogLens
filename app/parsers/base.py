import re
import time
from abc import ABC, abstractmethod

import app.config as _cfg
from app.config import MAX_STORED_ENTRIES

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


_ISO_RE = re.compile(r'^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)')
_SYSLOG_RE = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})')


def iso_ts(ts, year: int | str | None = None) -> str:
    """Sortable 'YYYY-MM-DDTHH:MM:SS[.fff]' form of a parser timestamp.

    Syslog timestamps carry no year; `year` fills it in (default: the current year).
    Anything unrecognised is returned unchanged."""
    if not ts:
        return ""
    s = str(ts).strip()
    m = _ISO_RE.match(s)
    if m:
        return f"{m.group(1)}T{m.group(2)}"
    m = _SYSLOG_RE.match(s)
    if m and m.group(1) in MONTH_MAP:
        y = int(year) if year else time.localtime().tm_year
        return f"{y:04d}-{MONTH_MAP[m.group(1)]:02d}-{int(m.group(2)):02d}T{m.group(3)}"
    return s


def in_time_window(ts, time_from: str | None, time_to: str | None) -> bool:
    """True if `ts` lies in [time_from, time_to] (ISO strings, either may be empty; `time_to` is
    inclusive at its own precision, so '2024-01-01T13:00' keeps everything up to 13:00:59)."""
    year = (time_from or time_to or "")[:4] or None
    t = iso_ts(ts, year)
    if not t or not t[:4].isdigit():
        return False
    if time_from and t < time_from:
        return False
    if time_to and t[:len(time_to)] > time_to:
        return False
    return True


class BaseParser(ABC):
    name: str = "base"
    description: str = ""

    def __init__(self, slow_threshold: float | None = None, critical_threshold: float | None = None):
        # Per-analysis thresholds (seconds). Read from config at construction time, not import time,
        # so per-upload overrides and env changes are honoured.
        self.slow_threshold = float(slow_threshold) if slow_threshold is not None else _cfg.SLOW_THRESHOLD
        self.critical_threshold = float(critical_threshold) if critical_threshold is not None else _cfg.CRITICAL_THRESHOLD
        self.entries = []
        self.errors = 0
        self.start_time = None
        self.end_time = None
        self.processing_ms = 0
        self._line_numbers = []
        self._raw_lines = []
        self._source_file = None

    def parse(self, raw: str, exclude_ips: list[str] | None = None,
              time_from: str | None = None, time_to: str | None = None) -> dict:
        t0 = time.time()
        lines = raw.strip().splitlines()
        self._raw_lines = lines
        self._source_file = None
        total = len(lines)
        parsed = 0
        self.entries = []
        self._line_numbers = []
        self.errors = 0

        for i, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            if line[0] == "#" and self._directive(line):
                continue
            entry = self._parse_line(line)
            if entry:
                self.entries.append(entry)
                self._line_numbers.append(i)
                parsed += 1
            elif self.entries and self._continue_entry(self.entries[-1], line):
                pass
            else:
                self.errors += 1

        if exclude_ips or time_from or time_to:
            parsed = self._apply_filters(exclude_ips, time_from, time_to)

        self.processing_ms = round((time.time() - t0) * 1000, 1)
        self._compute_time_range()
        return self._build_report(total, parsed)

    def parse_file(self, filepath: str, exclude_ips: list[str] | None = None,
                   time_from: str | None = None, time_to: str | None = None) -> dict:
        t0 = time.time()
        self._source_file = filepath
        self._raw_lines = []
        total = 0
        parsed = 0
        self.entries = []
        self._line_numbers = []
        self.errors = 0

        with open(filepath, "r", errors="replace") as f:
            for i, line in enumerate(f):
                total += 1
                line = line.strip()
                if not line:
                    continue
                if line[0] == "#" and self._directive(line):
                    continue
                entry = self._parse_line(line)
                if entry:
                    if len(self.entries) < MAX_STORED_ENTRIES:
                        self.entries.append(entry)
                        self._line_numbers.append(i)
                    parsed += 1
                elif self.entries and self._continue_entry(self.entries[-1], line):
                    pass
                else:
                    self.errors += 1

        if exclude_ips or time_from or time_to:
            parsed = self._apply_filters(exclude_ips, time_from, time_to)

        self.processing_ms = round((time.time() - t0) * 1000, 1)
        self._compute_time_range()
        return self._build_report(total, parsed)

    def _apply_filters(self, exclude_ips, time_from, time_to) -> int:
        """Drop entries from excluded IPs or outside the time window; returns the new entry count."""
        skip = set(exclude_ips or ())
        keep = [(e, ln) for e, ln in zip(self.entries, self._line_numbers)
                if (not skip or self._get_ip(e) not in skip)
                and (not (time_from or time_to) or in_time_window(e.get("timestamp"), time_from, time_to))]
        self.entries = [e for e, _ in keep]
        self._line_numbers = [ln for _, ln in keep]
        return len(self.entries)

    def _get_ip(self, entry: dict) -> str | None:
        return entry.get("ip") or entry.get("source_ip") or entry.get("client")

    @abstractmethod
    def _parse_line(self, line: str) -> dict | None:
        pass

    def _directive(self, line: str) -> bool:
        """Header/comment lines such as W3C '#Fields:'. Return True if handled (not a parse error)."""
        return False

    def _continue_entry(self, last: dict, line: str) -> bool:
        """Attach a line that is not a new entry (e.g. a stack-trace frame) to the previous entry.
        Return True if consumed. Default: no multi-line support."""
        return False

    @abstractmethod
    def _build_report(self, total: int, parsed: int) -> dict:
        pass

    def _compute_time_range(self):
        timestamps = []
        for e in self.entries:
            ts = e.get("timestamp")
            if ts:
                timestamps.append(ts)
        if timestamps:
            self.start_time = min(timestamps)
            self.end_time = max(timestamps)

    def get_context(self, entry_idx: int, before: int = 3, after: int = 3) -> dict:
        if self._source_file:
            return self._get_context_from_file(entry_idx, before, after)
        if entry_idx < 0 or entry_idx >= len(self._line_numbers):
            return {"error": "invalid entry index"}
        center = self._line_numbers[entry_idx]
        start = max(0, center - before)
        end = min(len(self._raw_lines), center + after + 1)
        context_lines = []
        for i in range(start, end):
            context_lines.append({
                "line_num": i,
                "content": self._raw_lines[i] if i < len(self._raw_lines) else "",
                "is_match": i == center,
            })
        return {"center_line": center, "context": context_lines}

    def _get_context_from_file(self, entry_idx: int, before: int = 3, after: int = 3) -> dict:
        if entry_idx < 0 or entry_idx >= len(self._line_numbers):
            return {"error": "invalid entry index"}
        center = self._line_numbers[entry_idx]
        start = max(0, center - before)
        end = center + after + 1
        context_lines = []
        with open(self._source_file, "r", errors="replace") as f:
            for i, line in enumerate(f):
                if i < start:
                    continue
                if i >= end:
                    break
                context_lines.append({
                    "line_num": i,
                    "content": line.rstrip("\n"),
                    "is_match": i == center,
                })
        return {"center_line": center, "context": context_lines}

    @staticmethod
    def _day_key(ts: str) -> str:
        if not ts:
            return "unknown"
        if "T" in ts:
            return ts.split("T")[0]
        parts = ts.split()
        if len(parts) >= 3:
            return parts[0] if parts[0].count("-") >= 2 else "unknown"
        if len(parts) >= 2 and "-" in parts[0]:
            return parts[0]
        return "unknown"

    @staticmethod
    def _hour_key(ts: str) -> str:
        if not ts:
            return "unknown"
        if "T" in ts:
            date_part = ts.split("T")[0]
            time_part = ts.split("T")[1]
            hour = time_part[:2] if len(time_part) >= 2 else "00"
            return f"{date_part} {hour}:00"
        parts = ts.split()
        if len(parts) >= 3:
            return parts[2][:2] + ":00" if len(parts[2]) >= 2 else "unknown"
        if len(parts) >= 2:
            return parts[1][:2] + ":00" if len(parts[1]) >= 2 else "unknown"
        return "unknown"
