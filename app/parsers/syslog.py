import re
from collections import Counter, defaultdict
from app.analyzers import common_findings as cf
from app.parsers.base import BaseParser

PRI_PREFIX = re.compile(r'^<\d{1,3}>')

# RFC 5424: "<PRI>1 2025-07-18T14:30:00.123Z host app procid msgid [sd] msg"
RFC5424_PATTERN = re.compile(
    r'^(?:<\d{1,3}>)?1\s+(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'\s+(?P<hostname>\S+)\s+(?P<process>\S+)\s+(?P<pid>\S+)\s+\S+\s+(?:-|(?:\[[^\]]*\])+)\s*(?P<message>.*)$'
)

BSD_PATTERN = re.compile(
    r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+(?P<hostname>\S+)'
    r'\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:'
    r'(?:\s+(?P<message>.*))?$'
)

RSYSLOG_PATTERN = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'\s+(?P<hostname>\S+)'
    r'\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:'
    r'(?:\s+(?P<message>.*))?$'
)

AUTH_FAIL_PATTERNS = [
    re.compile(r'Failed (?:password|publickey|keyboard-interactive|none)', re.I),
    re.compile(r'authentication failure', re.I),
    re.compile(r'invalid user', re.I),
    re.compile(r'Disconnected from authenticating user', re.I),
    re.compile(r'connection closed.*preauth', re.I),
    re.compile(r'maximum authentication attempts exceeded', re.I),
    re.compile(r'NOT in sudoers', re.I),
    re.compile(r'incorrect password attempts', re.I),
    re.compile(r'FAILED (?:LOGIN|su for)', re.I),
    re.compile(r'Did not receive identification string', re.I),
]
# Generic words count as auth failures only when the process is an auth component;
# "systemd: Failed to start" or "nginx: connection refused" are not login failures.
AUTH_PROCESSES = re.compile(r'^(?:sshd|sudo|su|login|pam\S*|passwd|polkitd|vsftpd|proftpd|dovecot|postfix/smtpd|saslauthd|xrdp\S*|gdm-password|gdm-fingerprint)$', re.I)
AUTH_FAIL_GENERIC = re.compile(r'\b(?:failed|failure|refused|not allowed|not valid|unauthorized|denied)\b', re.I)
AUTH_SUCCESS = re.compile(r'\bAccepted (?P<method>password|publickey|keyboard-interactive\S*|gssapi\S*) for (?P<user>\S+) from (?P<ip>\S+)', re.I)

IP_EXTRACT = re.compile(
    r'(?:\b(?:from|for|client|rhost=|SRC=)\s*)'
    r'(\d{1,3}(?:\.\d{1,3}){3}|(?![0-9a-f]{2}(?::[0-9a-f]{2}){5}\b)[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*)', re.I)
USER_PATTERNS = [
    re.compile(r'\bfor (?:invalid user |illegal user )?(?P<u>[^\s]+) from\b', re.I),
    re.compile(r'\b(?:Invalid|illegal) user (?P<u>\S+)', re.I),
    re.compile(r'\b(?:authenticating|invalid) user (?P<u>\S+) \d', re.I),
    re.compile(r'\buser[= ](?P<u>[A-Za-z0-9_.@-]+)', re.I),
    re.compile(r'^\s*(?P<u>[a-z_][\w.-]*) : (?:\d+ incorrect|user NOT in sudoers|TTY=)', re.I),
    re.compile(r'\bsession (?:opened|closed) for user (?P<u>[^\s(]+)', re.I),
]
_IP_LIKE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


def _extract_user(message: str) -> str | None:
    for rx in USER_PATTERNS:
        m = rx.search(message)
        if m:
            u = m.group("u").strip("'\"")
            if u and not _IP_LIKE.match(u) and u not in ("unknown", "-"):
                return u
    return None

SEVERITY_MAP = {
    "auth": "critical", "sshd": "high", "sudo": "high",
    "cron": "low", "systemd": "info", "kernel": "warning",
}

SEVERITY_KEYWORDS = [
    (re.compile(r'\bPANIC\b|\bkernel panic\b', re.I), "FATAL"),
    (re.compile(r'\bFATAL\b', re.I), "FATAL"),
    (re.compile(r'level=(?:error|crit|fatal)', re.I), "ERROR"),
    (re.compile(r'\bERROR\b', re.I), "ERROR"),
    (re.compile(r'level=warning', re.I), "WARN"),
    (re.compile(r'\bWARNING\b', re.I), "WARN"),
    (re.compile(r'level=notice', re.I), "NOTICE"),
    (re.compile(r'level=debug', re.I), "DEBUG"),
    (re.compile(r'\bDEBUG\b', re.I), "DEBUG"),
    (re.compile(r'level=info', re.I), "INFO"),
]

SERVICE_CATEGORIES = {
    "kernel": ["kernel", "i915", "drm"],
    "system": ["systemd", "systemd-logind", "systemd-sysusers", "systemd-modules-load",
               "systemd-journald", "systemd-resolved", "systemd-timesyncd",
               "systemd-tmpfiles", "udevd", "ModemManager"],
    "network": ["NetworkManager", "networkd", "wpa_supplicant", "dhclient", "polkitd"],
    "security": ["sshd", "sudo", "pam_unix", "pam_systemd", "fwupd"],
    "cron": ["CRON", "atd", "anacron"],
    "mail": ["postfix", "sendmail"],
    "package": ["PackageKit", "apt", "dpkg", "unattended-upgrades"],
    "monitoring": ["newrelic", "prometheus", "grafana", "node_exporter", "telegraf",
                   "amazon-ssm-agent"],
    "desktop": ["gnome-shell", "gnome-session", "gdm", "Xwayland", "mutter",
                "gjs", "Xorg", "xdg-desktop-portal"],
}

# A kernel WARN/BUG/oops is ~40 lines: "[ cut here ]", the WARNING/BUG line, modules, registers, Call Trace,
# frames, "end trace". It is one event: the head line becomes an entry and the rest is folded into it.
KERNEL_TRACE_START = re.compile(
    r'^(?:-+\[ cut here \]-+|WARNING: |BUG: |Oops: |Oops#|general protection fault|Call Trace:|'
    r'INFO: task \S+ blocked for more than|watchdog: BUG: soft lockup|Kernel panic)')
KERNEL_TRACE_HEADLINE = re.compile(r'^(?:WARNING: |BUG: |Oops: |Oops#|general protection fault|Kernel panic|'
                                   r'INFO: task \S+ blocked|watchdog: BUG:)')
KERNEL_TRACE_BODY = re.compile(
    r'^(?:(?:R[A-Z0-9]{1,3}|EFLAGS|ORIG_RAX|CS|DS|ES|FS|GS|CR\d|PKRU|RIP|Code|Call Trace|Modules linked in|'
    r'Hardware name|Workqueue|Tainted|Unloaded tainted modules|irq event stamp|hardirqs last|softirqs last|'
    r'Sched_ext|Stack|Freeing|Showing stack)\b.*'
    r'|CPU: \d+ .*PID: .*'
    r'|</?(?:TASK|IRQ|NMI|SOFTIRQ)>'
    r'|(?:\? )?[\w.$]+\+0x[0-9a-f]+/0x[0-9a-f]+.*'
    r'|-+\[ end (?:trace|Kernel panic).*)$')
KERNEL_TRACE_END = re.compile(r'^-+\[ end (?:trace|Kernel panic)')

LEVEL_MSG_EXTRACT = re.compile(
    r'(?:^|[\s;])(?:level|lvl|severity)\s*=\s*(debug|info|notice|warning|warn|error|err|crit|fatal|panic)',
    re.I,
)


ANOMALY_PATTERNS = [
    ("kernel_warning", re.compile(r'\bWARNING:.*drivers/', re.I), "Kernel driver warning"),
    ("kernel_warning", re.compile(r'drm_WARN_ON', re.I), "DRM assertion failure"),
    ("kernel_warning", re.compile(r'\bTainted:\s*\[W\]', re.I), "Kernel tainted with WARN flag"),
    ("kernel_bug", re.compile(r'^(?:BUG: |watchdog: BUG: |Kernel panic)'), "Kernel BUG triggered"),
    ("kernel_oops", re.compile(r'^(?:Oops: |Oops#|general protection fault)'), "Kernel oops"),

    ("service_failure", re.compile(r'(?:Failed to start|Failed with result|status=[1-9]\d*/FAILURE|Main process exited, code=(?:exited, status=[1-9]|killed|dumped))', re.I), "systemd service failure"),
    ("service_crash_loop", re.compile(r'(?:Start request repeated too quickly|Scheduled restart job)', re.I), "Service restart loop"),
    ("service_failure", re.compile(r'exited with status [1-9]', re.I), "Process exited with error status"),

    ("display_server", re.compile(r'Xwayland.*exited unexpectedly', re.I), "Xwayland crash"),
    ("display_server", re.compile(r'GDM.*assertion.*failed', re.I), "GDM assertion failure"),
    ("display_server", re.compile(r'gnome-shell.*assertion.*failed', re.I), "GNOME Shell assertion failure"),
    ("display_server", re.compile(r'Unable to register client', re.I), "GNOME session registration failure"),

    ("application_error", re.compile(r'GLib-\w+\s*\*\*', re.I), "GLib critical error"),
    ("application_error", re.compile(r'assertion\s+.*failed', re.I), "Assertion failure"),
    ("application_error", re.compile(r'\bError\b.*failed', re.I), "Application error"),

    ("network_issue", re.compile(r'(?:timed?\s*out|timeout)', re.I), "Network/service timeout"),
    ("network_issue", re.compile(r'(?:unreachable|refused|reset)', re.I), "Network unreachable/refused"),
    ("network_issue", re.compile(r'carrier (?:error|lost)', re.I), "Network carrier issue"),

    ("security", re.compile(r'Failed password', re.I), "SSH failed password"),
    ("security", re.compile(r'authentication failure', re.I), "Authentication failure"),
    ("security", re.compile(r'invalid user', re.I), "Invalid user login attempt"),
    ("security", re.compile(r'(?:permission|access) denied', re.I), "Permission/access denied"),
    ("security", re.compile(r'sudo:.*NOT in sudoers', re.I), "Unauthorized sudo attempt"),

    ("hardware", re.compile(r'i915.*WARN', re.I), "Intel GPU driver warning"),
    ("hardware", re.compile(r'timeout waiting for PHY', re.I), "PHY ready timeout"),
    ("hardware", re.compile(r'\bmce: |Machine check', re.I), "Machine Check Exception"),
    ("hardware", re.compile(r'(?:temperature (?:above|exceeds?) threshold|thermal.*(?:critical|throttl|trip point|shutdown))', re.I), "Thermal event"),

    ("livepatch", re.compile(r'livepatch.*failed', re.I), "Livepatch update failure"),
    ("livepatch", re.compile(r'POST request.*livepatch', re.I), "Livepatch API failure"),

    ("oom", re.compile(r'out of memory', re.I), "Out of memory"),
    ("oom", re.compile(r'killed process', re.I), "OOM killer invoked"),

    ("filesystem", re.compile(r'I/O error', re.I), "Disk I/O error"),
    ("filesystem", re.compile(r'ext4.*error', re.I), "ext4 filesystem error"),
    ("filesystem", re.compile(r'No space left on device', re.I), "Disk full"),
    ("security", re.compile(r'segfault at', re.I), "Process segfault"),
    ("filesystem", re.compile(r'xfs.*error', re.I), "XFS filesystem error"),
]


ERROR_SIGNALS = re.compile(
    r'(?:Failed to start|Failed with result|status=[1-9]\d*/\w+|code=(?:killed|dumped)|'
    r'segfault at|core dumped|I/O error|-fs error|Out of memory|Killed process|oom-kill|'
    r'Hardware Error|Machine check|Buffer I/O error|blk_update_request: I/O error|'
    r'start request repeated too quickly|Start request repeated too quickly)', re.I)
WARN_SIGNALS = re.compile(r'(?:Scheduled restart job|Stopped .* due to|degraded|throttl|temperature above threshold)', re.I)
NEGATED_ERROR = re.compile(r'\b(?:no|0|zero|without)\s+(?:errors?|failures?)\b|\berrors?[=:]\s*0\b|\bnot (?:fatal|an error|critical)\b', re.I)
# Report output printed to syslog by audit tools (lynis: "  - Session timeout settings/tools  [ NONE ]") is a
# checklist, not events: no anomaly detection on it.
# names of kernel features, not events: "[drm] Registered 4 planes with drm panic"
FEATURE_NAMES = re.compile(r'\bdrm panic\b', re.I)
REPORT_LINE = re.compile(r'\[ ?[A-Z][A-Z /-]*[A-Z] ?\]\s*$')


UNIT_NAME = re.compile(r'([\w@.\\-]+\.(?:service|socket|timer|mount|automount|scope|slice|path|target|swap))\b')


def _detect_severity(message: str) -> str:
    if ERROR_SIGNALS.search(message):
        return "ERROR"
    message = NEGATED_ERROR.sub(" ", message)
    message = FEATURE_NAMES.sub(" ", message)
    for pat, level in SEVERITY_KEYWORDS:
        if pat.search(message):
            return level
    m = LEVEL_MSG_EXTRACT.search(message)
    if m:
        raw = m.group(1).upper()
        return {"ERR": "ERROR", "CRIT": "FATAL", "PANIC": "FATAL", "WARNING": "WARN"}.get(raw, raw)
    if WARN_SIGNALS.search(message):
        return "WARN"
    return "INFO"


def _detect_service_category(process: str) -> str:
    proc_lower = process.lower()
    for category, keywords in SERVICE_CATEGORIES.items():
        for kw in keywords:
            if kw.lower() in proc_lower:
                return category
    return "other"


def _detect_anomaly(message: str, process: str, severity: str) -> tuple[str | None, str]:
    if REPORT_LINE.search(message):
        return None, ""
    if severity in ("FATAL",):
        return "fatal_error", f"Fatal: {message[:120]}"

    for anomaly_type, pattern, description in ANOMALY_PATTERNS:
        if pattern.search(message):
            return anomaly_type, description

    if severity == "ERROR":
        return "generic_error", f"Error from {process}: {message[:120]}"
    if severity == "WARN" and not message.startswith("level="):
        return "generic_warning", f"Warning from {process}: {message[:120]}"

    return None, ""


def _fingerprint_message(message: str) -> str:
    simplified = re.sub(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 'N.N.N.N', message)
    simplified = re.sub(r'\b0x[0-9a-fA-F]+\b', 'HEX', simplified)
    simplified = re.sub(r'\b[0-9a-fA-F]{8,}\b', 'HASH', simplified)
    simplified = re.sub(r'\b\d+\b', 'N', simplified)
    simplified = re.sub(r'\s+', ' ', simplified)
    return simplified[:200]


class SyslogParser(BaseParser):
    name = "syslog"
    description = "Linux syslog, /var/log/auth.log, messages, secure (BSD + rsyslog formats)"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._trace = None          # entry of the kernel trace block being read, or None
        self._trace_seen_body = False
        self._folded = False        # set when _parse_line folded the line into a trace block

    def _parse_line(self, line: str) -> dict | None:
        self._folded = False
        m = RFC5424_PATTERN.match(line)
        if not m:
            line = PRI_PREFIX.sub("", line)
            m = RSYSLOG_PATTERN.match(line) or BSD_PATTERN.match(line)
        if not m:
            return None
        if m.group("process") == "kernel":
            msg = (m.group("message") or "").strip()
            # continuation lines of the module list are indented: "kernel:  snd_hda_intel ..."
            indented = m.start("message") >= 2 and line[m.start("message") - 2] == " " if m.group("message") else False
            if self._fold_kernel_line(msg, indented):
                self._folded = True
                return None
        entry = self._build_entry(m)
        if entry["process"] == "kernel" and KERNEL_TRACE_START.match(entry["message"]):
            self._trace = entry
            self._trace_seen_body = False
            entry["trace_line_count"] = 1
            if not entry["anomaly_type"]:
                entry["anomaly_type"] = "kernel_trace_block"
        return entry

    def _fold_kernel_line(self, msg: str, indented: bool) -> bool:
        """Fold a kernel line into the open trace block. Returns False when it starts a new entry."""
        t = self._trace
        if t is None:
            return False
        if KERNEL_TRACE_HEADLINE.match(msg) and not self._trace_seen_body and not KERNEL_TRACE_HEADLINE.match(t["message"]):
            # "[ cut here ]" opened the block; the WARNING/BUG line says what happened: make it the entry's message
            t.setdefault("context", []).append(t["message"])
            t["message"] = msg
            t["severity"] = "ERROR" if not msg.startswith("WARNING") else "WARN"
            t["anomaly_type"], t["anomaly_detail"] = _detect_anomaly(msg, "kernel", t["severity"])
            t["anomaly_type"] = t["anomaly_type"] or "kernel_trace_block"
        elif KERNEL_TRACE_START.match(msg) and not msg.startswith("Call Trace:"):
            self._trace = None      # a new WARN/BUG: close this block, the line opens the next one
            return False
        elif KERNEL_TRACE_BODY.match(msg) or indented or not msg:
            self._trace_seen_body = True
        elif not self._trace_seen_body:
            t.setdefault("context", []).append(msg[:300])   # e.g. "i915 ...: [drm] drm_WARN_ON(...)"
        else:
            self._trace = None      # ordinary kernel message: the trace ended without an "end trace" line
            return False
        t["trace_line_count"] += 1
        if KERNEL_TRACE_END.match(msg):
            self._trace = None
        return True

    def _continue_entry(self, last: dict, line: str) -> bool:
        return self._folded

    def _build_entry(self, m: re.Match) -> dict:
        d = m.groupdict()
        if d.get("pid") in ("-", None) or not str(d.get("pid")).isdigit():
            d["pid"] = None
        message = d["message"] or ""
        process = d["process"]
        is_auth_proc = bool(AUTH_PROCESSES.match(process))
        is_auth_fail = not REPORT_LINE.search(message) and (any(p.search(message) for p in AUTH_FAIL_PATTERNS) or (
            is_auth_proc and bool(AUTH_FAIL_GENERIC.search(message)) and not AUTH_SUCCESS.search(message)))
        ok = AUTH_SUCCESS.search(message)
        ip_match = IP_EXTRACT.search(message)
        user = _extract_user(message) if (is_auth_proc or is_auth_fail) else None
        severity = _detect_severity(message)
        if is_auth_fail and severity == "INFO":
            severity = "WARN"
        category = _detect_service_category(process)

        anomaly_type, anomaly_detail = _detect_anomaly(message, process, severity)

        return {
            "timestamp": d["timestamp"],
            "hostname": d["hostname"],
            "process": process,
            "pid": int(d["pid"]) if d.get("pid") else None,
            "message": message,
            "severity": severity,
            "category": category,
            "is_auth_failure": is_auth_fail,
            "source_ip": ip_match.group(1) if ip_match else None,
            "user": user,
            "auth_success": bool(ok),
            "trace_line_count": 0,
            "anomaly_type": anomaly_type,
            "anomaly_detail": anomaly_detail,
        }

    def _findings(self, entries, hourly, error_fps, auth_failures, ip_counter, anomaly_counter):
        is_fail = lambda e: e["severity"] in ("ERROR", "FATAL")
        failures = sum(1 for e in entries if is_fail(e))
        warns = sum(1 for e in entries if e["severity"] == "WARN")
        out = cf.base_findings(len(entries), failures, warns, hourly, error_fps)

        def add(sev, cat, title, detail):
            out.append({"severity": sev, "category": cat, "title": title, "detail": detail})

        # Brute force: many failures from one source
        fail_ips = Counter(e["source_ip"] for e in auth_failures if e.get("source_ip"))
        brute = [(ip, c) for ip, c in fail_ips.most_common() if c >= 10]
        if brute:
            add("critical", "security", f"Possible brute force from {len(brute)} source IP(s)",
                "Top: " + ", ".join(f"{ip} ({c:,} failures)" for ip, c in brute[:5]) + ". Consider fail2ban / blocking.")
        if auth_failures:
            users = Counter(e["user"] for e in auth_failures if e.get("user"))
            top = ", ".join(f"{u} ({c:,})" for u, c in users.most_common(5))
            add("warning" if len(auth_failures) >= 20 else "info", "security",
                f"{len(auth_failures):,} failed logins from {len(fail_ips):,} source IP(s)",
                f"Targeted accounts: {top or 'unknown'}.")
            if users.get("root"):
                add("warning", "security", f"{users['root']:,} login attempts against root",
                    "Set PermitRootLogin no / prohibit-password in sshd_config.")
        # Successful login from an address that had failures first
        failed_from = set(fail_ips)
        hits = [e for e in entries if e.get("auth_success") and e.get("source_ip") in failed_from]
        if hits:
            e = hits[0]
            add("critical", "security", f"{len(hits):,} successful login(s) from IPs that had failed attempts",
                f"e.g. user {e.get('user') or '?'} from {e['source_ip']} at {e['timestamp']}. Verify these are legitimate.")
        # Service failures per unit
        units = Counter()
        for e in entries:
            if e.get("anomaly_type") == "service_failure":
                # the unit failed only when systemd says so ("x.service: Failed with result", "Failed to start x.service");
                # "Could not check if unit x is active" is the calling program's error
                m = UNIT_NAME.match(e["message"]) or re.match(r'Failed to start ' + UNIT_NAME.pattern, e["message"])
                units[m.group(1) if m else e["process"]] += 1
        for u, c in units.most_common(5):
            if UNIT_NAME.fullmatch(u):
                add("critical" if c >= 5 else "warning", "services", f"{u} failed {c:,} times",
                    "Check `systemctl status " + u + "` and `journalctl -u " + u + "`.")
            else:   # a program, not a systemd unit
                add("critical" if c >= 5 else "warning", "services", f"{u} reported a failure {c:,} times",
                    "Check `journalctl -t " + u + "`.")
        labels = {"kernel_warning": ("warning", "Kernel warnings (WARN_ON with stack trace)"),
                  "oom": ("critical", "Out-of-memory kills"), "filesystem": ("critical", "Filesystem / disk errors"),
                  "kernel_bug": ("critical", "Kernel BUG"), "kernel_oops": ("critical", "Kernel oops"),
                  "hardware": ("warning", "Hardware events"), "service_crash_loop": ("warning", "Service restart loop"),
                  "display_server": ("info", "Display server issues"), "network_issue": ("warning", "Network timeouts / refusals")}
        for t, (sev, label) in labels.items():
            if anomaly_counter.get(t):
                of_type = Counter(_fingerprint_message(e["message"]) for e in entries if e.get("anomaly_type") == t)
                fp, c = of_type.most_common(1)[0]
                more = f" ({len(of_type):,} distinct messages)" if len(of_type) > 1 else ""
                add(sev, "system", f"{label}: {anomaly_counter[t]:,}", f"Most common ({c:,}x){more}: {fp[:160]}")
        crit = sum(1 for e in entries if e["severity"] == "FATAL") + anomaly_counter.get("oom", 0) + anomaly_counter.get("kernel_bug", 0)
        extra = []
        if brute:
            extra.append(f"brute force from {len(brute)} IP(s)")
        if units:
            extra.append(f"{sum(units.values())} service failures")
        if hits:
            extra.append("login after failed attempts")
        return out, cf.health(failures, len(entries), crit, extra)

    def _build_report(self, total: int, parsed: int) -> dict:
        entries = self.entries
        idx = {id(e): i for i, e in enumerate(entries)}
        process_counter = Counter(e["process"] for e in entries)
        severity_counter = Counter(e["severity"] for e in entries)
        category_counter = Counter(e["category"] for e in entries)
        hostname_counter = Counter(e["hostname"] for e in entries if e.get("hostname"))
        auth_failures = [e for e in entries if e["is_auth_failure"]]
        ip_counter = Counter(e["source_ip"] for e in entries if e.get("source_ip"))
        user_counter = Counter(e["user"] for e in auth_failures if e.get("user"))

        hourly = Counter()
        hourly_severity: dict[str, Counter] = {}
        for e in entries:
            hk = self._hour_key(e["timestamp"])
            hourly[hk] += 1
            if hk not in hourly_severity:
                hourly_severity[hk] = Counter()
            hourly_severity[hk][e["severity"]] += 1

        fail_msg_counter = Counter(e["message"][:100] for e in auth_failures)

        error_fingerprints = Counter()
        for e in entries:
            if e["severity"] in ("ERROR", "FATAL", "WARN"):
                error_fingerprints[_fingerprint_message(e["message"])] += 1

        trace_entries = [e for e in entries if e.get("trace_line_count", 0) > 0]
        total_trace_lines = sum(e["trace_line_count"] for e in trace_entries)

        anomalies = [e for e in entries if e.get("anomaly_type")]
        anomaly_counter = Counter(e["anomaly_type"] for e in anomalies)
        anomaly_fingerprints = Counter()
        for e in anomalies:
            fp = _fingerprint_message(e["message"])
            anomaly_fingerprints[fp] += 1

        anomaly_hourly = Counter()
        for e in anomalies:
            anomaly_hourly[self._hour_key(e["timestamp"])] += 1

        anomaly_samples = {}
        for e in anomalies:
            atype = e["anomaly_type"]
            if atype not in anomaly_samples:
                anomaly_samples[atype] = {
                    "type": atype,
                    "detail": e.get("anomaly_detail", ""),
                    "sample_message": e["message"][:200],
                    "count": 0,
                    "_entry_idx": idx[id(e)],
                }
            anomaly_samples[atype]["count"] += 1

        hourly_rows = cf.hourly_status(entries, self._hour_key, lambda e: e["severity"] in ("ERROR", "FATAL"),
                                       lambda e: e["severity"] == "WARN" or e["is_auth_failure"])
        err_fps = Counter(cf.fingerprint(e["message"]) for e in entries if e["severity"] in ("ERROR", "FATAL"))
        findings, (health, reasons) = self._findings(entries, hourly_rows, err_fps, auth_failures, ip_counter, anomaly_counter)
        error_count = severity_counter.get("ERROR", 0) + severity_counter.get("FATAL", 0)

        return {
            "log_type": "syslog",
            "findings": cf.finalize(findings),
            "log_type_label": "Syslog / Auth Log",
            "total_lines": total,
            "parsed": parsed,
            "parse_errors": self.errors,
            "processing_ms": self.processing_ms,
            "time_range": {"start": self.start_time, "end": self.end_time},
            "_entries": self.entries,
            "_line_numbers": self._line_numbers,
            "summary": {
                "total_entries": parsed,
                "unique_processes": len(process_counter),
                "auth_failures": len(auth_failures),
                "unique_source_ips": len(ip_counter),
                "unique_users_targeted": len(user_counter),
                "auth_failure_rate": round(len(auth_failures) / parsed * 100, 2) if parsed else 0,
                "kernel_warnings": sum(1 for e in entries if e["category"] == "kernel" and e["severity"] == "WARN"),
                "kernel_trace_blocks": len(trace_entries),
                "kernel_trace_lines": total_trace_lines,
                "error_count": error_count,
                "success_count": parsed - error_count,
                "error_rate": cf.pct(error_count, parsed),
                "successful_logins": sum(1 for e in entries if e.get("auth_success")),
                "health": health,
                "warnings": reasons,
                "warn_count": severity_counter.get("WARN", 0),
                "debug_count": severity_counter.get("DEBUG", 0),
                "unique_hostnames": len(hostname_counter),
                "total_anomalies": len(anomalies),
                "anomaly_types": len(anomaly_counter),
            },
            "severity_distribution": [
                {"label": k, "value": v} for k, v in severity_counter.most_common()
            ],
            "category_distribution": [
                {"label": k, "value": v} for k, v in category_counter.most_common()
            ],
            "anomaly_summary": [
                {"type": k, "count": v, "pct": round(v / parsed * 100, 2) if parsed else 0}
                for k, v in anomaly_counter.most_common()
            ],
            "charts": {
                "process_distribution": [{"label": k, "value": v} for k, v in process_counter.most_common()],
                "hourly_timeline": [{"label": h, "value": c} for h, c in sorted(hourly.items())],
                "top_source_ips": [{"label": ip, "value": v} for ip, v in ip_counter.most_common()],
                "top_targeted_users": [{"label": u, "value": v} for u, v in user_counter.most_common()],
                "auth_fail_messages": [
                    {"label": msg[:80] + ("..." if len(msg) > 80 else ""), "value": c}
                    for msg, c in fail_msg_counter.most_common()
                ],
                "top_errors": [
                    {"label": fp[:80] + ("..." if len(fp) > 80 else ""), "value": c}
                    for fp, c in error_fingerprints.most_common(20)
                ],
                "category_distribution": [
                    {"label": k, "value": v} for k, v in category_counter.most_common()
                ],
                "severity_distribution": [
                    {"label": k, "value": v} for k, v in severity_counter.most_common()
                ],
                "anomaly_timeline": [
                    {"label": h, "value": c} for h, c in sorted(anomaly_hourly.items())
                ],
                "anomaly_types": [
                    {"label": k, "value": v} for k, v in anomaly_counter.most_common()
                ],
            },
            "tables": {
                "processes": [
                    {"process": p, "count": c, "pct": round(c / parsed * 100, 2) if parsed else 0}
                    for p, c in process_counter.most_common()
                ],
                "auth_failures_detail": [
                    {"timestamp": e["timestamp"], "source_ip": e.get("source_ip", "-"),
                     "user": e.get("user", "-"), "message": e["message"][:150], "_entry_idx": idx[id(e)]}
                    for e in auth_failures
                ],
                "top_source_ips": [
                    {"ip": ip, "count": c}
                    for ip, c in ip_counter.most_common()
                ],
                "error_samples": [
                    {"timestamp": e["timestamp"], "level": e["severity"],
                     "message": e["message"][:200], "_entry_idx": idx[id(e)]}
                    for e in entries
                    if e["severity"] in ("ERROR", "FATAL")
                ][:500],
                "anomaly_samples": list(anomaly_samples.values()),
                "hourly_status": hourly_rows,
                "peak_hours": cf.peak_hours(hourly_rows),
                "anomaly_fingerprints": [
                    {"fingerprint": fp[:120] + ("..." if len(fp) > 120 else ""), "count": c}
                    for fp, c in anomaly_fingerprints.most_common(50)
                ],
            },
        }
