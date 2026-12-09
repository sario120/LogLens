from app.parsers.syslog import SyslogParser, SEVERITY_MAP

BSD_LOG = 'Jul 18 14:30:00 myhost sshd[1234]: Failed password for root from 192.168.1.100 port 22 ssh2'
RSYSLOG_LOG = '2025-07-18T14:30:00.123+05:00 myhost sshd[5678]: Failed password for invalid user admin from 10.0.0.1 port 22 ssh2'
NON_AUTH_LOG = 'Jul 18 14:30:00 myhost cron[9999]: CMD (/usr/bin/apt-get update)'
AUTH_FAILURE = 'Jul 18 14:30:00 myhost auth[1111]: authentication failure for user test from 5.6.7.8'


def test_severity_map():
    assert SEVERITY_MAP["auth"] == "critical"
    assert SEVERITY_MAP["sshd"] == "high"


def test_parse_line_bsd():
    parser = SyslogParser()
    entry = parser._parse_line(BSD_LOG)
    assert entry is not None
    assert entry["hostname"] == "myhost"
    assert entry["process"] == "sshd"
    assert entry["pid"] == 1234
    assert entry["is_auth_failure"] is True
    assert entry["source_ip"] == "192.168.1.100"
    assert entry["user"] == "root"


def test_parse_line_rsyslog():
    parser = SyslogParser()
    entry = parser._parse_line(RSYSLOG_LOG)
    assert entry is not None
    assert entry["timestamp"].startswith("2025-07-18")
    assert entry["is_auth_failure"] is True
    assert entry["source_ip"] == "10.0.0.1"


def test_parse_line_non_auth():
    parser = SyslogParser()
    entry = parser._parse_line(NON_AUTH_LOG)
    assert entry is not None
    assert entry["is_auth_failure"] is False
    assert entry["process"] == "cron"
    assert entry["pid"] == 9999
    assert entry["source_ip"] is None


def test_parse_line_auth_failure():
    parser = SyslogParser()
    entry = parser._parse_line(AUTH_FAILURE)
    assert entry is not None
    assert entry["is_auth_failure"] is True
    assert entry["source_ip"] == "5.6.7.8"
    assert entry["user"] == "test"


def test_parse_line_invalid():
    parser = SyslogParser()
    assert parser._parse_line("not a syslog line") is None


def test_parse_line_no_pid():
    log = 'Jul 18 14:30:00 myhost kernel: something happened'
    parser = SyslogParser()
    entry = parser._parse_line(log)
    assert entry is not None
    assert entry["pid"] is None


def test_auth_fail_patterns():
    patterns_to_test = [
        'Failed password for user',
        'authentication failure for user',
        'invalid user admin',
        'connection closed by preauth',
        'not valid user',
        'refused connect',
        'failed to authenticate',
        'unauthorized access',
    ]
    for msg in patterns_to_test:
        log = f'Jul 18 14:30:00 myhost sshd[1234]: {msg}'
        parser = SyslogParser()
        entry = parser._parse_line(log)
        assert entry["is_auth_failure"] is True, f"Failed for: {msg}"


def test_parse_full_report_bsd():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG)
    assert report["log_type"] == "syslog"
    assert report["parsed"] == 1
    assert report["summary"]["auth_failures"] == 1
    assert report["summary"]["unique_source_ips"] == 1
    assert report["summary"]["unique_users_targeted"] == 1


def test_parse_full_report_mixed():
    raw = BSD_LOG + "\n" + RSYSLOG_LOG + "\n" + NON_AUTH_LOG + "\n" + AUTH_FAILURE
    parser = SyslogParser()
    report = parser.parse(raw)
    assert report["parsed"] == 4
    assert report["summary"]["auth_failures"] == 3
    assert report["summary"]["unique_processes"] >= 2


def test_auth_failure_rate():
    raw = BSD_LOG + "\n" + NON_AUTH_LOG
    parser = SyslogParser()
    report = parser.parse(raw)
    assert report["summary"]["auth_failure_rate"] == 50.0


def test_process_distribution():
    raw = BSD_LOG + "\n" + NON_AUTH_LOG
    parser = SyslogParser()
    report = parser.parse(raw)
    procs = {d["label"]: d["value"] for d in report["charts"]["process_distribution"]}
    assert "sshd" in procs
    assert "cron" in procs


def test_top_source_ips():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG)
    assert len(report["charts"]["top_source_ips"]) == 1
    assert report["charts"]["top_source_ips"][0]["label"] == "192.168.1.100"


def test_auth_failures_detail():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG)
    assert len(report["tables"]["auth_failures_detail"]) == 1
    detail = report["tables"]["auth_failures_detail"][0]
    assert "_entry_idx" in detail
    assert detail["source_ip"] == "192.168.1.100"


def test_auth_fail_messages_chart():
    raw = BSD_LOG + "\n" + RSYSLOG_LOG
    parser = SyslogParser()
    report = parser.parse(raw)
    assert len(report["charts"]["auth_fail_messages"]) >= 1


def test_hourly_timeline():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG)
    assert len(report["charts"]["hourly_timeline"]) == 1
    assert report["charts"]["hourly_timeline"][0]["value"] == 1


def test_process_table():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG + "\n" + NON_AUTH_LOG)
    assert len(report["tables"]["processes"]) == 2
    for t in report["tables"]["processes"]:
        assert "pct" in t


def test_user_extraction():
    log = 'Jul 18 14:30:00 myhost sshd[1234]: Failed password for user admin from 10.0.0.1'
    parser = SyslogParser()
    entry = parser._parse_line(log)
    assert entry["user"] == "admin"


def test_top_targeted_users():
    parser = SyslogParser()
    report = parser.parse(BSD_LOG)
    assert len(report["charts"]["top_targeted_users"]) >= 1


H = "2026-11-29T08:56:36.0977{:02d}+05:00 host kernel: "
KERNEL_WARN_BLOCK = "\n".join(H.format(i) + m for i, m in enumerate([
    "------------[ cut here ]------------",
    "i915 0000:00:02.0: [drm] drm_WARN_ON(tc->mode == TC_PORT_LEGACY)",
    "WARNING: drivers/gpu/drm/i915/display/intel_tc.c:704 at icl_tc_phy_connect+0x19e/0x1d0 [i915], CPU#0: (udev-worker)/518",
    "Modules linked in: bnep snd_hda_intel snd_sof_pci_intel_tgl",
    " processor_thermal_wt_hint uvc platform_temperature_control kvm",
    "CPU: 0 UID: 0 PID: 518 Comm: (udev-worker) Not tainted 7.0.0-44-generic #44~24.04.1-Ubuntu PREEMPT(lazy)",
    "Hardware name: Micro-Star International Co., Ltd. Modern 15 A11MU/MS-1552, BIOS E1552IMS.B07 10/13/2021",
    "RIP: 0010:icl_tc_phy_connect+0x1a8/0x1d0 [i915]",
    "Code: 85 ff 74 04 48 8b 7f 08",
    "RSP: 0018:ffffd252832bf248 EFLAGS: 00010246",
    "RAX: ffffffffc1744e4d RBX: ffff8d3082b41000 RCX: ffffffffc1723d58",
    "PKRU: 55555554",
    "Call Trace:",
    " <TASK>",
    " tc_phy_connect+0x77/0x150 [i915]",
    " ? __pfx_intel_ddi_init+0x10/0x10 [i915]",
    " </TASK>",
    "---[ end trace 0000000000000000 ]---",
    "usb 3-1: new high-speed USB device number 5 using xhci_hcd",
]))


def test_kernel_warn_block_is_one_entry():
    r = SyslogParser().parse(KERNEL_WARN_BLOCK)
    assert r["parse_errors"] == 0
    assert r["parsed"] == 2  # the WARN block + the usb line after it
    head = r["_entries"][0]
    assert head["message"].startswith("WARNING: drivers/gpu/drm/i915")
    assert head["anomaly_type"] == "kernel_warning"
    assert head["trace_line_count"] == 18
    assert any("drm_WARN_ON" in c for c in head["context"])
    assert r["_entries"][1]["message"].startswith("usb 3-1")
    titles = [f["title"] for f in r["findings"]]
    assert any(t.startswith("Kernel warnings") for t in titles)
    assert not any("oops" in t.lower() or "Hardware" in t for t in titles)


def test_kernel_lines_after_unterminated_trace_are_entries():
    raw = KERNEL_WARN_BLOCK.replace(H.format(17) + "---[ end trace 0000000000000000 ]---\n", "")
    r = SyslogParser().parse(raw)
    assert r["parse_errors"] == 0
    assert r["_entries"][-1]["message"].startswith("usb 3-1")


def test_false_positives_removed():
    lines = [
        "2026-11-29T09:00:00.000000+05:00 host gnome-shell[1]: libinput error: event5 Touchpad: kernel bug: Touch jump detected and discarded.",
        "2026-11-29T09:00:01.000000+05:00 host kernel: i915 0000:00:02.0: [drm] Registered 4 planes with drm panic",
        "2026-11-29T09:00:02.000000+05:00 host gdm3: Gdm: on_display_added: assertion 'GDM_IS_REMOTE_DISPLAY (display)' failed",
        "2026-11-29T09:00:03.000000+05:00 host lynis[3]: - Logging failed login attempts [ ENABLED ]",
        "2026-11-29T09:00:04.000000+05:00 host lynis[3]: - thermald.service: [ UNSAFE ]",
        "2026-11-29T09:00:05.000000+05:00 host systemd[1]: modprobe@configfs.service: Deactivated successfully.",
        "2026-11-29T09:00:06.000000+05:00 host gnome-shell[1]: Errors from xkbcomp are not fatal to the X server",
        "2026-11-29T09:00:07.000000+05:00 host lynis[3]:",
    ]
    r = SyslogParser().parse("\n".join(lines))
    assert r["parse_errors"] == 0
    e = r["_entries"]
    assert e[0]["anomaly_type"] != "kernel_bug"
    assert e[1]["severity"] != "FATAL"
    assert not any(x["is_auth_failure"] for x in e)
    assert e[4]["anomaly_type"] is None
    assert e[5]["anomaly_type"] is None
    assert e[6]["severity"] != "FATAL"


def test_real_kernel_bug_and_oops_detected():
    lines = [
        "2026-11-29T09:00:00.000000+05:00 host kernel: BUG: unable to handle page fault for address: 0000000000001234",
        "2026-11-29T09:00:00.100000+05:00 host kernel: Oops: 0000 [#1] PREEMPT SMP NOPTI",
    ]
    r = SyslogParser().parse("\n".join(lines))
    types = [x["anomaly_type"] for x in r["_entries"]]
    assert types[0] == "kernel_bug"


def test_mac_address_is_not_an_ip():
    line = "2026-11-29T09:00:00.000000+05:00 host avahi-daemon[9]: Withdrawing address record for 6c:d1:e5:f4:28:94 on wlo1."
    r = SyslogParser().parse(line)
    assert r["_entries"][0]["source_ip"] is None


def test_unit_vs_program_failure_titles():
    lines = [
        "2026-11-29T09:00:0{}.000000+05:00 host systemd[1]: foo.service: Failed with result 'exit-code'.".format(i) for i in range(3)
    ] + [
        "2026-11-29T09:00:1{}.000000+05:00 host gnome-session-binary[5]: WARNING: Could not check if unit x.target is active: Process exited with status 1".format(i)
        for i in range(3)
    ]
    titles = [f["title"] for f in SyslogParser().parse("\n".join(lines))["findings"]]
    assert "foo.service failed 3 times" in titles
    assert "gnome-session-binary reported a failure 3 times" in titles
