from datetime import datetime, timezone

from collectors.linux_auth_collector import make_event


def test_linux_ssh_failed_password_is_normalized(monkeypatch):
    monkeypatch.setattr("collectors.linux_auth_collector.LOG_PATH", __import__("pathlib").Path("/tmp/auth.log"))
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    event = make_event("Dec 31 11:59:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.77 port 22 ssh2", now)
    assert event is not None
    assert event["event_type"] == "authentication_failure"
    assert event["username"] == "admin"
    assert event["source_ip"] == "203.0.113.77"
    assert event["source"] == "linux"


def test_linux_ssh_success_is_normalized():
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    event = make_event("Dec 31 11:59:00 host sshd[123]: Accepted publickey for analyst from 198.51.100.20 port 22 ssh2", now)
    assert event is not None
    assert event["event_type"] == "authentication_success"
    assert event["username"] == "analyst"


def test_linux_sudo_command_is_normalized():
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    event = make_event("Dec 31 11:59:00 host sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/id", now)
    assert event is not None
    assert event["event_type"] == "privileged_command"
    assert event["username"] == "analyst"
    assert event["command_line"] == "/usr/bin/id"


def test_linux_unrelated_or_old_log_lines_are_ignored():
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    assert make_event("Dec 31 11:59:00 host systemd[1]: Started service", now) is None
    assert make_event("Dec 31 10:00:00 host sshd[123]: Failed password for root from 203.0.113.7 port 22 ssh2", now) is None
