"""Unit and integration tests for atlas-host-auditor."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from auditor import checks_docker, checks_ssh_ufw, checks_timers, checks_tls, cli
from auditor.models import AuditReport, CheckResult
from auditor.redaction import (
    REDACTED_EMAIL,
    REDACTED_HOST,
    REDACTED_IP,
    REDACTED_KEY,
    REDACTED_SECRET,
    REDACTED_USER,
    redact_data,
    redact_text,
)
from auditor.report import render_json, render_markdown


def _by_id(results: list[CheckResult]) -> dict[str, CheckResult]:
    return {item.check_id: item for item in results}


class TestRedaction(unittest.TestCase):
    def test_redacts_ips_hostnames_emails_and_home_paths(self) -> None:
        sample = (
            "Host edge-01.example.internal reachable at 198.51.100.14/24 and 2001:db8::42; "
            "owner ops@example.org path /home/alice/.ssh/config"
        )
        sanitized = redact_text(sample, extra_hostnames=("edge-01",))
        self.assertNotIn("edge-01.example.internal", sanitized)
        self.assertNotIn("198.51.100.14", sanitized)
        self.assertNotIn("2001:db8::42", sanitized)
        self.assertNotIn("ops@example.org", sanitized)
        self.assertNotIn("/home/alice/", sanitized)
        self.assertIn(REDACTED_HOST, sanitized)
        self.assertIn(f"{REDACTED_IP}/24", sanitized)
        self.assertIn(REDACTED_EMAIL, sanitized)
        self.assertIn(f"/home/{REDACTED_USER}/", sanitized)

    def test_preserves_loopback_and_wildcard(self) -> None:
        sample = "Listening on 127.0.0.1 and 0.0.0.0 and ::1"
        sanitized = redact_text(sample)
        self.assertIn("127.0.0.1", sanitized)
        self.assertIn("0.0.0.0", sanitized)
        self.assertIn("::1", sanitized)

    def test_redacts_tokens_and_private_keys_without_mutating_input(self) -> None:
        fake_token = "demo" + "_placeholder_" + "value_987654"
        pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_end = "-----END " + "RSA PRIVATE KEY-----"
        raw = {
            "host": "web-01.prod.internal",
            "api_token": fake_token,
            "authorization": f"Bearer {fake_token}",
            "note": f"token={fake_token} {pem_begin}\nbody\n{pem_end}",
            "pubkey_authentication": "yes",
        }
        sanitized = redact_data(raw, extra_hostnames=("web-01.prod.internal",))
        self.assertEqual(raw["api_token"], fake_token)
        self.assertEqual(sanitized["api_token"], REDACTED_SECRET)
        self.assertEqual(sanitized["authorization"], REDACTED_SECRET)
        self.assertEqual(sanitized["host"], REDACTED_HOST)
        self.assertEqual(sanitized["pubkey_authentication"], "yes")
        self.assertIn(REDACTED_SECRET, sanitized["note"])
        self.assertIn(REDACTED_KEY, sanitized["note"])
        self.assertNotIn(fake_token, json.dumps(sanitized))


class TestSshUfwChecks(unittest.TestCase):
    def test_hardened_ssh_and_ufw_pass(self) -> None:
        snapshot = {
            "ssh": {
                "PermitRootLogin": "no",
                "PasswordAuthentication": "no",
                "PubkeyAuthentication": "yes",
                "MaxAuthTries": 3,
                "X11Forwarding": "no",
                "PermitEmptyPasswords": "no",
                "KbdInteractiveAuthentication": "no",
            },
            "ufw": {
                "status": "active",
                "default_incoming": "deny",
                "default_outgoing": "allow",
                "rules": [
                    {"to": "22/tcp", "action": "LIMIT IN", "from": "198.51.100.10/32"},
                    {"to": "443/tcp", "action": "ALLOW IN", "from": "Anywhere"},
                ],
            },
        }
        results = _by_id(checks_ssh_ufw.run_checks(snapshot))
        for check_id, item in results.items():
            self.assertEqual(item.status, "PASS", f"Expected {check_id} to PASS: {item.summary}")

    def test_weak_ssh_and_open_db_port_fail(self) -> None:
        snapshot = {
            "ssh": {
                "PermitRootLogin": "yes",
                "PasswordAuthentication": "yes",
                "PubkeyAuthentication": "no",
                "MaxAuthTries": 10,
                "X11Forwarding": "yes",
                "PermitEmptyPasswords": "yes",
                "KbdInteractiveAuthentication": "yes",
            },
            "ufw": {
                "status": "inactive",
                "default_incoming": "allow",
                "default_outgoing": "allow",
                "rules": [
                    {"to": "5432/tcp", "action": "ALLOW IN", "from": "Anywhere"},
                ],
            },
        }
        results = _by_id(checks_ssh_ufw.run_checks(snapshot))
        self.assertEqual(results["SSH-001"].status, "FAIL")
        self.assertEqual(results["SSH-002"].status, "FAIL")
        self.assertEqual(results["SSH-003"].status, "FAIL")
        self.assertEqual(results["SSH-004"].status, "FAIL")
        self.assertEqual(results["SSH-005"].status, "WARN")
        self.assertEqual(results["SSH-006"].status, "FAIL")
        self.assertEqual(results["UFW-001"].status, "FAIL")
        self.assertEqual(results["UFW-002"].status, "FAIL")
        self.assertEqual(results["UFW-004"].status, "FAIL")

    def test_ssh_prohibit_password_and_unrestricted_ssh_warn(self) -> None:
        snapshot = {
            "ssh": {
                "PermitRootLogin": "prohibit-password",
                "PasswordAuthentication": "no",
                "PubkeyAuthentication": "yes",
                "MaxAuthTries": 5,
                "X11Forwarding": "no",
                "PermitEmptyPasswords": "no",
            },
            "ufw": {
                "status": "active",
                "default_incoming": "deny",
                "default_outgoing": "deny",
                "rules": [{"to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere"}],
            },
        }
        results = _by_id(checks_ssh_ufw.run_checks(snapshot))
        self.assertEqual(results["SSH-001"].status, "WARN")
        self.assertEqual(results["SSH-004"].status, "WARN")
        self.assertEqual(results["UFW-004"].status, "WARN")


class TestDockerChecks(unittest.TestCase):
    def test_hardened_containers_pass(self) -> None:
        data = {
            "containers": [
                {
                    "name": "proxy",
                    "security_opt": ["no-new-privileges:true"],
                    "restart_policy": "unless-stopped",
                    "readonly_rootfs": True,
                    "privileged": False,
                    "user": "1000:1000",
                    "mounts": [
                        {"source": "/etc/ssl/certs", "destination": "/certs", "rw": False},
                    ],
                }
            ]
        }
        results = _by_id(checks_docker.evaluate_docker_posture(data))
        self.assertEqual(results["DOCKER-001"].status, "PASS")
        self.assertEqual(results["DOCKER-002"].status, "PASS")
        self.assertEqual(results["DOCKER-003"].status, "PASS")
        self.assertEqual(results["DOCKER-004"].status, "PASS")

    def test_insecure_docker_container_flags_findings(self) -> None:
        data = {
            "containers": [
                {
                    "name": "agent",
                    "security_opt": [],
                    "restart_policy": "no",
                    "readonly_rootfs": False,
                    "privileged": True,
                    "user": "root",
                    "mounts": [
                        {"source": "/var/run/docker.sock", "destination": "/var/run/docker.sock", "rw": True},
                    ],
                }
            ]
        }
        results = _by_id(checks_docker.evaluate_docker_posture(data))
        self.assertEqual(results["DOCKER-001"].status, "FAIL")
        self.assertEqual(results["DOCKER-002"].status, "WARN")
        self.assertEqual(results["DOCKER-003"].status, "FAIL")
        self.assertEqual(results["DOCKER-004"].status, "FAIL")

    def test_empty_and_unavailable_docker(self) -> None:
        self.assertEqual(checks_docker.evaluate_docker_posture({"containers": []})[0].status, "PASS")
        self.assertEqual(checks_docker.evaluate_docker_posture({"_unavailable": "missing"})[0].status, "SKIP")


class TestTlsChecks(unittest.TestCase):
    def setUp(self) -> None:
        self.ref = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)

    def test_tls_expiry_protocol_and_cipher_thresholds(self) -> None:
        endpoints = [
            {
                "target": "good.example.internal:443",
                "not_after": "2027-03-01T12:00:00Z",
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
            },
            {
                "target": "warn.example.internal:443",
                "not_after": "2027-01-10T12:00:00Z",
                "protocol": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES128-CBC-SHA",
            },
            {
                "target": "bad.example.internal:8443",
                "not_after": "2026-12-26T12:00:00Z",
                "protocol": "TLSv1.0",
                "cipher": "DES-CBC3-SHA",
            },
        ]
        results = _by_id(
            checks_tls.evaluate_tls_posture(
                {"endpoints": endpoints},
                warn_days=30,
                fail_days=7,
                reference_time=self.ref,
            )
        )
        self.assertEqual(results["TLS-001-01"].status, "PASS")
        self.assertEqual(results["TLS-002-01"].status, "PASS")
        self.assertEqual(results["TLS-003-01"].status, "PASS")

        self.assertEqual(results["TLS-001-02"].status, "WARN")
        self.assertEqual(results["TLS-002-02"].status, "PASS")
        self.assertEqual(results["TLS-003-02"].status, "WARN")

        self.assertEqual(results["TLS-001-03"].status, "FAIL")
        self.assertEqual(results["TLS-002-03"].status, "FAIL")
        self.assertEqual(results["TLS-003-03"].status, "FAIL")

    def test_tls_error_entry_fails(self) -> None:
        results = checks_tls.evaluate_tls_posture(
            [{"target": "down.example.internal:443", "error": "connection refused"}],
            reference_time=self.ref,
        )
        self.assertEqual(results[0].status, "FAIL")


class TestTimerChecks(unittest.TestCase):
    def setUp(self) -> None:
        self.ref = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)

    def test_timer_fresh_stale_failed_and_empty_backup(self) -> None:
        timers = [
            {
                "unit": "fresh.timer",
                "active": True,
                "last_run": "2026-12-23T09:00:00Z",
                "last_result": "success",
                "max_age_hours": 24,
                "backup_size_bytes": 1024,
            },
            {
                "unit": "warn-stale.timer",
                "active": True,
                "last_run": "2026-12-22T06:00:00Z",
                "last_result": "success",
                "max_age_hours": 24,
                "backup_size_bytes": 0,
            },
            {
                "unit": "failed-old.timer",
                "active": False,
                "last_run": "2026-12-20T00:00:00Z",
                "last_result": "exit-code",
                "max_age_hours": 24,
            },
        ]
        results = _by_id(
            checks_timers.evaluate_timers_posture({"timers": timers}, reference_time=self.ref)
        )
        self.assertEqual(results["TIMER-001-01"].status, "PASS")
        self.assertEqual(results["TIMER-002-01"].status, "PASS")
        self.assertEqual(results["TIMER-003-01"].status, "PASS")

        self.assertEqual(results["TIMER-001-02"].status, "PASS")
        self.assertEqual(results["TIMER-002-02"].status, "WARN")
        self.assertEqual(results["TIMER-003-02"].status, "FAIL")

        self.assertEqual(results["TIMER-001-03"].status, "FAIL")
        self.assertEqual(results["TIMER-002-03"].status, "FAIL")


class TestReportAndCli(unittest.TestCase):
    def test_markdown_escapes_pipes_and_sanitizes(self) -> None:
        report = AuditReport(
            host="node-a.example.internal",
            generated_at="2026-12-23T12:00:00Z",
            mode="demo",
            redaction_applied=True,
            results=[
                CheckResult(
                    check_id="TEST-001",
                    category="misc",
                    title="Pipe | test",
                    status="WARN",
                    severity="LOW",
                    summary="Saw 198.51.100.5 | node-a.example.internal",
                    remediation="Remove 203.0.113.9 access",
                )
            ],
        )
        md = render_markdown(report, redact=True)
        self.assertIn("Pipe \\| test", md)
        self.assertNotIn("198.51.100.5", md)
        self.assertNotIn("203.0.113.9", md)
        self.assertNotIn("node-a.example.internal", md)
        self.assertIn(REDACTED_IP, md)
        self.assertIn(REDACTED_HOST, md)

    def test_demo_cli_json_and_markdown_redact_by_default(self) -> None:
        stdout_json = io.StringIO()
        with redirect_stdout(stdout_json):
            exit_code = cli.main(["--demo", "--format", "json"])
        self.assertEqual(exit_code, 0)
        raw_json = stdout_json.getvalue()
        payload = json.loads(raw_json)
        self.assertTrue(payload["redaction_applied"])
        self.assertGreater(payload["summary"]["TOTAL"], 15)
        self.assertGreater(payload["summary"]["FAIL"], 0)
        self.assertGreater(payload["summary"]["WARN"], 0)
        self.assertGreater(payload["summary"]["PASS"], 0)
        self.assertNotIn("edge-prod-01.example.internal", raw_json)
        self.assertNotIn("198.51.100.14", raw_json)
        self.assertNotIn("203.0.113.25", raw_json)
        self.assertNotIn("app.example.internal", raw_json)

        stdout_md = io.StringIO()
        with redirect_stdout(stdout_md):
            exit_md = cli.main(["--demo", "--format", "markdown"])
        self.assertEqual(exit_md, 0)
        md = stdout_md.getvalue()
        self.assertIn("# atlas-host-auditor Posture Report", md)
        self.assertIn("| ID | Category | Severity | Status | Check | Summary |", md)
        self.assertIn("## Remediation Notes", md)
        self.assertNotIn("edge-prod-01.example.internal", md)

    def test_demo_cli_fail_on_and_no_redact_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "report.md"
            with redirect_stdout(io.StringIO()):
                code = cli.main(
                    ["--demo", "--format", "both", "--fail-on", "fail", "--output", str(out_path)]
                )
            self.assertEqual(code, 1)
            text = out_path.read_text(encoding="utf-8")
            self.assertIn("```json", text)
            self.assertNotIn("edge-prod-01.example.internal", text)

        raw_out = io.StringIO()
        with redirect_stdout(raw_out):
            code_raw = cli.main(["--demo", "--format", "json", "--no-redact"])
        self.assertEqual(code_raw, 0)
        self.assertIn("edge-prod-01.example.internal", raw_out.getvalue())
        self.assertFalse(json.loads(raw_out.getvalue())["redaction_applied"])

    def test_cli_invalid_snapshot_and_checks_return_2(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = cli.main(["--snapshot", "/nonexistent/snapshot.json"])
        self.assertEqual(code, 2)

        stderr2 = io.StringIO()
        with redirect_stderr(stderr2):
            code2 = cli.main(["--demo", "--checks", "bogus"])
        self.assertEqual(code2, 2)


if __name__ == "__main__":
    unittest.main()
