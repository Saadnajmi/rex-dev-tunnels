#!/usr/bin/env python3
"""Behavioral test suite for plugin/rex_dev_tunnel.py (cross-platform: macOS, Linux, Windows)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "plugin"))

import rex_dev_tunnel  # noqa: E402


BANNER_PREFIX = """Welcome to dev tunnels!
CLI version: 1.0.2115+e16833f284

By using the software, you agree to
  - the dev tunnels License Terms: https://aka.ms/devtunnels/tos
  - the Microsoft Privacy Statement: https://privacy.microsoft.com/privacystatement

Report issues on GitHub: https://aka.ms/devtunnels/issues
Use 'devtunnel --help' to see available commands or visit: https://aka.ms/devtunnels/docs

"""


class TestBannerSafeJson(unittest.TestCase):
    def test_decodes_clean_json(self) -> None:
        raw = '{"tunnel": {"tunnelId": "cool-lake-12345.usw2"}}'
        self.assertEqual(rex_dev_tunnel.decode_devtunnel_json(raw)["tunnel"]["tunnelId"], "cool-lake-12345.usw2")

    def test_decodes_banner_prefixed_json(self) -> None:
        raw = BANNER_PREFIX + '{\n  "tunnels": [\n    {"tunnelId": "abc.usw2", "hostConnections": 1}\n  ]\n}\n'
        parsed = rex_dev_tunnel.decode_devtunnel_json(raw)
        self.assertEqual(len(parsed["tunnels"]), 1)
        self.assertEqual(parsed["tunnels"][0]["tunnelId"], "abc.usw2")

    def test_decodes_banner_with_trailing_notes(self) -> None:
        raw = BANNER_PREFIX + '{"accessControlEntries": []}\nDone.\n'
        self.assertEqual(rex_dev_tunnel.decode_devtunnel_json(raw), {"accessControlEntries": []})

    def test_rejects_empty_or_non_json(self) -> None:
        with self.assertRaises(ValueError):
            rex_dev_tunnel.decode_devtunnel_json("", stderr="Unauthorized")
        with self.assertRaises(ValueError):
            rex_dev_tunnel.decode_devtunnel_json(BANNER_PREFIX + "No tunnels found.\n")


class TestDevicePolicyGate(unittest.TestCase):
    def test_older_rex_without_device_policy_is_gracefully_skipped(self) -> None:
        old_err = subprocess.CompletedProcess(
            ["rex"], 2, stdout="", stderr="Error: unknown flag: --json\n\nUsage:\n  rex server [command] [flags]\n"
        )
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=old_err):
            res = rex_dev_tunnel.check_device_policy("rex")
        self.assertFalse(res["supported"])
        self.assertTrue(res["allowed"])

    def test_exit_1_with_overlapping_unknown_command_text_still_fails_closed(self) -> None:
        spoofed = subprocess.CompletedProcess(
            ["rex"], 1, stdout="", stderr='error: unknown command "device-policy" in untrusted policy file'
        )
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=spoofed):
            with self.assertRaises(PermissionError):
                rex_dev_tunnel.check_device_policy("rex")

    def test_untrusted_device_policy_exit_1_fails_closed(self) -> None:
        bad = subprocess.CompletedProcess(["rex"], 1, stdout="", stderr="policy file permissions are unsafe")
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=bad):
            with self.assertRaises(PermissionError):
                rex_dev_tunnel.check_device_policy("rex")

    def test_missing_or_non_boolean_allow_remote_access_fails_closed(self) -> None:
        for payload in (
            {},
            {"allow_remote_access": False, "allow_tailscale": False},
            {"policy": {"allow_remote_access": False}},
            {"device_policy": {"allow_remote_access": False}},
            {"allow_remote_access": "false"},
            {"allow_remote_access": 1},
            {"allow_remote_access": None},
        ):
            proc = subprocess.CompletedProcess(["rex"], 0, stdout=json.dumps(payload), stderr="")
            with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=proc):
                with self.assertRaises(PermissionError):
                    rex_dev_tunnel.check_device_policy("rex")

    def test_missing_rex_binary_or_timeout_fails_closed_without_crashing_status(self) -> None:
        for exc in (FileNotFoundError("rex not found"), subprocess.TimeoutExpired(["rex"], 10)):
            with mock.patch.object(rex_dev_tunnel, "run_cli", side_effect=exc):
                with self.assertRaises(PermissionError):
                    rex_dev_tunnel.check_device_policy("rex")

    def test_tailscale_disabled_with_remote_access_allowed_passes(self) -> None:
        proc = subprocess.CompletedProcess(
            ["rex"], 0, stdout=json.dumps({"allow_remote_access": True, "allow_tailscale": False}), stderr=""
        )
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=proc):
            res = rex_dev_tunnel.check_device_policy("rex")
        self.assertTrue(res["supported"])
        self.assertTrue(res["allowed"])

    def test_serve_daemon_parser_requires_rex_flag(self) -> None:
        ns = rex_dev_tunnel.build_parser().parse_args([
            "_serve-daemon", "--devtunnel", "/usr/bin/devtunnel", "--rex", "/custom/rex",
            "--tunnel-id", "tid.usw2", "--port", "17397", "--transport", "unix", "--socket", "/tmp/rex.sock",
        ])
        self.assertEqual(ns.rex, "/custom/rex")


class TestFailClosedAclValidation(unittest.TestCase):
    def test_owner_only_empty_entries_passes(self) -> None:
        rex_dev_tunnel.validate_acl_payload({"accessControlEntries": []}, "tunnel")

    def test_anonymous_or_org_entry_fails_closed(self) -> None:
        with self.assertRaises(PermissionError):
            rex_dev_tunnel.validate_acl_payload(
                {"accessControlEntries": [{"type": "Anonymous", "scopes": ["connect"]}]},
                "tunnel",
            )
        with self.assertRaises(PermissionError):
            rex_dev_tunnel.validate_acl_payload(
                {"accessControlEntries": [{"type": "Organizations", "subjects": ["tenant-1"]}]},
                "port",
            )

    def test_missing_or_malformed_acl_fails_closed(self) -> None:
        for bad in ({}, {"accessControlEntries": None}, {"accessControlEntries": "owner"}, ["bad"]):
            with self.assertRaises(PermissionError):
                rex_dev_tunnel.validate_acl_payload(bad, "tunnel")

    def test_verify_owner_only_rejects_leaked_port_acl(self) -> None:
        def fake_run(argv: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
            if argv[1] == "show":
                return subprocess.CompletedProcess(
                    argv, 0, stdout='{"tunnel": {"ports": [{"portNumber": 17397}]}}', stderr=""
                )
            if "-p" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, stdout='{"accessControlEntries": [{"type": "Anonymous"}]}', stderr=""
                )
            return subprocess.CompletedProcess(
                argv, 0, stdout=BANNER_PREFIX + '{"accessControlEntries": []}', stderr=""
            )

        with mock.patch.object(rex_dev_tunnel, "run_cli", side_effect=fake_run):
            with self.assertRaises(PermissionError):
                rex_dev_tunnel.verify_owner_only("devtunnel", "tid.usw2", 17397)

    def test_validate_single_port_rejects_extra_or_malformed_ports(self) -> None:
        rex_dev_tunnel.validate_single_port({"tunnel": {"ports": [{"portNumber": 17397}]}}, 17397)
        with self.assertRaises(PermissionError):
            rex_dev_tunnel.validate_single_port(
                {"tunnel": {"ports": [{"portNumber": 17397}, {"portNumber": 8080}]}},
                17397,
            )
        with self.assertRaises(PermissionError):
            rex_dev_tunnel.validate_single_port({"not_tunnel": {}}, 17397)

    def test_saved_tunnel_replaces_old_port_when_default_port_busy(self) -> None:
        ports = [17397]

        def fake_run(argv: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
            if argv[1] == "show":
                payload = {"tunnel": {"ports": [{"portNumber": p} for p in ports]}}
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")
            if argv[1:3] == ["port", "delete"]:
                p = int(argv[argv.index("-p") + 1])
                if p in ports:
                    ports.remove(p)
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if argv[1:3] == ["port", "create"]:
                p = int(argv[argv.index("-p") + 1])
                if p not in ports:
                    ports.append(p)
                return subprocess.CompletedProcess(argv, 0, stdout="{}", stderr="")
            if argv[1:3] == ["access", "list"]:
                return subprocess.CompletedProcess(argv, 0, stdout='{"accessControlEntries": []}', stderr="")
            raise AssertionError(f"unexpected CLI call: {argv}")

        with mock.patch.object(rex_dev_tunnel, "run_cli", side_effect=fake_run):
            tid = rex_dev_tunnel._ensure_host_tunnel("devtunnel", "Work Mac", 54321, "30d", "saved-tid.usw2")
        self.assertEqual(tid, "saved-tid.usw2")
        self.assertEqual(ports, [54321])


class TestDynamicPortAndDestinationIdentity(unittest.TestCase):
    def test_parse_forwarding_line_matches_expected_remote_port(self) -> None:
        line = "SSH: Forwarding from 127.0.0.1:17398 to host port 17397."
        self.assertEqual(rex_dev_tunnel.parse_forwarding_line(line, expected_remote_port=17397), 17398)
        self.assertIsNone(rex_dev_tunnel.parse_forwarding_line(line, expected_remote_port=9999))
        self.assertEqual(rex_dev_tunnel.parse_forwarding_line(line, expected_remote_port=None), 17398)

    def test_pick_free_loopback_port_handles_eaddrinuse(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
            holder.bind(("127.0.0.1", 0))
            holder.listen(1)
            busy_port = holder.getsockname()[1]
            allocated = rex_dev_tunnel.pick_free_loopback_port(preferred=busy_port)
            self.assertNotEqual(allocated, busy_port)
            self.assertGreater(allocated, 0)

    def test_destination_mismatch_and_missing_host_id_rejected(self) -> None:
        fake_whoami = json.dumps({"host_id": "host-B-uuid", "instance_id": "inst-B", "account": "alice"})
        fake_proc = subprocess.CompletedProcess(["rex"], 0, stdout=fake_whoami, stderr="")
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=fake_proc):
            info = rex_dev_tunnel.verify_rex_destination("rex", 17397, expected_host_id=None)
            self.assertEqual(info["host_id"], "host-B-uuid")
            with self.assertRaises(RuntimeError):
                rex_dev_tunnel.verify_rex_destination("rex", 17397, expected_host_id="host-A-uuid")

        missing_proc = subprocess.CompletedProcess(["rex"], 0, stdout=json.dumps({"account": "alice"}), stderr="")
        with mock.patch.object(rex_dev_tunnel, "run_cli", return_value=missing_proc):
            with self.assertRaises(RuntimeError):
                rex_dev_tunnel.verify_rex_destination("rex", 17397, expected_host_id="host-A-uuid")


class TestBridgeAndLifecycle(unittest.TestCase):
    def test_detached_process_spawn_and_clean_teardown(self) -> None:
        pid = rex_dev_tunnel.spawn_detached([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertTrue(rex_dev_tunnel.pid_alive(pid))
        finally:
            rex_dev_tunnel.terminate_pid(pid, timeout=3.0)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and rex_dev_tunnel.pid_alive(pid):
            time.sleep(0.05)
        self.assertFalse(rex_dev_tunnel.pid_alive(pid))

    def test_bounded_log_caps_size(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "test.log"
            for i in range(1200):
                rex_dev_tunnel.append_bounded_log(log, f"line-{i} " + ("x" * 80))
            self.assertLessEqual(log.stat().st_size, rex_dev_tunnel.MAX_LOG_BYTES + 1024)

    @unittest.skipIf(rex_dev_tunnel.is_windows(), "Unix socket bridge test runs on POSIX")
    def test_local_bridge_tcp_to_unix_round_trip(self) -> None:
        td = tempfile.mkdtemp(prefix="rex-dev-tunnel-", dir="/tmp")
        self.addCleanup(shutil.rmtree, td, True)
        sock_path = os.path.join(td, "e.sock")

        unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        unix_srv.bind(sock_path)
        unix_srv.listen(1)
        self.addCleanup(unix_srv.close)

        def echo_once() -> None:
            conn, _ = unix_srv.accept()
            with conn:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    conn.sendall(chunk)

        threading.Thread(target=echo_once, daemon=True).start()

        port = rex_dev_tunnel.pick_free_loopback_port(0)
        bridge = rex_dev_tunnel.LocalBridge(port, "unix", sock_path)
        bridge.start()
        self.addCleanup(bridge.stop)

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as client:
            client.sendall(b"hello-rex-bridge")
            client.shutdown(socket.SHUT_WR)
            received = b""
            while True:
                part = client.recv(4096)
                if not part:
                    break
                received += part
        self.assertEqual(received, b"hello-rex-bridge")


if __name__ == "__main__":
    unittest.main()
