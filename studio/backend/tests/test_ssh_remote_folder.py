# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Unit tests for core.ssh_remote validation, ~/.ssh/config discovery, and formatting."""

import unittest
from pathlib import Path
import tempfile
import sys
import os

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import ssh_remote


class SshRemoteValidationTests(unittest.TestCase):
    def test_validate_key_path_config(self):
        cfg = ssh_remote.validate_ssh_config(
            {
                "host": "10.0.0.12",
                "port": 2222,
                "username": "ubuntu",
                "remotePath": "/home/ubuntu/work",
                "authMethod": "key_path",
                "keyPath": "~/.ssh/id_ed25519",
            }
        )
        self.assertEqual(cfg["host"], "10.0.0.12")
        self.assertEqual(cfg["port"], 2222)
        self.assertEqual(cfg["username"], "ubuntu")
        self.assertEqual(cfg["remotePath"], "/home/ubuntu/work")
        self.assertEqual(cfg["authMethod"], "key_path")
        self.assertEqual(cfg["keyPath"], "~/.ssh/id_ed25519")
        self.assertEqual(
            ssh_remote.format_ssh_uri(cfg),
            "ssh://ubuntu@10.0.0.12:2222/home/ubuntu/work",
        )
        self.assertEqual(
            ssh_remote.format_ssh_display(cfg),
            "ubuntu@10.0.0.12:2222:/home/ubuntu/work",
        )

    def test_validate_ssh_config_alias_without_username(self):
        cfg = ssh_remote.validate_ssh_config(
            {
                "hostAlias": "gpu-box",
                "remotePath": "~/repo",
                "authMethod": "ssh_config",
            }
        )
        self.assertEqual(cfg["host"], "gpu-box")
        self.assertEqual(cfg["hostAlias"], "gpu-box")
        self.assertIsNone(cfg["username"])
        self.assertEqual(cfg["port"], 22)

    def test_rejects_option_injection_and_invalid_inputs(self):
        bad_configs = [
            {"host": "-oProxyCommand=id", "username": "u", "authMethod": "agent"},
            {"host": "example.com", "username": "-root", "authMethod": "agent"},
            {"host": "example.com", "username": "u", "port": 70000, "authMethod": "agent"},
            {
                "host": "example.com",
                "username": "u",
                "authMethod": "key_path",
                "keyPath": "-i/etc/passwd",
            },
            {"host": "example.com", "username": "u", "authMethod": "key_path"},
            {
                "host": "example.com",
                "username": "u",
                "authMethod": "agent",
                "remotePath": "relative/path",
            },
            {"host": "example.com\nfoo", "username": "u", "authMethod": "agent"},
        ]
        for bad in bad_configs:
            with self.subTest(bad = bad):
                with self.assertRaises(ssh_remote.SshConfigError):
                    ssh_remote.validate_ssh_config(bad)

    def test_validate_private_key_and_passphrase(self):
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        self.assertTrue(ssh_remote.validate_private_key(key).endswith("\n"))
        with self.assertRaises(ssh_remote.SshConfigError):
            ssh_remote.validate_private_key("not a key")
        with self.assertRaises(ssh_remote.SshConfigError):
            ssh_remote.validate_passphrase("bad\npass")
        self.assertEqual(ssh_remote.validate_passphrase("secret!"), "secret!")

    def test_discover_local_ssh_config_skips_wildcards_and_pub_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            ssh_dir = Path(tmp)
            (ssh_dir / "config").write_text(
                """
                Host *
                    ServerAliveInterval 60

                Host gpu-dev prod-gpu
                    HostName 192.168.1.50
                    User krazy
                    Port 22022
                    IdentityFile ~/.ssh/id_ed25519

                Match host internal-*
                    User matchuser

                Host -bad
                    HostName 1.2.3.4
                """,
                encoding = "utf-8",
            )
            (ssh_dir / "id_ed25519").write_text("SECRET_NEVER_READ", encoding = "utf-8")
            (ssh_dir / "id_ed25519.pub").write_text("ssh-ed25519 AAAA", encoding = "utf-8")
            (ssh_dir / "server.pem").write_text("SECRET_PEM", encoding = "utf-8")
            (ssh_dir / "known_hosts").write_text("host key", encoding = "utf-8")

            info = ssh_remote.discover_local_ssh_config(ssh_dir)
            aliases = [h["alias"] for h in info["hosts"]]
            self.assertEqual(aliases, ["gpu-dev", "prod-gpu"])
            self.assertEqual(info["hosts"][0]["host"], "192.168.1.50")
            self.assertEqual(info["hosts"][0]["username"], "krazy")
            self.assertEqual(info["hosts"][0]["port"], 22022)
            self.assertEqual(info["hosts"][0]["keyPath"], "~/.ssh/id_ed25519")

            # Returns key file paths only, never .pub or known_hosts, and never contents
            self.assertEqual(len(info["keyPaths"]), 2)
            self.assertTrue(any(p.endswith("id_ed25519") for p in info["keyPaths"]))
            self.assertTrue(any(p.endswith("server.pem") for p in info["keyPaths"]))
            self.assertFalse(any(p.endswith(".pub") for p in info["keyPaths"]))
            self.assertNotIn("SECRET_NEVER_READ", str(info))
            self.assertNotIn("SECRET_PEM", str(info))

    def test_format_exec_result(self):
        self.assertEqual(
            ssh_remote._format_exec_result("", "", 0, False, 10),
            "(no output)",
        )
        self.assertEqual(
            ssh_remote._format_exec_result("hi\n", "", 0, False, 10),
            "hi\n",
        )
        self.assertIn(
            "[exit code: 2]",
            ssh_remote._format_exec_result("", "boom", 2, False, 10),
        )
        self.assertIn(
            "timed out",
            ssh_remote._format_exec_result("", "", -1, True, 5),
        )

    def test_branch_cache_roundtrip_and_invalidate(self):
        pid = "test-proj-ssh-cache"
        ssh_remote.set_cached_remote_git_branch(pid, "feature/ssh")
        self.assertEqual(ssh_remote.cached_remote_git_branch(pid), "feature/ssh")
        ssh_remote.invalidate_branch_cache(pid)
        self.assertIsNone(ssh_remote.cached_remote_git_branch(pid))


if __name__ == "__main__":
    unittest.main()
