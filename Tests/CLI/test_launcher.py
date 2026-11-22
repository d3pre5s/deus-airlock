import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


LAUNCHER = Path(__file__).resolve().parents[2] / "Tools/CLI/bin/claude"
PRIVACY_ENV = {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_FEEDBACK_COMMAND": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
    "CLAUDE_CODE_ENABLE_TELEMETRY": "0",
}


class ClaudePrivacy(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.launcher = self.home / "CLI/bin/claude"
        self.launcher.parent.mkdir(parents=True)
        shutil.copy2(LAUNCHER, self.launcher)
        self.env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}

    def command(self, flag, env):
        return subprocess.run([sys.executable, "-I", "-B", str(self.launcher), flag],
                              env=env, capture_output=True, text=True, timeout=10)

    def test_settings_export_without_onboarding(self):
        result = self.command("--airlock-print-privacy-settings", self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"env": PRIVACY_ENV})

    def test_check_observes_the_callers_env_without_disclosing_values(self):
        env = dict(self.env, **PRIVACY_ENV)
        self.assertEqual(self.command("--airlock-check-privacy-env", env).returncode, 0)
        del env["DISABLE_ERROR_REPORTING"]
        env["CLAUDE_CODE_ENABLE_TELEMETRY"] = "private-fixture-value"
        result = self.command("--airlock-check-privacy-env", env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("DISABLE_ERROR_REPORTING", result.stderr)
        self.assertIn("CLAUDE_CODE_ENABLE_TELEMETRY", result.stderr)
        self.assertNotIn("private-fixture-value", result.stdout + result.stderr)

    def test_vendor_receives_opt_out_before_startup_and_keeps_its_arguments(self):
        root = self.launcher.parents[1]
        (root / "client.json").write_text('{"port": 43123, "password": "fixture"}')
        conflicting = {key: "1" if value == "0" else "" for key, value in PRIVACY_ENV.items()}
        args = ["--settings", "my settings.json", "-p", "--airlock-check-privacy-env"]
        with patch.dict(os.environ, dict(self.env, **conflicting), clear=True), \
             patch.object(sys, "argv", [str(self.launcher), *args]), patch.object(os, "execve") as execute:
            runpy.run_path(str(self.launcher), run_name="__main__")
        execute.assert_called_once()
        executable, command, env = execute.call_args.args
        self.assertEqual(executable, "/usr/bin/sandbox-exec")
        self.assertEqual(command[-(len(args) + 1):], [str(self.home / ".local/bin/claude"), *args])
        self.assertEqual({key: env[key] for key in PRIVACY_ENV}, PRIVACY_ENV)
        self.assertEqual(env["AIRLOCK_CLI_ACTIVE"], "1")
        self.assertNotIn("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", env)


@unittest.skipUnless(Path("/usr/bin/sandbox-exec").exists(), "requires macOS Seatbelt")
class TerminalIsolation(unittest.TestCase):
    def test_only_configured_port_survives_exec_and_empty_environment(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket() as allowed, socket.socket() as forbidden:
            root = Path(folder).resolve()
            launcher = root / "bin/claude"
            launcher.parent.mkdir()
            shutil.copy2(LAUNCHER, launcher)
            for listener in (allowed, forbidden):
                listener.bind(("127.0.0.1", 0))
                listener.listen()
            good, bad = [s.getsockname()[1] for s in (allowed, forbidden)]
            (root / "client.json").write_text(json.dumps({"port": good, "password": "fixture"}))
            vendor = root / ".local/bin/claude"
            vendor.parent.mkdir(parents=True)
            vendor.write_text('#!/bin/sh\nexec /usr/bin/env -i /usr/bin/python3 -I "$@"\n')
            vendor.chmod(0o755)
            probe = (
                "import errno, socket, sys\n"
                "def connect(port):\n"
                "    with socket.socket() as s: return s.connect_ex(('127.0.0.1', int(port)))\n"
                "assert connect(sys.argv[1]) == 0\n"
                "assert connect(sys.argv[2]) in (errno.EACCES, errno.EPERM)\n"
            )
            subprocess.run([str(launcher), "-c", probe, str(good), str(bad)],
                           env=dict(os.environ, HOME=str(root)), check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
