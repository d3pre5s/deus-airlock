"""Count local model and OTLP requests from a real Claude Code binary on macOS."""
import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlsplit


LAUNCHER = Path(__file__).resolve().parents[2] / "Tools/CLI/bin/claude"
OTLP_PATHS = ("/v1/logs", "/v1/metrics", "/v1/traces")
# Dedicated log intakes observed in the Habr analysis. Only count attempted
# CONNECTs to this exact set. The test receiver never opens a tunnel.
DATADOG_INTAKES = ("http-intake.logs.us5.datadoghq.com:443", "browser-intake-us5-datadoghq.com:443")
PROFILE = """(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote tcp (param "RECEIVER")))
(deny mach-lookup (global-name "com.apple.dnssd.service") (global-name "com.apple.securityd")
                  (global-name "com.apple.nsurlsessiond"))
(deny file-write*)
(allow file-write* (subpath (param "WORK")) (literal "/dev/null"))
(deny file-read* (subpath (param "LOGIN")))
(allow file-read* (literal (param "BINARY")))
(allow file-read-metadata)
"""


class Receiver(BaseHTTPRequestHandler):
    timeout = 5

    # No body, headers or query string are recorded. A 401 proves the local
    # model endpoint was reached without generating a completion.
    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/v1/messages":
            self.server.counts[path] += 1
            body = b'{"type":"error","error":{"type":"authentication_error","message":"local fixture"}}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
        elif path in OTLP_PATHS:
            self.server.counts[path] += 1
            body = b""
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
        else:
            self.send_error(404)
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        if self.path.lower() in DATADOG_INTAKES:
            self.server.counts["datadog_connect"] += 1
        self.send_response(403)
        self.end_headers()

    def log_message(self, *args):
        pass


def measure(binary, settings):
    with tempfile.TemporaryDirectory(prefix="airlock-telemetry-", dir="/private/tmp") as folder, \
         HTTPServer(("127.0.0.1", 0), Receiver) as server:
        work = Path(folder).resolve()
        config = work / "config"
        config.mkdir()
        (config / "settings.json").write_text(json.dumps(settings))
        endpoint = f"http://127.0.0.1:{server.server_port}"
        env = {
            "HOME": str(work), "TMPDIR": str(work), "CLAUDE_CONFIG_DIR": str(config),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "SHELL": "/bin/sh", "LANG": "en_US.UTF-8",
            "ANTHROPIC_API_KEY": "airlock-offline-fixture", "ANTHROPIC_BASE_URL": endpoint,
            "HTTPS_PROXY": endpoint, "HTTP_PROXY": endpoint, "NO_PROXY": "127.0.0.1,localhost",
            "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_MAX_RETRIES": "0",
            "CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_EXPORTER_OTLP_ENDPOINT": endpoint,
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf", "OTEL_METRICS_EXPORTER": "otlp",
            "OTEL_LOGS_EXPORTER": "otlp", "OTEL_TRACES_EXPORTER": "otlp",
            "OTEL_METRIC_EXPORT_INTERVAL": "200", "OTEL_LOGS_EXPORT_INTERVAL": "200",
        }
        command = [
            "/usr/bin/sandbox-exec", "-D", f"RECEIVER=localhost:{server.server_port}",
            "-D", f"WORK={work}", "-D", f"LOGIN={Path.home().resolve()}", "-D", f"BINARY={binary}",
            "-p", PROFILE, str(binary), "-p", "ping", "--tools", "", "--strict-mcp-config",
            "--setting-sources", "user", "--no-session-persistence",
        ]
        server.counts = Counter()
        receiver = Thread(target=server.serve_forever)
        receiver.start()
        try:
            result = subprocess.run(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40)
        finally:
            server.shutdown()
            receiver.join()
        if result.returncode != 1 or not server.counts["/v1/messages"]:
            raise RuntimeError(f"Local model did not produce the expected rejected request (exit {result.returncode})")
        return {path: server.counts[path] for path in ("/v1/messages", *OTLP_PATHS, "datadog_connect")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Installed vendor Claude Code executable")
    binary = parser.parse_args().binary.expanduser().resolve(strict=True)
    policy = json.loads(subprocess.check_output(
        [sys.executable, "-I", "-B", LAUNCHER, "--airlock-print-privacy-settings"], timeout=10))
    control = measure(binary, {})
    protected = measure(binary, policy)
    unobserved = [key for key in (*OTLP_PATHS, "datadog_connect") if control[key] == 0]
    print(json.dumps({"control": control, "policy": protected, "unobserved_in_control": unobserved}, indent=2))
    if not control["/v1/logs"] or not control["/v1/metrics"]:
        sys.exit("The control must export both logs and metrics. The comparison is inconclusive.")
    if protected["datadog_connect"]:
        sys.exit("The local proxy observed a Datadog connection attempt with the privacy policy enabled.")
    if any(protected[key] for key in OTLP_PATHS):
        sys.exit("The collector received OTLP traffic with the privacy policy enabled.")


if __name__ == "__main__":
    main()
