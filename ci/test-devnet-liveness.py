#!/usr/bin/env python3
"""Local SIGSTOP drill for the devnet watcher, with an accelerated poll clock."""

import argparse
import base64
import hmac
import json
import http.server
import queue
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = bytes(range(32))
EVENTS = queue.Queue()
FAILED_DELIVERY = threading.Event()
ATTEMPTS = queue.Queue()


class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, value):
        data = json.dumps(value).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except BrokenPipeError:
            pass  # A paused EL may resume after the probe's socket has closed.

    def do_GET(self):
        assert self.path == "/eth/v2/beacon/blocks/head"
        self.reply({"execution_optimistic": False, "data": {"message": {"body": {
            "execution_payload": {"block_number": "42"},
        }}}})

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/hook":
            if payload["event"] == "unhealthy" and not FAILED_DELIVERY.is_set():
                FAILED_DELIVERY.set()
                ATTEMPTS.put(payload)
                self.send_error(503)
                return
            EVENTS.put(payload)
            self.reply({})
            return
        method = payload["method"]
        if method == "eth_getBlockByNumber":
            result = {"number": "0x2a", "timestamp": hex(int(time.time()))}
        elif method == "eth_blockNumber":
            result = "0x2a"
        else:
            assert method == "engine_exchangeCapabilities" and payload["params"] == [[]]
            token = self.headers["Authorization"].removeprefix("Bearer ")
            header, claims, signature = token.split(".")
            expected = hmac.digest(KEY, f"{header}.{claims}".encode(), "sha256")
            assert base64.urlsafe_b64decode(signature + "=") == expected
            assert abs(json.loads(base64.urlsafe_b64decode(claims + "==="))["iat"] - time.time()) < 10
            # The snap-sync endpoint returns only the advertised intersection.
            result = []
        self.reply({"jsonrpc": "2.0", "id": payload["id"], "result": result})


def serve():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        print(server.server_port, flush=True)
        server.serve_forever()


def check_validator_probe(state):
    command = ["journalctl"]
    for code, output, error, expected in (
        (0, b"ERROR No synced beacon nodes", b"", True),
        (1, b"-- No entries --\n", b"", False),
    ):
        with unittest.mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess(command, code, output, error),
        ):
            assert state["validator_error"]("test.service") is expected

    with unittest.mock.patch.object(
        subprocess, "run",
        return_value=subprocess.CompletedProcess(command, 1, b"", b"Permission denied"),
    ):
        try:
            state["validator_error"]("test.service")
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("journal permission failure appeared healthy")


def drill():
    state = runpy.run_path(str(ROOT / "ops/devnet/liveness-watch.py"))
    watch = state["watch"]
    check_validator_probe(state)
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), Server,
    ) as references, subprocess.Popen(
        [sys.executable, __file__, "--el"], stdout=subprocess.PIPE, text=True,
    ) as el:
        threading.Thread(target=references.serve_forever, daemon=True).start()
        try:
            port = int(el.stdout.readline())
            local = f"http://127.0.0.1:{port}"
            remote = f"http://127.0.0.1:{references.server_port}"
            jwt_file = Path(tmp, "jwt")
            jwt_file.write_text(KEY.hex())
            webhook_file = Path(tmp, "hook")
            webhook_file.write_text(remote + "/hook")
            args = argparse.Namespace(
                instance="test", rpc=local, peer_rpc=remote, beacon=remote, engine=local,
                jwt_file=jwt_file, validator_unit="test.service", webhook_file=webhook_file,
                max_head_age=120, max_lag=4,
            )
            watch.__globals__.update(INTERVAL=0.25, TIMEOUT=0.08)
            with unittest.mock.patch.dict(watch.__globals__, validator_error=lambda _: False):
                assert state["observe"](args) == {}
                start = time.monotonic()
                el.send_signal(signal.SIGSTOP)
                threading.Thread(target=watch, args=(args,), daemon=True).start()
                first = ATTEMPTS.get(timeout=2)
                alert = EVENTS.get(timeout=2)
                assert alert == first
                elapsed = time.monotonic() - start
                assert alert["event"] == "unhealthy" and set(alert["failures"]) == {"head", "engine"}, alert
                el.send_signal(signal.SIGCONT)
                assert EVENTS.get(timeout=1.25)["event"] == "recovered"
                print(f"PASS: SIGSTOP fixture alert delivered after retry in {elapsed:.3f}s, then recovered after SIGCONT")
        finally:
            el.send_signal(signal.SIGCONT)
            el.terminate()
            references.shutdown()


if __name__ == "__main__":
    if sys.argv[1:] == ["--el"]:
        serve()
    else:
        drill()
