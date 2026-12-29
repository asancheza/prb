import fcntl
import json
import os
import pty
import select
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import unittest
from pathlib import Path


BINARY = Path(__file__).resolve().parents[1] / "target/release/prb"


@unittest.skipUnless(BINARY.is_file(), "Build the release binary to exercise the real TUI")
class TuiTests(unittest.TestCase):
    def test_cancel_preserves_json_stdout_and_restores_terminal(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 28, 120, 0, 0))
        errors = []

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        def fixture():
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    while connection.recv(1024):
                        pass
            except OSError as error:
                errors.append(str(error))

        supervisor = """
import os, subprocess, sys, termios
before = termios.tcgetattr(0)
code = subprocess.call(sys.argv[1:])
assert termios.tcgetattr(0) == before, "Terminal settings were not restored"
os.write(2, b"PRB_TERMINAL_RESTORED")
sys.exit(code)
"""
        process = subprocess.Popen(
            [sys.executable, "-c", supervisor, str(BINARY), "scan", "127.0.0.1", "--authorized", "--ports", str(port),
             "--services", "--service-timeout-ms", "10000", "--tui", "--format", "json"],
            stdin=slave, stderr=slave, stdout=subprocess.PIPE,
            preexec_fn=controlling_terminal,
        )
        thread = threading.Thread(target=fixture, daemon=True)
        thread.start()
        try:
            screen = b""
            deadline = time.monotonic() + 5
            while b"unverified" not in screen and time.monotonic() < deadline:
                if select.select([master], [], [], 0.1)[0]:
                    screen += os.read(master, 65536)
                if process.poll() is not None:
                    break
            self.assertIn(b"unverified", screen)
            os.write(master, b"q")
            deadline = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < deadline:
                if select.select([master], [], [], 0.05)[0]:
                    screen += os.read(master, 65536)
            while select.select([master], [], [], 0)[0]:
                chunk = os.read(master, 65536)
                if not chunk:
                    break
                screen += chunk
            output, _ = process.communicate(timeout=1)
            report = json.loads(output)
            self.assertEqual(process.returncode, 130)
            self.assertEqual(report["summary"]["status"], "interrupted")
            self.assertIn(b"PRB_TERMINAL_RESTORED", screen)
            thread.join(timeout=5)
            self.assertFalse(errors, errors)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process.stdout:
                process.stdout.close()
            listener.close()
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
