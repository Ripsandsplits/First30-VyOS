"""Run the real menu/getpass with a PTY and a simulated router."""
import errno
import os
from pathlib import Path
import pty
import select
import signal
import sys
import tempfile
import time
import unittest


class MenuTerminal(unittest.TestCase):
    def test_custom_default_hidden_clearable_and_not_logged(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "state")
            lib = str(Path(__file__).resolve().parents[1] / "lib")
            tests = str(Path(__file__).resolve().parent)
            program = ("import sys\n"
                       "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                       "from toolkit import App\nfrom common import Store\n"
                       "from test_toolkit import FakeNative\n"
                       "app = App(FakeNative(), Store(sys.argv[3]))\n"
                       "app.menu()\n"
                       "assert app.provided is None\n")
            pid, fd = pty.fork()
            if pid == 0:
                os.execv(sys.executable, [sys.executable, "-B", "-c", program, lib, tests, state])
            collected, pending = bytearray(), bytearray()
            def expect(text):
                target = text.encode()
                deadline = time.monotonic() + 10
                while target not in pending:
                    if time.monotonic() > deadline:
                        self.fail("Timed out waiting for " + text + ": " + collected.decode(errors="replace")[-1200:])
                    ready, _, _ = select.select([fd], [], [], 0.2)
                    if ready:
                        try: chunk = os.read(fd, 65536)
                        except OSError as error:
                            if error.errno == errno.EIO: self.fail("Menu exited before " + text)
                            raise
                        if not chunk: self.fail("Menu closed before " + text)
                        collected.extend(chunk); pending.extend(chunk)
                del pending[:pending.index(target) + len(target)]
            def send(value): os.write(fd, value.encode() + b"\n")
            password = "PTY secret only 38472!"
            finished = False
            try:
                expect("Select:"); send("14")
                expect("1) Enter default"); send("1")
                expect("Provided default password (hidden):"); send(password)
                expect("Confirm provided default (hidden):"); send(password)
                expect("Press Enter to return"); send("")
                expect("Provided default: set for this menu session")
                expect("Select:"); send("14")
                expect("1) Enter default"); send("2")
                expect("Provided default cleared.")
                expect("Press Enter to return"); send("")
                expect("Provided default: not set")
                expect("Select:"); send("0")
                ended, status = os.waitpid(pid, 0)
                finished = True
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                self.assertNotIn(password.encode(), collected)
                for path in Path(state).rglob("*"):
                    if path.is_file(): self.assertNotIn(password.encode(), path.read_bytes())
            finally:
                os.close(fd)
                if not finished:
                    try: os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
                    except ProcessLookupError: pass
                    except ChildProcessError: pass


if __name__ == "__main__": unittest.main(verbosity=2)
