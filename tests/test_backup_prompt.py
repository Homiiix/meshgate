"""Exercise the real hub CLI on a disposable Linux terminal."""
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import tempfile
import termios
import time
import unittest


class BackupPrompt(unittest.TestCase):
    def test_blocked_prompt(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / 'meshgate-hub'
            subprocess.run(['go', 'build', '-o', exe, './cmd/meshgate-hub'], check=True,
                           cwd=Path(__file__).resolve().parents[1])
            master, slave = pty.openpty()
            reader, writer = os.pipe()
            for fd in [master, slave, reader, writer]:
                self.addCleanup(os.close, fd)
            before = termios.tcgetattr(slave)
            os.set_blocking(writer, False)
            with self.assertRaises(BlockingIOError):
                while True:
                    os.write(writer, b'x' * 4096)
            os.set_blocking(writer, True)
            with subprocess.Popen([exe, 'backup', Path(d) / 'test.mgb', '-dir', d],
                                  stdin=slave, stdout=slave, stderr=writer) as proc:
                try:
                    deadline = time.monotonic() + 3
                    while termios.tcgetattr(slave)[3] & termios.ECHO:
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(.01)
                    proc.terminate()
                    self.assertNotEqual(proc.wait(timeout=3), 0)
                    self.assertEqual(termios.tcgetattr(slave), before)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_interrupted_prompt(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / 'meshgate-hub'
            subprocess.run(['go', 'build', '-o', exe, './cmd/meshgate-hub'], check=True,
                           cwd=Path(__file__).resolve().parents[1])
            for sig in [signal.SIGINT, signal.SIGTERM]:
                with self.subTest(sig=sig):
                    master, slave = pty.openpty()
                    self.addCleanup(os.close, master)
                    self.addCleanup(os.close, slave)
                    before = termios.tcgetattr(slave)
                    with subprocess.Popen([exe, 'backup', Path(d) / 'test.mgb', '-dir', d],
                                          stdin=slave, stdout=slave, stderr=slave) as proc:
                        try:
                            self.assertTrue(select.select([master], [], [], 5)[0])
                            self.assertIn(b'passphrase', os.read(master, 4096))
                            self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                            proc.send_signal(sig)
                            self.assertNotEqual(proc.wait(timeout=5), 0)
                            self.assertEqual(termios.tcgetattr(slave), before)
                            self.assertFalse((Path(d) / 'test.mgb').exists())
                        finally:
                            if proc.poll() is None:
                                proc.kill()
