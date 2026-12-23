"""Namespace guard of integration-gre.sh. Uses a fake ip; never changes networking."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / 'integration-gre.sh'
LO = '1: lo: <LOOPBACK> mtu 65536 qdisc noop state DOWN'
FALLBACKS = ('gre0', 'gretap0', 'erspan0', 'ip6tnl0', 'ip6gre0', 'tunl0', 'sit0', 'ip_vti0', 'ip6_vti0')


class NamespaceGuard(unittest.TestCase):
    def accepted(self, *links):
        with tempfile.TemporaryDirectory() as temp:
            for name, body in (('id', 'echo 0'), ('ip', "cat <<'LINKS'\n" + '\n'.join((LO,) + links) + '\nLINKS')):
                tool = Path(temp) / name
                tool.write_text('#!/bin/bash\n' + body + '\n')
                tool.chmod(0o755)
            # Without an engine argument the script stops right after the guard.
            env = dict(os.environ, PATH=temp + ':' + os.environ['PATH'], MESHGATE_TEST_NETNS='1')
            result = subprocess.run(['bash', str(SCRIPT)], env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        return 'engine binary required' in result.stderr

    def test_down_fallbacks_are_accepted(self):
        for name in FALLBACKS:
            with self.subTest(name):
                self.assertTrue(self.accepted(f'2: {name}@NONE: <NOARP> mtu 1480 qdisc noop state DOWN'))

    def test_up_fallbacks_are_rejected(self):
        for name in FALLBACKS:
            with self.subTest(name):
                self.assertFalse(self.accepted(f'2: {name}@NONE: <NOARP,UP,LOWER_UP> mtu 1480 qdisc noqueue state UNKNOWN'))

    def test_other_interfaces_are_rejected_even_when_down(self):
        for name in ('eth0', 'veth0@if3', 'dummy0', 'ip_vti1@NONE', 'ip6_vti1@NONE', 'ip_vti00@NONE'):
            with self.subTest(name):
                self.assertFalse(self.accepted(f'2: {name}: <BROADCAST,NOARP> mtu 1500 qdisc noop state DOWN'))


if __name__ == '__main__':
    unittest.main()
