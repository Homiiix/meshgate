"""Run the offline installer in an isolated tree with no host services."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RestoreInstaller(unittest.TestCase):
    def test_restore_hub(self):
        self.check_install('')

    def test_preserve_partial_restore(self):
        self.check_install('meshgate-agent.service')

    def test_resume_after_reload_failure(self):
        self.check_install('daemon-reload')

    def test_restore_reads_private_passphrase_file(self):
        self.check_install('', passfile=True)

    def tree(self):
        """An isolated root with a fake systemd, an offline bundle and a backup."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        d = Path(temp.name)
        for path in ['etc/systemd/system', 'usr/local/bin', 'run', 'bundle']:
            (d / path).mkdir(parents=True)
        script = (ROOT / 'install.sh').read_text()
        for prefix in ['/usr/local/', '/etc/', '/run/', '/dev/tty']:
            script = script.replace(prefix, str(d) + prefix)
        script = script.replace('${EUID:-$(id -u)}', '0')
        (d / 'dev').mkdir()
        (d / 'dev/tty').write_text('fixture only\n')
        (d / 'install.sh').write_text(script)
        for cmd, body in [('systemctl', '''echo "$*" >> "$LOG"
case $1 in
    is-enabled|is-active) exit 1 ;;
    daemon-reload) [[ $1 != "${FAIL_SERVICE:-}" ]] ;;
    restart) [[ $2 != "${FAIL_SERVICE:-}" ]] ;;
    list-unit-files)
        # Like systemd 255+: a pattern without a match exits 1.
        [[ $* != *meshgate* ]] || exit 1
        echo "ssh.service enabled enabled"
        [[ -z "${UNIT_FILE:-}" ]] || echo "$UNIT_FILE disabled enabled" ;;
esac'''), ('uname', 'echo x86_64'), ('sleep', ':'),
                          ('restorecon', ':'), ('apt-get', 'exit 1')]:
            (d / cmd).write_text('#!/bin/bash\n' + body + '\n')
            (d / cmd).chmod(0o755)
        assets = ['meshgate-linux-amd64', 'meshgate-engine-linux-amd64', 'meshgate-kernel.sh',
                  'meshgate@.service', 'meshgate-engine@.service', 'meshgate-panel.service',
                  'meshgate-agent.service', 'meshgate-hub-linux-amd64', 'meshgate-hub.service']
        sums = []
        for name in assets:
            body = '#!/bin/bash\necho "$*" >> "$LOG"\n'
            if name == 'meshgate-hub-linux-amd64':
                body += '''[[ $1 == completion || $1 == info ]] && exit 0
[[ $1 == restore && $2 == "$ARCHIVE" && $3 == -dir && $4 == "$TARGET" ]] || exit 1
read -r line; [[ "$line" == "fixture only" && -s "$2" ]] || exit 1
mkdir -m 700 "$4" && echo restored > "$4/hub.json"
'''
            elif name == 'meshgate-linux-amd64':
                body += 'echo meshgate test\n'
            (d / 'bundle' / name).write_text(body)
            sums.append(hashlib.sha256(body.encode()).hexdigest() + '  ' + name)
        sums.append(hashlib.sha256(b'arm binary').hexdigest() + '  meshgate-linux-arm64')
        (d / 'bundle/meshgate-linux-arm64').write_text('MGB1private')
        (d / 'bundle/SHA256SUMS').write_text('\n'.join(sums) + '\n')
        (d / 'bundle/other.mgb').write_text('private archive')
        (d / 'bundle/unlisted').write_text('not a release file')
        archive = d / 'bundle/hub.mgb'
        target = d / 'etc/meshgate-hub'
        log = d / 'calls'
        env = dict(PATH=str(d) + ':/usr/bin:/bin', TMPDIR=str(d), LOG=str(log),
                   ARCHIVE=str(archive), TARGET=str(target), MESHGATE_NO_MENU='1')

        def run(*extra):
            return subprocess.run(['bash', str(d / 'install.sh'), '--offline', str(d / 'bundle'),
                                   '--restore-hub', str(archive), *extra], stdin=subprocess.DEVNULL,
                                  env=env, text=True, capture_output=True, timeout=15)

        return d, env, run, archive, target, log

    def test_restore_onto_node(self):
        """A one-line move onto one of the hub's own servers adds only the hub."""
        d, env, run, archive, target, log = self.tree()
        archive.write_text('fixture')
        node_bin = d / 'usr/local/bin/meshgate'
        node_bin.write_text('#!/bin/bash\necho meshgate test\n')
        node_bin.chmod(0o755)
        (d / 'etc/meshgate').mkdir(mode=0o700)
        (d / 'etc/meshgate/node.json').write_text('{}')
        (d / 'etc/systemd/system/meshgate-node.service').write_text('[Unit]\n')
        env['UNIT_FILE'] = 'meshgate-node.service'
        secret = d / 'pass'
        secret.write_text('fixture only\n')
        secret.chmod(0o600)
        env['MESHGATE_RESTORE_PASSFILE'] = str(secret)
        (d / 'dev/tty').unlink()
        # Without the move's flag, a server with MeshGate is refused as before.
        self.assertNotEqual(run().returncode, 0)
        self.assertFalse(target.exists())
        env['MESHGATE_RESTORE_ONTO_NODE'] = '1'
        # Another MeshGate version: update the server first, nothing changes.
        node_bin.write_text('#!/bin/bash\necho meshgate older\n')
        older = run()
        self.assertNotEqual(older.returncode, 0)
        self.assertIn('another MeshGate version', older.stderr)
        self.assertFalse(target.exists())
        node_bin.write_text('#!/bin/bash\necho meshgate test\n')
        # A hub already here is refused.
        (d / 'usr/local/bin/meshgate-hub').write_text('#!/bin/bash\n')
        self.assertNotEqual(run().returncode, 0)
        (d / 'usr/local/bin/meshgate-hub').unlink()
        env['UNIT_FILE'] = 'meshgate-hub.service'
        self.assertNotEqual(run().returncode, 0)
        env['UNIT_FILE'] = 'meshgate-node.service'
        self.assertFalse(target.exists())
        before = node_bin.read_text()
        log.write_text('')
        done = run()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((target / 'hub.json').read_text(), 'restored\n')
        self.assertTrue((d / 'usr/local/bin/meshgate-hub').is_file())
        self.assertTrue((d / 'etc/systemd/system/meshgate-hub.service').is_file())
        self.assertTrue((target / 'bundle/meshgate-linux-amd64').is_file())
        # The server's own MeshGate, services and tunnels are left alone.
        self.assertEqual(node_bin.read_text(), before)
        self.assertFalse((d / 'usr/local/bin/meshgate-engine').exists())
        calls = log.read_text()
        self.assertNotRegex(calls, r'(?m)^(?:try-restart|restart|enable) ')
        self.assertNotRegex(calls, r'(?m)^.*(?:enable|start) .*meshgate-hub')

    def test_failed_restore_onto_node_never_says_uninstall(self):
        """A move onto one of the hub's servers that fails after the restore
        names only the hub copy to remove: Uninstall there would also take
        down the server's tunnels and its place in the hub."""
        d, env, run, archive, target, log = self.tree()
        archive.write_text('fixture')
        node_bin = d / 'usr/local/bin/meshgate'
        node_bin.write_text('#!/bin/bash\necho meshgate test\n')
        node_bin.chmod(0o755)
        (d / 'etc/meshgate').mkdir(mode=0o700)
        (d / 'etc/meshgate/node.json').write_text('{}')
        (d / 'etc/systemd/system/meshgate-node.service').write_text('[Unit]\n')
        env['UNIT_FILE'] = 'meshgate-node.service'
        secret = d / 'pass'
        secret.write_text('fixture only\n')
        secret.chmod(0o600)
        env.update(MESHGATE_RESTORE_PASSFILE=str(secret), MESHGATE_RESTORE_ONTO_NODE='1',
                   FAIL_SERVICE='daemon-reload')
        (d / 'dev/tty').unlink()
        failed = run()
        self.assertNotEqual(failed.returncode, 0)
        self.assertTrue((target / 'hub.json').is_file(), 'the failure must come after the restore')
        self.assertIn("MeshGate and tunnels were not touched", failed.stderr)
        self.assertIn('remove only the hub copy', failed.stderr)
        self.assertIn('rm -rf ' + str(d) + '/etc/meshgate-hub ', failed.stderr)
        self.assertNotIn('Uninstall', failed.stderr)
        self.assertNotIn('clean server', failed.stderr)
        self.assertEqual(node_bin.read_text(), '#!/bin/bash\necho meshgate test\n')

    def check_install(self, fail_service, passfile=False):
        d, env, run, archive, target, log = self.tree()
        archive.touch()
        self.assertNotEqual(run().returncode, 0)
        self.assertFalse(target.exists())
        self.assertFalse((d / 'usr/local/bin/meshgate').exists())
        archive.write_text('fixture')
        # A unit file left by an earlier MeshGate means this is not fresh.
        env['UNIT_FILE'] = 'meshgate-node.service'
        leftover = run()
        self.assertNotEqual(leftover.returncode, 0)
        self.assertIn('without MeshGate services', leftover.stderr)
        self.assertFalse(target.exists())
        del env['UNIT_FILE']
        if passfile:
            # The one-line move: no terminal, the passphrase is in a private file.
            (d / 'dev/tty').unlink()
            secret = d / 'pass'
            secret.write_text('fixture only\n')
            env['MESHGATE_RESTORE_PASSFILE'] = str(secret)
            for mode in [0o644, 0o640]:
                secret.chmod(mode)
                refused = run()
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn('chmod 600', refused.stderr)
                self.assertFalse(target.exists())
                self.assertFalse((d / 'usr/local/bin/meshgate').exists())
            secret.chmod(0o600)
            link = d / 'pass-link'
            link.symlink_to(secret)
            env['MESHGATE_RESTORE_PASSFILE'] = str(link)
            self.assertNotEqual(run().returncode, 0)
            self.assertFalse(target.exists())
            env['MESHGATE_RESTORE_PASSFILE'] = str(secret)
            done = run()
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((target / 'hub.json').read_text(), 'restored\n')
            self.assertNotRegex(log.read_text(), r'(?m)^.*(?:enable|start) .*meshgate-hub')
            return
        if fail_service:
            env['FAIL_SERVICE'] = fail_service
            failed = run()
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('preserve', failed.stderr)
            self.assertIn('software repair', failed.stderr)
            self.assertNotEqual(run().returncode, 0)
            state = (target / 'hub.json').stat()
            del env['FAIL_SERVICE']
            # Repair software only. Never rerun restore or activate a second hub.
            before = log.read_text()
            retry = subprocess.run(['bash', str(d / 'install.sh'), '--offline', str(d / 'bundle')],
                                   stdin=subprocess.DEVNULL, env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(retry.returncode, 0, retry.stderr)
            self.assertTrue((d / 'usr/local/bin/meshgate-hub').is_file())
            self.assertTrue((d / 'etc/systemd/system/meshgate-hub.service').is_file())
            self.assertTrue((d / 'etc/systemd/system/meshgate-hub.service.d/restore.conf').is_file())
            self.assertTrue((target / 'bundle/meshgate-linux-amd64').is_file())
            self.assertNotIn('restore ', log.read_text()[len(before):])
            self.assertEqual(state.st_ino, (target / 'hub.json').stat().st_ino)
            self.assertEqual((target / 'hub.json').read_text(), 'restored\n')
            self.assertNotRegex(log.read_text(), r'(?m)^.*(?:enable|start) .*meshgate-hub')
            return
        self.assertNotEqual(run('--user', 'other').returncode, 0)
        self.assertNotEqual(run('--public-cert').returncode, 0)
        for name in ['meshgate-hub', 'systemd/system/meshgate-node.service',
                     'systemd/system/multi-user.target.wants/meshgate-hub.service', 'meshgate']:
            with self.subTest(path=name):
                path = d / 'etc' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if 'wants/' in name:
                    path.symlink_to('../meshgate-hub.service')
                elif 'systemd/' in name:
                    path.touch()
                else:
                    path.mkdir()
                self.assertNotEqual(run().returncode, 0)
                path.rename(d / ('preserved-' + path.name))
                self.assertFalse(target.exists())
        env['MESHGATE_LOCAL'] = '1'
        self.assertNotEqual(run().returncode, 0)
        del env['MESHGATE_LOCAL']
        hub = d / 'bundle/meshgate-hub-linux-amd64'
        clean = hub.read_bytes()
        hub.write_bytes(clean + b'# corrupted')
        before = log.read_text()
        bad = run()
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn('checksum mismatch', bad.stderr)
        self.assertNotIn('restore ', log.read_text()[len(before):])
        self.assertFalse(target.exists())
        hub.write_bytes(clean)
        # A dependency may exist even when there is no hub unit or boot link.
        wants = d / 'etc/systemd/system/multi-user.target.d'
        wants.mkdir()
        (wants / 'stale.conf').write_text('[Unit]\nWants=meshgate-hub.service\n')
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('systemctl enable --now meshgate-hub', result.stdout)
        self.assertEqual((target / 'hub.json').read_text(), 'restored\n')
        self.assertTrue((target / 'bundle/meshgate-linux-amd64').is_file())
        with self.subTest(case='boot dependency'):
            guard = d / 'etc/systemd/system/meshgate-hub.service.d/restore.conf'
            self.assertTrue(guard.is_file())
            link = d / 'etc/systemd/system/multi-user.target.wants/meshgate-hub.service'
            self.assertIn('ConditionPathExists=' + str(link), guard.read_text())
            self.assertFalse(link.exists())
        for name in ['hub.mgb', 'other.mgb', 'unlisted', 'meshgate-linux-arm64']:
            self.assertFalse((target / 'bundle' / name).exists(), name)
        no_activation = r'(?m)^(?:.*(?:enable|start) .*meshgate-hub|join|passwd|node join)'
        self.assertNotRegex(log.read_text(), no_activation)
        self.assertNotEqual(run().returncode, 0)
        # An ordinary node update must not resurrect the disabled old hub.
        upgrade = subprocess.run(['bash', str(d / 'install.sh'), '--offline', str(d / 'bundle')],
                                 stdin=subprocess.DEVNULL, env=env, text=True, capture_output=True, timeout=15)
        self.assertEqual(upgrade.returncode, 0, upgrade.stderr)
        self.assertNotRegex(log.read_text(), no_activation)
