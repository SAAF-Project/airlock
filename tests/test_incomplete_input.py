"""Synthetic missing-source regressions; no provider, real secrets or hook installs."""
from pathlib import Path
from unittest import mock
import subprocess
import shlex
import sys

from test_airlock import Repo, FAKE_KEY
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import airlock


class IncompleteInput(Repo):
    def test_tracked_but_missing_source_cannot_be_scored(self):
        self.write('agent.py', 'x = 1\n')
        self.git('add', '.')
        Path(self.d, 'agent.py').unlink()
        result = self.airlock('scan', self.d, '--json', str(Path(self.d, 'out.json')))
        self.assertEqual(result.returncode, 2)
        self.assertFalse(Path(self.d, 'out.json').exists())
        self.assertNotIn('grade', result.stdout)
        old = Path(self.d, 'out.json')
        old.write_text('previous evidence: do not replace with an empty result')
        self.assertEqual(self.airlock('scan', self.d, '--json', str(old)).returncode, 2)
        self.assertEqual(old.read_text(), 'previous evidence: do not replace with an empty result')

    def test_invalid_utf8_oversize_and_symlink_are_not_assessed(self):
        self.write('agent.py', 'x = 1\n')
        self.git('add', '.')
        path = Path(self.d, 'agent.py')
        for raw in (b'\xff', b'x' * 2_000_001):
            path.write_bytes(raw)
            with self.assertRaises(airlock.ScanError):
                airlock.scan_repo(self.d, log=lambda _: None)
        path.unlink()
        path.symlink_to(Path(self.d, 'missing.py'))
        with self.assertRaises(airlock.ScanError):
            airlock.scan_repo(self.d, log=lambda _: None)

    def test_unreadable_and_empty_scope_are_not_assessed(self):
        with self.assertRaises(airlock.ScanError):
            airlock.scan_repo(self.d, log=lambda _: None)
        self.write('agent.py', 'x=1\n')
        self.git('add', '.')
        with mock.patch.object(Path, 'open', side_effect=PermissionError('synthetic')):
            with self.assertRaises(airlock.ScanError):
                airlock.scan_repo(self.d, log=lambda _: None)

    def test_staged_blob_failure_refuses_commit(self):
        def failing_git(*args, **kwargs):
            if args[1:] == ('diff', '--cached', '--name-only', '-z', '--diff-filter=AM'):
                return 'agent.py\0'
            if args[1:2] == ('show',):
                raise airlock.ScanError('synthetic unavailable blob')
            return ''
        with mock.patch.object(airlock, 'git', side_effect=failing_git):
            self.assertEqual(airlock.staged(), 2)

    def test_git_decode_failure_is_not_replacement_text(self):
        with mock.patch.object(subprocess, 'run', side_effect=UnicodeDecodeError('utf8', b'\xff', 0, 1, 'synthetic')):
            with self.assertRaises(airlock.ScanError):
                airlock.git(self.d, 'show', ':agent.py', check=True)

    def test_secret_after_old_line_cutoff_is_still_detected(self):
        self.write('source.txt', ' ' * 6000 + FAKE_KEY + '\n')
        self.git('add', '.')
        result = airlock.scan_repo(self.d, log=lambda _: None)
        self.assertEqual(result['decision'], 'block')
        self.assertNotIn(FAKE_KEY, str(result))

    def test_repository_textconv_is_not_executed_by_scan_or_staged_check(self):
        converter = Path(self.d, 'converter.py')
        marker = Path(self.d, 'converter-ran')
        converter.write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').write_text("called")\nprint("converted")\n')
        self.write('.gitattributes', 'artifact.dat diff=probe\n')
        self.write('artifact.dat', 'before\n')
        self.git('config', 'diff.probe.textconv', shlex.quote(sys.executable) + ' ' + shlex.quote(str(converter)))
        self.git('add', '.gitattributes', 'artifact.dat')
        self.assertEqual(self.git('commit', '-qm', 'synthetic source').returncode, 0)
        # Prove the fixture activates a converter under ordinary Git behavior.
        self.git('log', '-p')
        self.assertTrue(marker.exists())
        marker.unlink()
        airlock.scan_repo(self.d, log=lambda _: None)
        self.assertFalse(marker.exists())
        self.write('artifact.dat', 'after\n')
        self.git('add', 'artifact.dat')
        self.assertEqual(self.airlock('staged').returncode, 0)
        self.assertFalse(marker.exists())
