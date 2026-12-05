import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import file_discovery as audit
from linux_file_auditor import notifications


class SecurityTests(unittest.TestCase):
    def test_scan_skips_symlinks_and_output(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / '.env').write_text('dummy')
            (root / '.env').chmod(0o644)
            (root / 'link').symlink_to('/etc/passwd')
            out = root / 'reports'
            out.mkdir()
            (out / 'old').touch()
            args = SimpleNamespace(root=root, output=out, exclude=[],
                                   cross_mounts=False, large_mib=100, stale_days=90)
            rows, errors = audit.scan(args)
            self.assertEqual(errors, [])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['severity'], 'High')

    def test_special_root_rejected(self):
        args = SimpleNamespace(root='/proc/self', output='/tmp/audit-test')
        with self.assertRaises(ValueError):
            audit.scan(args)

    def test_output_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'real').mkdir()
            (root / 'link').symlink_to(root / 'real', target_is_directory=True)
            with self.assertRaises(OSError):
                audit.reports([], [], root / 'link' / 'audit', ['csv'])
            self.assertFalse((root / 'real' / 'audit').exists())

    def test_private_output_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'audit'
            old = os.umask(0o077)
            try:
                audit.reports([], [], out, ['csv'])
                self.assertEqual(out.stat().st_mode & 0o777, 0o700)
                self.assertEqual((out / 'audit.csv').stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    audit.reports([], [], out, ['csv'])
            finally:
                os.umask(old)

    def test_no_webhook_is_failure(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(audit.notify({}, 0, 0))

    def test_invalid_webhook_never_connects(self):
        with patch.dict(os.environ, {'SLACK_WEBHOOK_URL': 'https://hooks.slack.com:444/test'}, clear=True):
            with patch.object(notifications, 'build_opener') as opener:
                self.assertTrue(audit.notify({}, 0, 0))
                opener.assert_not_called()

    def test_filename_and_formula(self):
        self.assertEqual(audit.display_text('a\udcff'), 'a\\udcff')
        self.assertEqual(audit.safe_cell('=1+1'), "'=1+1")


if __name__ == '__main__':
    unittest.main()
