import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from linux_file_auditor import reporting, notifications


class ReportingTests(unittest.TestCase):
    def test_partial_failure_preserves_other_reports(self):
        original = reporting.write_format
        def writer(rows, errors, out, fmt, summary, intro):
            if fmt == 'pdf':
                (out / 'audit.pdf').write_text('partial')
                raise RuntimeError('synthetic failure')
            return original(rows, errors, out, fmt, summary, intro)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'audit'
            with patch.object(reporting, 'write_format', side_effect=writer):
                with self.assertRaises(RuntimeError):
                    reporting.reports([], [], out, ['pdf', 'csv'])
            self.assertFalse((out / 'audit.pdf').exists())
            self.assertTrue((out / 'audit.csv').exists())
            self.assertEqual(json.loads((out / 'summary.json').read_text())['reports']['csv'], 'success')

    def test_block_kit(self):
        payload = notifications.slack_payload({'High': 2}, 10, 0, 'https://reports.example.org/audit')
        self.assertEqual(payload['blocks'][-1]['elements'][0]['url'], 'https://reports.example.org/audit')
        self.assertIn('High: 2', payload['text'])

    def test_reject_unsafe_links(self):
        for url in ['http://example.org', 'https://user:pass@example.org', 'https://example.org/?token=secret']:
            with patch.dict('os.environ', {'AUDIT_REPORT_URL': url}):
                with self.assertRaises(ValueError):
                    notifications.report_link()

    def test_webhook_payload(self):
        with patch.dict('os.environ', {'SLACK_WEBHOOK_URL':'https://hooks.slack.com/services/example', 'AUDIT_REPORT_URL':'https://reports.example.org/audit'}, clear=True):
            with patch.object(notifications, 'send_webhook') as send:
                self.assertFalse(notifications.notify({'High': 1}, 2, 0))
                self.assertIn('blocks', send.call_args.args[1])
