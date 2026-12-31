"""Synthetic checks only. Real evidence comes from the isolated appliance."""

import unittest
from unittest.mock import patch

import audit


class TestAudit(unittest.TestCase):
    @patch("audit.subprocess.run")
    def test_inventory_is_atomic_counts_only(self, run):
        result = run.return_value
        result.returncode = 0
        result.stdout = b"0\n" * len(audit.COUNTS)
        self.assertEqual(audit.inventory(), dict.fromkeys(audit.COUNTS, 0))
        sql = run.call_args[1]["input"].decode().splitlines()
        self.assertIn("READ ONLY", sql[0])
        self.assertTrue(all(q.startswith("SELECT COUNT(*) FROM ") for q in sql[1:-1]))
        self.assertEqual(sql[-1], "ROLLBACK;")
        for output in (b"", b"0\n", b"private\n" * len(audit.COUNTS)):
            result.stdout = output
            with self.assertRaises(SystemExit):
                audit.inventory()
        result.stdout = b"0\n" * len(audit.COUNTS)
        result.returncode = 1
        with self.assertRaises(SystemExit):
            audit.inventory()

    @patch("audit.http.client.HTTPConnection")
    def test_local_only_redacted(self, connection):
        conn = connection.return_value
        response = conn.getresponse.return_value
        for status, body, safe in [
            (200, b'{"version":"1.2.3","session":"private"}', {"version": "1.2.3"}),
            (200, b'{"version":"private"}', {}),
            (401, b'{"error":{"code":"ID.1002","details":"private"}}', {"error": "ID.1002"}),
            (500, b"private", {}),
            (302, b'{"version":"1.2.3"}', {}),
        ]:
            response.status = status
            response.read.return_value = body
            self.assertEqual(audit.probe("GET", "accounts"), dict(safe, http=status))
        connection.assert_called_with("127.0.0.1", 8080, timeout=10)
        conn.request.assert_called_with("GET", "/zstack/v1/accounts", None,
                                        {"Content-Type": "application/json"})
        conn.request.side_effect = OSError("private")
        self.assertEqual(audit.probe("GET", "accounts"), {"http": None})
