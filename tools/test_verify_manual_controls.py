import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("verify_manual_controls", Path(__file__).with_name("verify-manual-controls.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
HEADERS = {"Content-Type": "application/json", "Cache-Control": "no-store"}


class VerificationTests(unittest.TestCase):
    def test_only_anonymous_fixed_routes_are_probed(self):
        with patch.object(module.probe, "send", return_value=(401, HEADERS, b'{"authenticated":false}')) as send:
            self.assertIn("anonymous requests denied", module.verify())
        self.assertEqual(send.call_args_list, [
            unittest.mock.call("/api/console/logs", body=None),
            unittest.mock.call("/api/console/budget", body=None),
            unittest.mock.call("/api/console/budget/shutdown", body=b"{}"),
            unittest.mock.call("/api/console/budget/reopen", body=b"{}"),
            unittest.mock.call("/api/console/archives", body=None),
            unittest.mock.call("/api/console/accounts/reopen", body=b"{}"),
            unittest.mock.call("/api/console/notifications/config", body=None),
            unittest.mock.call("/api/console/notifications/subscribe", body=b"{}"),
            unittest.mock.call("/api/console/notifications/unsubscribe", body=b"{}"),
        ])

    def test_successful_or_misconfigured_unauthenticated_control_response_is_never_accepted(self):
        for status, headers, body in [(200, HEADERS, b'{}'),
                                      (503, HEADERS, b'{"error":"control_not_configured"}'),
                                      (403, HEADERS, b'{}'), (404, {}, b'missing'),
                                      (401, HEADERS, b'not json')]:
            with self.subTest(status=status, body=body):
                with patch.object(module.probe, "send", return_value=(status, headers, body)):
                    with self.assertRaises(ValueError):
                        module.verify()

    def test_denied_authentication_outage_is_safe(self):
        for status, body in [(429, b'{"error":"account_locked"}'), (503, b'{"error":"auth_unavailable"}')]:
            with patch.object(module.probe, "send", return_value=(status, HEADERS, body)):
                module.verify()
