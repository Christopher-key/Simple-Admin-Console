import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("verify_admin_deployment", Path(__file__).with_name("verify-admin-deployment.py"))
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
PAGE = (200, {}, b'<title>Administrator sign-in</title><span id="sign-in-status"></span>')
HEADERS = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}


class DeploymentVerificationTests(unittest.TestCase):
    def test_deployed_but_unconfigured_is_distinct_from_ready(self):
        cases = [
            (401, {"authenticated": False}, "ready for sign-in"),
            (503, {"error": "auth_unavailable"}, "setup or storage configuration is still required"),
            (429, {"error": "account_locked"}, "temporarily rate-limited"),
        ]
        for status, body, expected in cases:
            with patch.object(verify, "get", side_effect=[PAGE, (status, HEADERS, json.dumps(body).encode())]):
                self.assertIn(expected, verify.verify())

    def test_diagnostics_include_status_without_response_contents(self):
        with patch.object(verify, "get", side_effect=[PAGE, (404, {"Content-Type": "text/html"}, b'private-provider-details')]):
            with self.assertRaises(ValueError) as error:
                verify.verify()
        self.assertIn("HTTP 404", str(error.exception))
        self.assertNotIn("private-provider-details", str(error.exception))

    def test_anonymous_authenticated_response_never_passes(self):
        with patch.object(verify, "get", side_effect=[PAGE, (200, HEADERS, b'{"authenticated":true}')]):
            with self.assertRaises(ValueError):
                verify.verify()

    def test_missing_no_store_and_unexpected_data_fail(self):
        cases = [
            (401, {"Content-Type": "application/json"}, b'{"authenticated":false}'),
            (401, HEADERS, b'{"authenticated":false,"unexpected":"synthetic"}'),
            (503, HEADERS, b'not-json'),
        ]
        for response in cases:
            with patch.object(verify, "get", side_effect=[PAGE, response]):
                with self.assertRaises(ValueError):
                    verify.verify()


if __name__ == "__main__":
    unittest.main()
