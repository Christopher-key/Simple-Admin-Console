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
    def setUp(self):
        self.post_mock = patch.object(verify, "post", return_value=(200, HEADERS, b'{"authenticated":false}'))
        self.post_mock.start()
        self.addCleanup(self.post_mock.stop)

    def test_deployed_but_unconfigured_is_distinct_from_ready(self):
        cases = [
            (401, {"authenticated": False}, "ready for sign-in"),
            (503, {"error": "auth_unavailable"}, "setup or storage configuration is still required"),
            (503, {"error": "auth_not_configured"}, "Private Azure Shell account setup is still required"),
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

    def test_anonymous_post_rejection_cannot_pass_as_ready(self):
        with patch.object(verify, "get", side_effect=[PAGE, (401, HEADERS, b'{"authenticated":false}')]), patch.object(verify, "post", return_value=(400, HEADERS, b'{"error":"invalid_request"}')):
            with self.assertRaises(ValueError) as error:
                verify.verify()
        self.assertIn("POST", str(error.exception))
        self.assertIn("HTTP 400", str(error.exception))

    def test_pending_setup_post_is_accepted_only_when_session_is_unavailable(self):
        for session_status in [401, 503]:
            with patch.object(verify, "post", return_value=(503, HEADERS, b'{"error":"auth_not_configured"}')):
                if session_status == 503:
                    verify.check_anonymous_post(session_status)
                else:
                    with self.assertRaises(ValueError):
                        verify.check_anonymous_post(session_status)

    def test_post_probe_never_sends_cookies_or_credentials(self):
        class Reply:
            status = 200
            headers = HEADERS
            def __enter__(self): return self
            def __exit__(self, *_args): return None
            def read(self, _limit): return b'{"authenticated":false}'
        class Client:
            def open(self, request, timeout):
                self.request = request
                return Reply()
        client = Client()
        with patch.object(verify.urllib.request, "build_opener", return_value=client):
            verify.send('/api/console/logout', body=b'{}')
        self.assertEqual(client.request.data, b'{}')
        self.assertEqual(client.request.get_method(), 'POST')
        self.assertEqual(client.request.get_header('Origin'), verify.ORIGIN)
        self.assertIsNone(client.request.get_header('Cookie'))
        self.assertIsNone(client.request.get_header('Authorization'))


if __name__ == "__main__":
    unittest.main()
