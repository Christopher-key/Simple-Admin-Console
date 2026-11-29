import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("setup-admin-login.py")
SPEC = importlib.util.spec_from_file_location("setup_admin_login", MODULE_PATH)
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)


class PrivateSetupTests(unittest.TestCase):
    def audit_fixture(self):
        return {"startedAt": 1000, "totalFailedLogins": 1, "lastFailedAt": 1000,
                "events": [{"id": "11111111-1111-4111-8111-111111111111", "at": 1000,
                            "kind": "login_failed", "resolution": None}]}

    def test_recovery_preserves_only_safe_log_metadata_and_never_old_credentials_or_sessions(self):
        previous = setup.create_account_state("old-admin", "synthetic-old-password-only")
        previous["audit"] = self.audit_fixture()
        previous["sessions"] = [{"hash": "old-session-not-to-restore"}]
        replacement = setup.create_account_state("new-admin", "synthetic-new-password-only")
        changed = setup.reset_with_preserved_audit(previous, replacement)
        self.assertEqual(changed["audit"], previous["audit"])
        self.assertEqual(changed["account"], replacement["account"])
        self.assertEqual(changed["sessions"], [])
        self.assertEqual(changed["security"], {"failedAttempts": 0, "lockedUntil": 0})
        for disable in (False, True):
            self.assertEqual(setup.revoke_state(previous, disable=disable)["audit"], previous["audit"])
        changed["audit"]["events"].clear()
        self.assertEqual(len(previous["audit"]["events"]), 1)

    def test_invalid_log_metadata_is_not_restored_by_explicit_reset(self):
        for change in [lambda audit: audit.update(password="forbidden"),
                       lambda audit: audit.update(totalFailedLogins=True),
                       lambda audit: audit["events"][0].update(kind="unrecognized"),
                       lambda audit: audit["events"][0].update(resolution="remediated")]:
            previous = {"schemaVersion": 1, "account": {}, "audit": self.audit_fixture()}
            change(previous["audit"])
            replacement = {"schemaVersion": 1, "account": {"new": True}, "security": {}, "sessions": []}
            self.assertNotIn("audit", setup.reset_with_preserved_audit(previous, replacement))
            with self.assertRaises(setup.SetupError):
                setup.revoke_state(previous)

    def test_plan_never_calls_azure_or_prompts(self):
        output = io.StringIO()
        with patch.object(setup, "azure", side_effect=AssertionError("Azure must not run")), patch.object(setup.getpass, "getpass", side_effect=AssertionError("No prompt")), contextlib.redirect_stdout(output):
            setup.main([])
        self.assertIn("Plan only", output.getvalue())
        self.assertIn("charges may apply", output.getvalue())

    def test_cross_language_verifier_and_revocation(self):
        # Deliberately synthetic fixture. No actual administrator record is used.
        state = setup.create_account_state("  TEST-ADMIN  ", "synthetic-test-password-only")
        state["audit"] = self.audit_fixture()
        self.assertNotIn("test-admin", json.dumps(state))
        self.assertNotIn("synthetic-test-password-only", json.dumps(state))
        script = """
import {createAuthService} from './api/src/auth.mjs';
let state=JSON.parse(await new Promise(resolve=>{let text='';process.stdin.on('data',x=>text+=x);process.stdin.on('end',()=>resolve(text));}));
const service=createAuthService({store:{read:async()=>structuredClone(state),update:async mutation=>{const result=mutation(structuredClone(state));state=result.state;return result.result;}}});
const login=await service.login({identifier:'test-admin',password:'synthetic-test-password-only'});
if(!(await service.session(login.token,login.pageKey))?.authenticated)throw Error('Cross-language verifier failed');
const logs=await service.logs(login.token,login.pageKey);
if(logs.totalFailedLogins!==1||logs.startedAt!==1000||logs.events[0].kind!=='login_succeeded')throw Error('Cross-language audit preservation failed');
await service.logout(login.token);
if(await service.session(login.token,login.pageKey))throw Error('Revocation failed');
console.log('Interoperability passed');
"""
        result = subprocess.run(["node", "--input-type=module", "-e", script], input=json.dumps(state), text=True,
                                capture_output=True, cwd=MODULE_PATH.parent.parent, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Interoperability passed", result.stdout)

    def test_no_weak_password_or_unicode_identifier(self):
        for identifier, password in [("admin", "12345678"), ("K-admin", "synthetic-test-password-only"), ("", "synthetic-test-password-only")]:
            with self.assertRaises(setup.SetupError):
                setup.create_account_state(identifier, password)

    def test_disable_erases_usable_verifiers_and_sessions(self):
        state = setup.create_account_state("TEST-ADMIN", "synthetic-test-password-only")
        state["sessions"] = [{"hash": "synthetic"}]
        changed = setup.revoke_state(state, disable=True)
        self.assertFalse(changed["account"]["enabled"])
        self.assertEqual(changed["sessions"], [])
        self.assertNotEqual(changed["account"]["revision"], state["account"]["revision"])
        self.assertNotEqual(changed["account"]["password"]["hash"], state["account"]["password"]["hash"])
        self.assertNotEqual(changed["account"]["identifierHash"], state["account"]["identifierHash"])
        self.assertTrue(state["account"]["enabled"])

    def test_azure_failure_does_not_expose_signed_diagnostics(self):
        result = subprocess.CompletedProcess([], 1, "", "AuthorizationFailed https://private.blob.core.windows.net/a/b?sig=synthetic-secret")
        with patch.object(setup.subprocess, "run", return_value=result):
            with self.assertRaises(setup.SetupError) as caught:
                setup.azure(["account", "show"])
        self.assertIn("AuthorizationFailed", str(caught.exception))
        self.assertNotIn("sig=", str(caught.exception))
        self.assertNotIn("synthetic-secret", str(caught.exception))

    def test_unconditional_overwrite_is_refused(self):
        with self.assertRaises(setup.SetupError):
            setup.blob_request("https://example.invalid/private", state={"synthetic": True})

    def test_settings_use_private_file_and_preserve_other_settings(self):
        files = []
        site = {"id": "/subscriptions/synthetic/resourceGroups/test/providers/Microsoft.Web/staticSites/admin", "name": "admin", "resourceGroup": "test"}
        def fake_azure(args, **kwargs):
            if args[:3] == ["staticwebapp", "appsettings", "list"]:
                return {"properties": {"EXISTING_SETTING": "synthetic-preserved"}}
            self.assertEqual(args[:3], ["rest", "--method", "PUT"])
            self.assertNotIn("synthetic-signature", " ".join(args))
            path = Path(args[args.index("--body") + 1][1:])
            files.append(path)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            body = json.loads(path.read_text())
            self.assertEqual(body["properties"]["EXISTING_SETTING"], "synthetic-preserved")
            self.assertIn("synthetic-signature", body["properties"]["ADMIN_AUTH_BLOB_URL"])
        with patch.object(setup, "azure", side_effect=fake_azure):
            setup.put_app_settings(site, "synthetic", "https://example.invalid/blob?sig=synthetic-signature", "https://example.invalid")
        self.assertTrue(files)
        self.assertTrue(all(not path.exists() for path in files))

    def test_other_site_cannot_be_modified(self):
        with patch.object(setup, "azure", side_effect=AssertionError("Azure must not run")):
            with self.assertRaises(setup.SetupError):
                setup.main(["--site-host", "another-site.4.azurestaticapps.net", "--apply"])


if __name__ == "__main__":
    unittest.main()
