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
    def test_plan_never_calls_azure_or_prompts(self):
        output = io.StringIO()
        with patch.object(setup, "azure", side_effect=AssertionError("Azure must not run")), patch.object(setup.getpass, "getpass", side_effect=AssertionError("No prompt")), contextlib.redirect_stdout(output):
            setup.main([])
        self.assertIn("Plan only", output.getvalue())
        self.assertIn("charges may apply", output.getvalue())

    def test_cross_language_verifier_and_revocation(self):
        # Deliberately synthetic fixture. No actual administrator record is used.
        state = setup.create_account_state("  TEST-ADMIN  ", "synthetic-test-password-only")
        self.assertNotIn("test-admin", json.dumps(state))
        self.assertNotIn("synthetic-test-password-only", json.dumps(state))
        script = """
import {createAuthService} from './api/src/auth.mjs';
let state=JSON.parse(await new Promise(resolve=>{let text='';process.stdin.on('data',x=>text+=x);process.stdin.on('end',()=>resolve(text));}));
const service=createAuthService({store:{read:async()=>structuredClone(state),update:async mutation=>{const result=mutation(structuredClone(state));state=result.state;return result.result;}}});
const login=await service.login({identifier:'test-admin',password:'synthetic-test-password-only'});
if(!(await service.session(login.token))?.authenticated)throw Error('Cross-language verifier failed');
await service.logout(login.token);
if(await service.session(login.token))throw Error('Revocation failed');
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
