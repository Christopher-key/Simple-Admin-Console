import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("setup_manual_controls", Path(__file__).with_name("setup-manual-controls.py"))
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)

TENANT = "11111111-1111-4111-8111-111111111111"
APP = "22222222-2222-4222-8222-222222222222"
OBJECT = "33333333-3333-4333-8333-333333333333"
PRINCIPAL = "44444444-4444-4444-8444-444444444444"
NEW_KEY = "55555555-5555-4555-8555-555555555555"
OLD_KEY = "66666666-6666-4666-8666-666666666666"
OTHER_KEY = "77777777-7777-4777-8777-777777777777"
OWNER = "88888888-8888-4888-8888-888888888888"
SITE = {"name": "synthetic-admin", "id": "/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.ADMIN_GROUP + "/providers/Microsoft.Web/staticSites/synthetic-admin", "defaultHostname": setup.ADMIN_HOST}
STORAGE = "/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.BUDGET_GROUP + "/providers/Microsoft.Storage/storageAccounts/sgsynthetic"
BLOB = "https://sgsynthetic.blob.core.windows.net/service-control/lockdown.json"
CONTAINER = STORAGE + "/blobServices/default/containers/service-control"


class ManualSetupTests(unittest.TestCase):
    def test_plan_has_no_azure_access_or_secret_generation(self):
        output = io.StringIO()
        with patch.object(setup, "azure", side_effect=AssertionError("No Azure")), patch.object(setup, "add_credential", side_effect=AssertionError("No credential")), contextlib.redirect_stdout(output):
            setup.main([])
        self.assertIn("Plan only", output.getvalue())
        self.assertIn("charges may apply", output.getvalue())
        self.assertIn("90 days", output.getvalue())
        self.assertIn("shared-key access disabled", output.getvalue())

    def test_private_json_files_have_restrictive_permissions_are_removed_and_not_in_args(self):
        files = []
        def fake(arguments, **_kwargs):
            self.assertNotIn("synthetic-private-secret", " ".join(arguments))
            path = Path(arguments[arguments.index("--body") + 1][1:])
            files.append(path)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_text()), {"password": "synthetic-private-secret"})
            return {"okay": True}
        with patch.object(setup, "azure", side_effect=fake):
            self.assertEqual(setup.private_json_request("POST", "https://example.invalid", {"password": "synthetic-private-secret"}), {"okay": True})
        self.assertTrue(files)
        self.assertTrue(all(not path.exists() for path in files))

    def test_settings_preserve_login_and_unrelated_settings(self):
        existing = {"ADMIN_AUTH_BLOB_URL": "synthetic-private-auth", "ADMIN_ALLOWED_ORIGIN": "synthetic-origin", "EXISTING": "keep"}
        with patch.object(setup, "settings", return_value=existing.copy()), patch.object(setup, "private_json_request") as put:
            setup.put_settings(SITE, {"BUDGET_CONTROL_CLIENT_SECRET": "synthetic-new-secret"})
        body = put.call_args.args[2]
        self.assertEqual(body["properties"], {**existing, "BUDGET_CONTROL_CLIENT_SECRET": "synthetic-new-secret"})
        self.assertIn(SITE["id"], put.call_args.args[1])

    def discovery_fixture(self, *, target=None, blob=None, shared_keys=False, public_blob=False):
        outputs = {"budgetFunctionResourceId": {"value": target or setup.BUDGET_ID},
                   "controlStorageAccountId": {"value": STORAGE}, "controlBlobUrl": {"value": blob or BLOB}}
        def fake(args, **_kwargs):
            if args[:2] == ["account", "show"]:
                return {"id": setup.SUBSCRIPTION, "tenantId": TENANT}
            if args[:2] == ["staticwebapp", "list"]:
                return [SITE]
            if args[:3] == ["deployment", "group", "show"]:
                return {"properties": {"outputs": outputs}}
            if args[:3] == ["storage", "account", "show"]:
                return {"allowBlobPublicAccess": public_blob, "allowSharedKeyAccess": shared_keys}
            raise AssertionError(args)
        return fake

    def test_discovery_reads_only_public_resource_metadata_and_exact_targets(self):
        with patch.object(setup, "azure", side_effect=self.discovery_fixture()) as calls:
            self.assertEqual(setup.discover(), (SITE, TENANT, BLOB, CONTAINER))
        text = json.dumps([call.args for call in calls.call_args_list])
        self.assertNotIn('"keys"', text)
        self.assertNotIn('"download"', text)
        self.assertNotIn('"start"', text)
        self.assertNotIn('"stop"', text)
        self.assertNotIn("cosmos", text.lower())
        for fixture in [self.discovery_fixture(target=setup.BUDGET_ID + "-other"), self.discovery_fixture(blob=BLOB + "?sig=synthetic"), self.discovery_fixture(shared_keys=True), self.discovery_fixture(public_blob=True)]:
            with patch.object(setup, "azure", side_effect=fixture):
                with self.assertRaises(setup.SetupError):
                    setup.discover()

    def test_role_definitions_and_assignments_are_exact_no_contributor_or_list_access(self):
        writes = []
        with patch.object(setup, "azure", return_value=None), patch.object(setup, "private_json_request", side_effect=lambda *args: writes.append(args)):
            setup.grant_roles(PRINCIPAL, CONTAINER, "synthetic-marker")
        definitions = [item[2]["properties"] for item in writes if "/roleDefinitions/" in item[1]]
        assignments = [item for item in writes if "/roleAssignments/" in item[1]]
        self.assertEqual(len(definitions), 2)
        self.assertEqual(definitions[0]["permissions"], [{"actions": setup.POWER_ACTIONS, "notActions": [], "dataActions": [], "notDataActions": []}])
        self.assertEqual(definitions[1]["permissions"], [{"actions": [], "notActions": [], "dataActions": setup.BLOB_ACTIONS, "notDataActions": []}])
        self.assertTrue(assignments[0][1].startswith(setup.ARM + setup.BUDGET_ID + "/providers/Microsoft.Authorization/roleAssignments/"))
        self.assertTrue(assignments[1][1].startswith(setup.ARM + CONTAINER + "/providers/Microsoft.Authorization/roleAssignments/"))
        gate = assignments[1][2]["properties"]
        self.assertEqual(gate["conditionVersion"], "2.0")
        self.assertIn("!(SubOperationMatches{'Blob.List'})", gate["condition"])
        self.assertIn("StringEquals 'lockdown.json'", gate["condition"])
        self.assertEqual(gate["principalId"], PRINCIPAL)
        self.assertNotIn("*", json.dumps(definitions))

    def test_active_tenant_mismatch_stops_before_resource_or_identity_creation(self):
        def fake(args, **_kwargs):
            if args == ["account", "show", "--subscription", setup.SUBSCRIPTION]:
                return {"id": setup.SUBSCRIPTION, "tenantId": TENANT}
            if args == ["account", "show"]:
                return {"tenantId": "99999999-9999-4999-8999-999999999999"}
            self.fail("No further Azure operation is allowed after a tenant mismatch")
        with patch.object(setup, "azure", side_effect=fake):
            with self.assertRaisesRegex(setup.SetupError, "active Azure CLI tenant differs"):
                setup.discover()

    def test_existing_role_with_extra_rights_is_never_replaced(self):
        old = setup.role_spec("Simple Admin manual Budget power", setup.POWER_ACTIONS + ["Microsoft.Web/sites/config/list/action"], [])
        with patch.object(setup, "azure", return_value={"properties": old}), patch.object(setup, "private_json_request") as put:
            with self.assertRaises(setup.SetupError):
                setup.grant_roles(PRINCIPAL, CONTAINER, "synthetic-marker")
        put.assert_not_called()

    def test_server_role_metadata_does_not_break_idempotent_renewal(self):
        def read(args, **_kwargs):
            suffix = "power" if args[args.index("--url") + 1].split("roleDefinitions/")[1].startswith(str(setup.uuid.uuid5(setup.uuid.NAMESPACE_URL, "simple-admin-manual-v1:/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.BUDGET_GROUP + ":power"))) else "gate"
            props = setup.role_spec("Simple Admin manual Budget " + suffix, setup.POWER_ACTIONS if suffix == "power" else [], [] if suffix == "power" else setup.BLOB_ACTIONS)
            return {"properties": {**props, "createdOn": "synthetic-metadata"}}
        with patch.object(setup, "azure", side_effect=read), patch.object(setup, "private_json_request") as put:
            setup.grant_roles(PRINCIPAL, CONTAINER, "synthetic-marker")
        self.assertEqual(put.call_count, 2)  # assignments only, no role overwrite

    def test_identity_reuse_checks_actual_owner_and_all_credential_types(self):
        marker = setup.hashlib.sha256(SITE['id'].lower().encode()).hexdigest()[:24]
        name = 'simple-admin-manual-' + marker
        base_app = {'id': OBJECT, 'appId': APP, 'displayName': name,
                    'signInAudience': 'AzureADMyOrg',
                    'tags': ['simple-admin-manual-controls-v1', 'admin-site-' + marker],
                    'requiredResourceAccess': [], 'keyCredentials': [], 'passwordCredentials': []}
        base_sp = {'id': PRINCIPAL, 'appId': APP, 'appOwnerOrganizationId': TENANT,
                   'servicePrincipalType': 'Application', 'accountEnabled': True,
                   'keyCredentials': [], 'passwordCredentials': []}
        cases = [({}, {}, [{'id': OWNER}], [], True),
                 ({}, {}, [{'id': OTHER_KEY}], [], False),
                 ({'keyCredentials': [{'keyId': NEW_KEY}]}, {}, [{'id': OWNER}], [], False),
                 ({}, {}, [{'id': OWNER}], [{'id': NEW_KEY}], False),
                 ({'passwordCredentials': [{'displayName': 'unrelated', 'keyId': NEW_KEY}]}, {}, [{'id': OWNER}], [], False),
                 ({}, {'passwordCredentials': [{'keyId': NEW_KEY}]}, [{'id': OWNER}], [], False)]
        for app_changes, sp_changes, owners, federated, success in cases:
            def fake(args, **_kwargs):
                if args[:3] == ['ad', 'signed-in-user', 'show']: return {'id': OWNER}
                if args[:3] == ['ad', 'app', 'show']: return {**base_app, **app_changes}
                if args[:4] == ['ad', 'app', 'owner', 'list']: return owners
                if args[:3] == ['rest', '--method', 'GET']: return {'value': federated}
                if args[:3] == ['ad', 'sp', 'list']: return [{**base_sp, **sp_changes}]
                if args[:4] == ['ad', 'sp', 'owner', 'list']: return []
                self.fail('Unexpected identity operation')
            with self.subTest(app=app_changes, sp=sp_changes, owners=owners, federated=federated):
                with patch.object(setup, 'azure', side_effect=fake):
                    if success:
                        self.assertEqual(setup.app_identity(SITE, TENANT, {'BUDGET_CONTROL_CLIENT_ID': APP})[:3], (APP, OBJECT, PRINCIPAL))
                    else:
                        with self.assertRaises(setup.SetupError):
                            setup.app_identity(SITE, TENANT, {'BUDGET_CONTROL_CLIENT_ID': APP})

        def unpinned(args, **_kwargs):
            if args[:3] == ['ad', 'signed-in-user', 'show']: return {'id': OWNER}
            if args[:3] == ['ad', 'app', 'list']:
                return [{**base_app, 'passwordCredentials': [{'displayName': name, 'keyId': NEW_KEY}]}]
            if args[:4] == ['ad', 'app', 'owner', 'list']: return [{'id': OWNER}]
            self.fail('Unpinned credential-bearing identity must not be adopted')
        with patch.object(setup, 'azure', side_effect=unpinned):
            with self.assertRaisesRegex(setup.SetupError, 'unpinned'):
                setup.app_identity(SITE, TENANT, {})

    def run_apply(self, *, settings_failure=False, first=False):
        events = []
        output = io.StringIO()
        old = [{"keyId": OLD_KEY, "displayName": "synthetic-tool"}, {"keyId": OTHER_KEY, "displayName": "unrelated-owner-credential"}]
        def put(_site, updates):
            events.append("pin" if set(updates) == {'BUDGET_CONTROL_CLIENT_ID', 'BUDGET_CONTROL_TENANT_ID'} else "settings")
            if settings_failure:
                raise setup.SetupError("Synthetic settings rejection")
        patches = [patch.object(setup, "discover", return_value=(SITE, TENANT, BLOB, CONTAINER)),
                   patch.object(setup, "settings", return_value={"ADMIN_AUTH_BLOB_URL": "synthetic-preserved", **({} if first else {'BUDGET_CONTROL_CLIENT_ID': APP})}),
                   patch.object(setup, "app_identity", return_value=(APP, OBJECT, PRINCIPAL, "synthetic-tool", old)),
                   patch.object(setup, "grant_roles", side_effect=lambda *_args: events.append("roles")),
                   patch.object(setup, "add_credential", side_effect=lambda *_args: (events.append("add") or ("synthetic-new-secret", NEW_KEY, "2099-01-01T00:00:00Z"))),
                   patch.object(setup, "put_settings", side_effect=put),
                   patch.object(setup, "remove_credential", side_effect=lambda _object, key: events.append(("remove", key)))]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(output))
            if settings_failure:
                with self.assertRaises(setup.SetupError):
                    setup.main(["--apply"])
            else:
                setup.main(["--apply"])
        self.assertNotIn("synthetic-new-secret", output.getvalue())
        return events, output.getvalue()

    def test_rotation_adds_before_settings_then_removes_only_old_tool_credential(self):
        events, output = self.run_apply()
        self.assertEqual(events, ["roles", "add", "settings", ("remove", OLD_KEY)])
        self.assertIn("No shutdown, reopen", output)

    def test_initial_connection_pins_vetted_public_identity_before_creating_secret(self):
        events, _ = self.run_apply(first=True)
        self.assertEqual(events, ['pin', 'roles', 'add', 'settings', ('remove', OLD_KEY)])

    def test_ambiguous_settings_failure_retains_new_and_old_credentials(self):
        events, _output = self.run_apply(settings_failure=True)
        self.assertEqual(events, ["roles", "add", "settings"])

    def test_azure_diagnostics_never_expose_private_response_or_signature(self):
        result = subprocess.CompletedProcess([], 1, "synthetic-client-secret", "AuthorizationFailed sig=synthetic-private-signature")
        with patch.object(setup.subprocess, "run", return_value=result):
            with self.assertRaises(setup.SetupError) as caught:
                setup.azure(["account", "show"])
        self.assertIn("AuthorizationFailed", str(caught.exception))
        self.assertNotIn("synthetic", str(caught.exception))
        self.assertNotIn("sig=", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
