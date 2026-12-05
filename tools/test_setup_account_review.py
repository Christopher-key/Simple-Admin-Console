"""Offline checks: synthetic configuration only; Azure and HTTP are blocked by default."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.parse
import uuid


SPEC = importlib.util.spec_from_file_location("setup_account_review", Path(__file__).with_name("setup-account-review.py"))
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)

SITE = {"id": "/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.ADMIN_GROUP + "/providers/Microsoft.Web/staticSites/synthetic-admin",
        "name": "synthetic-admin", "defaultHostname": setup.ADMIN_HOST}
PRINCIPAL = "11111111-1111-4111-8111-111111111111"
BUDGET = {"id": setup.BUDGET_ID, "properties": {"defaultHostName": setup.BUDGET_HOST}, "identity": {"principalId": PRINCIPAL}}
COSMOS = {"id": "/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.BUDGET_GROUP + "/providers/Microsoft.DocumentDB/databaseAccounts/synthetic-budget",
          "principal": PRINCIPAL, "database": "budget", "container": "accounts", "endpoint": "https://synthetic-budget.documents.azure.com:443/"}
KEYS = {name: setup.login.b64url(bytes([index + 1]) * 32) for index, name in enumerate(setup.HMAC_SETTINGS)}
# Public P-256 generator point and scalar 1. This is a deliberately public test pair.
PUSH = {setup.PUSH_SETTINGS[0]: setup.login.b64url(bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")),
    setup.PUSH_SETTINGS[1]: setup.login.b64url(bytes(31) + b"\x01")}


class Response:
    def __init__(self, body=b"", status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, limit):
        return self.body[:limit]


class AccountReviewSetupTests(unittest.TestCase):
    def setUp(self):
        self.azure = self.enterContext(patch.object(setup, "azure", side_effect=AssertionError("Live Azure is forbidden in tests")))
        self.http = self.enterContext(patch.object(setup.urllib.request, "build_opener", side_effect=AssertionError("Live HTTP is forbidden in tests")))
        self.enterContext(patch.object(setup.os, "umask"))

    def storage(self):
        marker = hashlib.sha256(SITE["id"].lower().encode()).hexdigest()[:20]
        name = "sadm" + marker
        return name, {"id": "/subscriptions/" + setup.SUBSCRIPTION + "/resourceGroups/" + setup.ADMIN_GROUP + "/providers/Microsoft.Storage/storageAccounts/" + name,
                      "tags": {"app": "Simple-Admin-Console", "admin-site": marker}, "allowBlobPublicAccess": False,
                      "allowSharedKeyAccess": True, "enableHttpsTrafficOnly": True}

    def cosmos_fixture(self, *, configured=False):
        cosmos_id = COSMOS["id"]
        role_id = cosmos_id + "/sqlRoleDefinitions/" + str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"), cosmos_id + "-budget-point-reads-atomic-writes"))
        role_url = setup.ARM + role_id + "?api-version=" + setup.COSMOS_API
        container_url = setup.ARM + cosmos_id + "/sqlDatabases/budget/containers/accounts?api-version=" + setup.COSMOS_API
        actions = setup.BASE_ACTIONS + ([setup.QUERY_ACTION] if configured else [])
        paths = ["/_ts/?"] + (list(setup.METADATA_INDEXES) if configured else [])
        return {
            setup.ARM + cosmos_id + "?api-version=" + setup.COSMOS_API: {"id": cosmos_id},
            setup.ARM + cosmos_id + "/sqlRoleAssignments?api-version=" + setup.COSMOS_API: {"value": [{"properties": {
                "principalId": PRINCIPAL, "roleDefinitionId": role_id, "scope": cosmos_id + "/dbs/budget/colls/accounts"}}]},
            role_url: {"properties": {"roleName": "Budget point reads and atomic item writes", "type": "CustomRole", "assignableScopes": [cosmos_id],
                                      "permissions": [{"dataActions": list(actions)}]}},
            container_url: {"properties": {"resource": {"id": "accounts", "partitionKey": {"paths": ["/ownerId"], "kind": "Hash", "version": 2},
                "defaultTtl": -1, "_rid": "synthetic-server-field", "indexingPolicy": {"automatic": True, "indexingMode": "consistent",
                    "includedPaths": [{"path": path} for path in paths], "excludedPaths": [{"path": "/*"}]}}, "options": {}}},
        }, role_url, container_url

    def test_default_plan_never_reads_cloud_endpoints_or_credentials(self):
        output = io.StringIO()
        with patch.object(setup.subprocess, "run", side_effect=AssertionError("No subprocess in plan")), contextlib.redirect_stdout(output):
            setup.main([])
        self.azure.assert_not_called()
        self.http.assert_not_called()
        self.assertIn("Plan only", output.getvalue())
        self.assertIn("charges may apply", output.getvalue())
        self.assertIn("90 days", output.getvalue())

    def test_policy_checks_only_fixed_public_get_without_credentials(self):
        opener = Mock()
        opener.open.return_value = Response(json.dumps({"policyVersion": 2, "passwordUnlock": True, "archiveOnFailures": True}).encode())
        with patch.object(setup.urllib.request, "build_opener", return_value=opener) as build:
            setup.check_policy()
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://" + setup.BUDGET_HOST + "/api/security/policy")
        self.assertEqual(request.method, "GET")
        self.assertIsNone(request.data)
        self.assertNotIn("Authorization", dict(request.header_items()))
        self.assertEqual(build.call_args.args, (setup.login.NoRedirect,))

    def test_policy_rejects_old_missing_oversized_or_redirected_responses(self):
        bad = [Response(b'{}'), Response(b'{"policyVersion":1,"passwordUnlock":true,"archiveOnFailures":true}'),
               Response(b'{"policyVersion":2,"passwordUnlock":true,"archiveOnFailures":false}'), Response(b" " * 4097),
               Response(b"{}", 302)]
        for response in bad:
            with self.subTest(response=response), patch.object(setup.urllib.request, "build_opener", return_value=Mock(open=Mock(return_value=response))):
                with self.assertRaises(setup.SetupError):
                    setup.check_policy()
        error = urllib.error.HTTPError("https://example.invalid", 302, "redirect", {}, None)
        with patch.object(setup.urllib.request, "build_opener", return_value=Mock(open=Mock(side_effect=error))):
            with self.assertRaises(setup.SetupError):
                setup.check_policy()

    def test_failed_policy_stops_before_any_azure_call_or_write(self):
        with patch.object(setup, "check_policy", side_effect=setup.SetupError("synthetic policy unavailable")):
            with self.assertRaisesRegex(setup.SetupError, "verify the deployed public Budget password policy"):
                setup.main(["--apply"])
        self.azure.assert_not_called()

    def test_discovery_pins_both_apps_and_deployment_identity(self):
        outputs = {name: {"value": value} for name, value in {"functionAppName": setup.BUDGET_NAME, "apiBaseUrl": "https://" + setup.BUDGET_HOST,
            "functionPrincipalId": PRINCIPAL, "cosmosEndpoint": COSMOS["endpoint"], "cosmosDatabaseName": "budget", "cosmosContainerName": "accounts"}.items()}
        for mutation in (None, "hostname", "principal", "container"):
            changed = copy.deepcopy(outputs)
            site = copy.deepcopy(SITE)
            if mutation == "hostname":
                site["defaultHostname"] = "other.example.invalid"
            if mutation == "principal":
                changed["functionPrincipalId"]["value"] = "22222222-2222-4222-8222-222222222222"
            if mutation == "container":
                changed["cosmosContainerName"]["value"] = "other"
            self.azure.side_effect = lambda args, **_: ({"id": setup.SUBSCRIPTION} if args[:2] == ["account", "show"] else
                [site] if args[:2] == ["staticwebapp", "list"] else changed)
            with self.subTest(mutation=mutation), patch.object(setup, "get_json", return_value=BUDGET):
                if mutation:
                    with self.assertRaises(setup.SetupError):
                        setup.discover()
                else:
                    self.assertEqual(setup.discover(), (SITE, BUDGET, COSMOS))
        for call in self.azure.call_args_list:
            self.assertIn(setup.SUBSCRIPTION, call.args[0])

    def test_runtime_settings_must_match_exact_deployed_budget_container(self):
        settings = setup.runtime_config(COSMOS)
        setup.verify_runtime_settings(settings, COSMOS)
        setup.verify_runtime_settings({**settings, "COSMOS_ENDPOINT": COSMOS["endpoint"].rstrip("/")}, COSMOS)
        for key in settings:
            with self.subTest(key=key), self.assertRaises(setup.SetupError):
                setup.verify_runtime_settings({**settings, key: "synthetic-wrong"}, COSMOS)

    def test_shared_hmac_keys_are_distinct_private_32_byte_values_and_reused(self):
        generated = setup.shared_keys({}, {})
        self.assertNotEqual(*generated.values())
        self.assertTrue(all(len(setup.decoded_key(value, 32)) == 32 for value in generated.values()))
        for admin, budget in [(KEYS, KEYS), (KEYS, {}), ({}, KEYS), ({setup.HMAC_SETTINGS[0]: KEYS[setup.HMAC_SETTINGS[0]]}, KEYS)]:
            with patch.object(setup.secrets, "token_bytes", side_effect=AssertionError("Existing keys must be reused")):
                self.assertEqual(setup.shared_keys(admin, budget), KEYS)

    def test_mismatched_equal_invalid_or_partial_keys_are_not_rotated(self):
        first, second = setup.HMAC_SETTINGS
        for admin, budget in [({**KEYS, first: KEYS[second]}, KEYS), ({first: KEYS[first], second: KEYS[first]}, {}),
                              ({first: ""}, {}), ({first: KEYS[first] + "="}, {}), ({first: setup.login.b64url(b"short")}, {})]:
            with self.subTest(admin=admin), self.assertRaises(setup.SetupError):
                setup.shared_keys(admin, budget)

    def test_vapid_pair_generation_and_reuse_use_private_pipes(self):
        original_run = subprocess.run
        calls = []
        def capture(args, **kwargs):
            calls.append((args, kwargs))
            return original_run(args, **kwargs)
        with patch.object(setup.subprocess, "run", side_effect=capture):
            self.assertEqual(setup.push_keys(PUSH), PUSH)
            generated = setup.push_keys({})
            self.assertEqual(setup.push_keys(generated), generated)
        self.assertTrue(all(args[0] == "node" and kwargs["capture_output"] for args, kwargs in calls))
        self.assertNotIn(PUSH[setup.PUSH_SETTINGS[1]], " ".join(calls[0][0]))
        self.assertIn(PUSH[setup.PUSH_SETTINGS[1]], calls[0][1]["input"])
        self.assertEqual(len(setup.decoded_key(generated[setup.PUSH_SETTINGS[0]], 65)), 65)
        self.assertEqual(len(setup.decoded_key(generated[setup.PUSH_SETTINGS[1]], 32)), 32)

    def test_invalid_or_mismatched_vapid_pair_fails_without_key_rotation(self):
        for value in [{setup.PUSH_SETTINGS[0]: PUSH[setup.PUSH_SETTINGS[0]]},
                      {**PUSH, setup.PUSH_SETTINGS[1]: setup.login.b64url(bytes(31) + b"\x02")},
                      {**PUSH, setup.PUSH_SETTINGS[1]: setup.login.b64url(bytes(32))}]:
            with self.subTest(value=value), self.assertRaises(setup.SetupError):
                setup.push_keys(value)

    def test_appsettings_use_proven_admin_cli_and_budget_post(self):
        self.azure.side_effect = None
        self.azure.return_value = {"properties": {"EXISTING": "synthetic"}}
        self.assertEqual(setup.settings(SITE), {"EXISTING": "synthetic"})
        self.assertEqual(self.azure.call_args.args[0][:3], ["staticwebapp", "appsettings", "list"])
        self.assertIn(SITE["name"], self.azure.call_args.args[0])
        setup.settings(BUDGET, True)
        self.assertEqual(self.azure.call_args.args[0], ["rest", "--method", "POST", "--url",
            setup.ARM + setup.BUDGET_ID + "/config/appsettings/list?api-version=2023-12-01"])
        for value in ({}, {"properties": {"BAD": 42}}):
            self.azure.return_value = value
            with self.assertRaises(setup.SetupError):
                setup.settings(BUDGET, True)

    def test_private_request_file_is_0600_and_removed_on_success_or_failure(self):
        for failure in (False, True):
            paths = []
            def inspect(args, **kwargs):
                path = Path(args[args.index("--body") + 1][1:])
                paths.append(path)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(path.read_text()), {"synthetic-secret": "private-value"})
                self.assertNotIn("private-value", " ".join(args))
                self.assertEqual(kwargs["output"], "none")
                if failure:
                    raise setup.SetupError("synthetic failure")
            self.azure.side_effect = inspect
            if failure:
                with self.assertRaises(setup.SetupError):
                    setup.private_json_request("PUT", "https://management.azure.com/synthetic", {"synthetic-secret": "private-value"})
            else:
                setup.private_json_request("PUT", "https://management.azure.com/synthetic", {"synthetic-secret": "private-value"})
            self.assertTrue(paths)
            self.assertTrue(all(not path.exists() for path in paths))

    def test_settings_reread_preserves_login_manual_controls_and_other_values(self):
        current = {**KEYS, **PUSH, "ADMIN_AUTH_BLOB_URL": "synthetic-login", "BUDGET_CONTROL_CLIENT_SECRET": "synthetic-manual-secret", "OTHER": "new-concurrent-value"}
        for budget in (False, True):
            with patch.object(setup, "settings", return_value=current.copy()) as read, patch.object(setup, "private_json_request") as write:
                setup.put_settings(BUDGET if budget else SITE, {**KEYS, "SYNTHETIC_NEW": "configured"}, budget)
                self.assertEqual(read.call_args.args[1], budget)
                self.assertEqual(write.call_args.args[2], {"properties": {**current, "SYNTHETIC_NEW": "configured"}})
        with patch.object(setup, "settings", return_value={**KEYS, setup.HMAC_SETTINGS[0]: KEYS[setup.HMAC_SETTINGS[1]]}), patch.object(setup, "private_json_request") as write:
            with self.assertRaises(setup.SetupError):
                setup.put_settings(SITE, KEYS)
            write.assert_not_called()

    def test_storage_reuses_only_exact_existing_private_admin_account(self):
        name, storage = self.storage()
        self.azure.side_effect = None
        self.azure.return_value = storage
        self.assertEqual(setup.review_storage(SITE), name)
        self.assertEqual(self.azure.call_args.args[0][:3], ["storage", "account", "show"])
        for mutation in [{"allowBlobPublicAccess": True}, {"allowSharedKeyAccess": False}, {"enableHttpsTrafficOnly": False},
                         {"tags": {"app": "Other"}}, {"id": storage["id"] + "other"}]:
            self.azure.return_value = {**storage, **mutation}
            with self.subTest(mutation=mutation), self.assertRaises(setup.SetupError):
                setup.review_storage(SITE)
        self.azure.return_value = None
        with self.assertRaises(setup.SetupError):
            setup.review_storage(SITE)

    def configure_azure(self, calls, mutate_sas=None, public_access=None):
        def fake(args, **kwargs):
            calls.append((args, {**kwargs, "env": dict(kwargs["env"])} if "env" in kwargs else kwargs))
            if args[:4] == ["storage", "account", "keys", "list"]:
                return [{"keyName": "key1", "value": "synthetic-account-key"}]
            self.assertEqual(kwargs["env"]["AZURE_STORAGE_KEY"], "synthetic-account-key")
            self.assertNotIn("AZURE_STORAGE_CONNECTION_STRING", kwargs["env"])
            if args[:3] == ["storage", "container", "create"]:
                return None
            if args[:3] == ["storage", "container", "show"]:
                return {"properties": {"publicAccess": public_access}}
            self.assertEqual(args[:3], ["storage", "blob", "generate-sas"])
            value = {"sv": "2023-11-03", "st": args[args.index("--start") + 1], "se": args[args.index("--expiry") + 1],
                     "sp": "rw", "sr": "b", "spr": "https", "sig": "synthetic-signature"}
            return mutate_sas(value) if mutate_sas else urllib.parse.urlencode(value)
        return fake

    def test_inbox_credential_is_private_exact_blob_rw_90_days_and_env_only(self):
        calls = []
        self.azure.side_effect = self.configure_azure(calls)
        with patch.dict(os.environ, {"AZURE_STORAGE_CONNECTION_STRING": "synthetic-untrusted", "AZURE_STORAGE_KEY": "synthetic-untrusted"}), patch.object(setup, "initialize_inbox") as initialize:
            url, expiry = setup.configure_inbox(self.storage()[0])
        self.assertTrue(url.startswith("https://" + self.storage()[0] + ".blob.core.windows.net/admin-notifications/archives.json?"))
        self.assertIn("se=" + urllib.parse.quote_plus(expiry), url)
        initialize.assert_called_once_with(url)
        args = calls[-1][0]
        self.assertEqual(args[args.index("--permissions") + 1], "rw")
        self.assertEqual(args[args.index("--name") + 1], "archives.json")
        start = setup.dt.datetime.fromisoformat(args[args.index("--start") + 1].replace("Z", "+00:00"))
        end = setup.dt.datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        self.assertEqual(end - start, setup.dt.timedelta(days=90, minutes=5))
        self.assertTrue(all("synthetic-account-key" not in " ".join(args) for args, _ in calls))
        self.assertTrue(all("--account-key" not in args for args, _ in calls))
        self.assertEqual([args[:3] for args, _ in calls], [["storage", "account", "keys"], ["storage", "container", "create"], ["storage", "container", "show"], ["storage", "blob", "generate-sas"]])

    def test_public_container_or_widened_malformed_sas_is_refused(self):
        variants = [lambda value: urllib.parse.urlencode({**value, "sp": "rwdl"}), lambda value: urllib.parse.urlencode({**value, "sr": "c"}),
                    lambda value: urllib.parse.urlencode({**value, "ss": "b"}), lambda value: urllib.parse.urlencode({**value, "se": "2099-01-01T00:00:00Z"}),
                    lambda value: urllib.parse.urlencode(value) + "&sp=rw", lambda _: "not-a-sas", lambda value: urllib.parse.urlencode({**value, "sig": ""})]
        for mutation in variants:
            self.azure.side_effect = self.configure_azure([], mutate_sas=mutation)
            with self.subTest(mutation=mutation), patch.object(setup, "initialize_inbox") as initialize:
                with self.assertRaises(setup.SetupError):
                    setup.configure_inbox(self.storage()[0])
                initialize.assert_not_called()
        self.azure.side_effect = self.configure_azure([], public_access="blob")
        with self.assertRaises(setup.SetupError):
            setup.configure_inbox(self.storage()[0])

    def test_inbox_initialization_creates_only_empty_conditional_metadata_blob(self):
        opener = Mock(open=Mock(return_value=Response(status=201)))
        with patch.object(setup.urllib.request, "build_opener", return_value=opener):
            setup.initialize_inbox("https://example.invalid/admin-notifications/archives.json?sig=synthetic")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.method, "PUT")
        self.assertEqual(dict(request.header_items())["If-none-match"], "*")
        self.assertEqual(json.loads(request.data), {"schemaVersion": 1, "accounts": [], "events": [], "subscriptions": []})

    def test_existing_inbox_is_never_read_or_overwritten_and_other_errors_fail(self):
        for status, code, exists in [(412, "ConditionNotMet", True), (409, "BlobAlreadyExists", True), (409, "LeaseIdMissing", False), (403, "AuthorizationFailure", False)]:
            error = urllib.error.HTTPError("https://example.invalid?sig=synthetic-signature", status, "private diagnostic", {"x-ms-error-code": code}, None)
            opener = Mock(open=Mock(side_effect=error))
            with self.subTest(status=status, code=code), patch.object(setup.urllib.request, "build_opener", return_value=opener):
                if exists:
                    setup.initialize_inbox(error.url)
                else:
                    with self.assertRaises(setup.SetupError) as caught:
                        setup.initialize_inbox(error.url)
                    self.assertNotIn("sig=", str(caught.exception))
            self.assertEqual(opener.open.call_count, 1)
            self.assertEqual(opener.open.call_args.args[0].method, "PUT")

    def test_cosmos_adds_only_query_action_and_metadata_indexes_preserving_ttl(self):
        fixture, role_url, container_url = self.cosmos_fixture()
        before = copy.deepcopy(fixture)
        with patch.object(setup, "get_json", side_effect=lambda url: fixture[url]):
            plan = setup.review_cosmos(COSMOS)
        self.assertEqual(fixture, before)
        self.assertEqual(plan[0], role_url)
        self.assertEqual(plan[3], container_url)
        self.assertEqual(plan[1]["properties"]["permissions"][0]["dataActions"], setup.BASE_ACTIONS + [setup.QUERY_ACTION])
        resource = plan[4]["properties"]["resource"]
        self.assertEqual(resource["defaultTtl"], -1)
        self.assertEqual(resource["indexingPolicy"]["excludedPaths"], [{"path": "/*"}])
        self.assertEqual(resource["indexingPolicy"]["includedPaths"], [{"path": path} for path in ["/_ts/?", *setup.METADATA_INDEXES]])
        self.assertNotIn("_rid", resource)
        self.assertEqual(plan[1]["properties"]["assignableScopes"], [COSMOS["id"]])
        with patch.object(setup, "get_json", side_effect=lambda url: fixture[url]), patch.object(setup, "private_json_request") as write:
            setup.apply_cosmos(plan)
        self.assertEqual(write.call_args_list[0].args, ("PUT", role_url, plan[1]))
        self.assertEqual(write.call_args_list[1].args, ("PUT", container_url, plan[4]))
        self.assertEqual(write.call_count, 2)

    def test_already_configured_cosmos_is_idempotent(self):
        fixture, _, _ = self.cosmos_fixture(configured=True)
        with patch.object(setup, "get_json", side_effect=lambda url: fixture[url]):
            plan = setup.review_cosmos(COSMOS)
        self.assertFalse(plan[2])
        self.assertFalse(plan[5])
        with patch.object(setup, "private_json_request") as write:
            setup.apply_cosmos(plan)
        write.assert_not_called()

    def test_unexpected_role_scope_shared_role_or_broad_permissions_are_refused(self):
        def mutate(fixture, role_url, container_url, variant):
            assignments = next(value for url, value in fixture.items() if "/sqlRoleAssignments?" in url)
            item = assignments["value"][0]["properties"]
            if variant == "account-scope":
                item["scope"] = COSMOS["id"]
            elif variant == "another-role":
                item["roleDefinitionId"] = COSMOS["id"] + "/sqlRoleDefinitions/00000000-0000-0000-0000-000000000002"
            elif variant == "extra-runtime-assignment":
                assignments["value"].append(copy.deepcopy(assignments["value"][0]))
            elif variant == "shared-role":
                assignments["value"].append({"properties": {**item, "principalId": "22222222-2222-4222-8222-222222222222"}})
            elif variant == "pagination":
                assignments["nextLink"] = "https://example.invalid/next"
            elif variant == "malformed":
                assignments["value"].append({"properties": None})
            elif variant == "wildcard":
                fixture[role_url]["properties"]["permissions"][0]["dataActions"].append("*")
            elif variant == "wrong-partition":
                fixture[container_url]["properties"]["resource"]["partitionKey"]["paths"] = ["/other"]
            elif variant == "index-disabled":
                fixture[container_url]["properties"]["resource"]["indexingPolicy"]["indexingMode"] = "none"
        for variant in ["account-scope", "another-role", "extra-runtime-assignment", "shared-role", "pagination", "malformed", "wildcard", "wrong-partition", "index-disabled"]:
            fixture, role_url, container_url = self.cosmos_fixture()
            mutate(fixture, role_url, container_url, variant)
            with self.subTest(variant=variant), patch.object(setup, "get_json", side_effect=lambda url: fixture[url]):
                with self.assertRaises(setup.SetupError):
                    setup.review_cosmos(COSMOS)

    def test_cosmos_drift_is_not_overwritten(self):
        for stage in ("role", "container"):
            fixture, role_url, container_url = self.cosmos_fixture()
            with patch.object(setup, "get_json", side_effect=lambda url: fixture[url]):
                plan = setup.review_cosmos(COSMOS)
            if stage == "role":
                fixture[role_url]["properties"]["roleName"] = "concurrent-change"
            else:
                fixture[container_url]["properties"]["resource"]["defaultTtl"] = 30
            with patch.object(setup, "get_json", side_effect=lambda url: fixture[url]), patch.object(setup, "private_json_request") as write:
                with self.assertRaisesRegex(setup.SetupError, "changed during setup"):
                    setup.apply_cosmos(plan)
                self.assertEqual(write.call_count, 0 if stage == "role" else 1)

    def test_apply_wires_only_two_apps_after_policy_and_preserves_existing_keys(self):
        name, _ = self.storage()
        auth = "https://" + name + ".blob.core.windows.net/admin-auth/account.json?sig=synthetic-auth"
        admin_settings = {**KEYS, **PUSH, "ADMIN_AUTH_BLOB_URL": auth}
        budget_settings = {**KEYS, **setup.runtime_config(COSMOS)}
        order = []
        with patch.object(setup, "check_policy", side_effect=lambda: order.append("policy")), \
             patch.object(setup, "discover", side_effect=lambda: (order.append("discover") or (SITE, BUDGET, COSMOS))), \
             patch.object(setup, "settings", side_effect=[admin_settings, budget_settings]), \
             patch.object(setup, "review_storage", return_value=name), \
             patch.object(setup, "review_cosmos", return_value="synthetic-plan"), \
             patch.object(setup, "configure_inbox", return_value=("https://example.invalid/inbox?sig=synthetic", "2030-01-01T00:00:00Z")), \
             patch.object(setup, "put_settings") as write, patch.object(setup, "apply_cosmos") as cosmos, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            setup.main(["--apply"])
        self.assertEqual(order, ["policy", "discover"])
        self.assertEqual(write.call_count, 2)
        self.assertEqual(write.call_args_list[0].args, (SITE, {**KEYS, **PUSH, "ADMIN_ARCHIVE_INBOX_BLOB_URL": "https://example.invalid/inbox?sig=synthetic"}))
        self.assertEqual(write.call_args_list[1].args, (BUDGET, {**KEYS, "ADMIN_ARCHIVE_EVENTS_URL": "https://" + setup.ADMIN_HOST + "/api/console/archive-events"}, True))
        cosmos.assert_called_once_with("synthetic-plan")
        self.assertNotIn("synthetic-auth", output.getvalue())
        self.assertNotIn(KEYS[setup.HMAC_SETTINGS[0]], output.getvalue())
        self.assertNotIn(PUSH[setup.PUSH_SETTINGS[1]], output.getvalue())

    def test_azure_diagnostics_and_timeouts_do_not_disclose_credentials(self):
        # Exercise the real wrapper under a mocked subprocess, bypassing setUp's block.
        with patch.object(setup.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "private-output", "AuthorizationFailed https://example.invalid?sig=synthetic-secret")):
            with self.assertRaises(setup.SetupError) as caught:
                REAL_AZURE(["account", "show"])
        self.assertIn("AuthorizationFailed", str(caught.exception))
        self.assertNotIn("sig=", str(caught.exception))
        self.assertNotIn("synthetic-secret", str(caught.exception))
        with patch.object(setup.subprocess, "run", side_effect=subprocess.TimeoutExpired("az", 55)):
            with self.assertRaises(setup.SetupError):
                REAL_AZURE(["account", "show"])


REAL_AZURE = setup.azure

if __name__ == "__main__":
    unittest.main()
