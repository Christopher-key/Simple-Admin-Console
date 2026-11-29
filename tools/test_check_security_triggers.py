import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("security_trigger_check", Path(__file__).with_name("check-security-triggers.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
TENANT = "11111111-1111-4111-8111-111111111111"


class PreflightTests(unittest.TestCase):
    def fake(self, *, configured=True, unknown=False, wrong_target=False, unexpected_setting=False):
        def azure(args, **_kwargs):
            if args[:2] == ["account", "show"]:
                return {"id": check.setup.SUBSCRIPTION, "tenantId": TENANT}
            if args[:3] == ["deployment", "group", "show"]:
                return {"budgetFunctionResourceId": {"value": "wrong" if wrong_target else check.setup.BUDGET_ID},
                        "functionAppName": {"value": check.CONTROLLER}}
            if args[:4] == ["functionapp", "config", "appsettings", "list"]:
                query = args[args.index("--query") + 1]
                self.assertNotIn("CLIENT_SECRET", query)
                result = [{"name": "SERVICE_ROLE", "value": "security-controller"},
                          {"name": "BUDGET_FUNCTION_RESOURCE_ID", "value": check.setup.BUDGET_ID}]
                if configured:
                    result += [{"name": name, "value": TENANT if name == "ALERT_AUTH_TENANT_ID" else "synthetic-not-output"}
                               for name in check.ALERT_SETTINGS]
                if unexpected_setting:
                    result += [{"name": "SECRET_SETTING", "value": "never-print-this"}]
                return result
            if args[:3] == ["security", "pricing", "show"]:
                if unknown: raise check.setup.SetupError("Private diagnostic must not appear")
                return {"tier": "Standard"}
            if args[:4] == ["monitor", "activity-log", "alert", "list"]:
                if unknown: raise check.setup.SetupError("Private diagnostic must not appear")
                base = {"enabled": True, "scopes": [check.setup.BUDGET_ID],
                        "condition": {"allOf": [{"field": "category", "equals": "Security"}]}}
                return [base, {**base, "enabled": False}, {**base, "scopes": ["another-project"]},
                        {**base, "condition": {"allOf": [{"field": "category", "equals": "Administrative"}]}}]
            self.fail("Unexpected Azure operation: " + json.dumps(args))
        return azure

    def test_plan_never_accesses_azure(self):
        output = io.StringIO()
        with patch.object(check.setup, "azure", side_effect=AssertionError("No Azure access")), contextlib.redirect_stdout(output):
            check.main([])
        self.assertIn("Plan only", output.getvalue())

    def test_check_reports_only_scoped_metadata_never_claims_live_automatic_protection(self):
        with patch.object(check.setup, "azure", side_effect=self.fake()) as azure:
            result = check.inspect()
        self.assertTrue(result["readOnly"])
        self.assertTrue(result["controllerAlertConfigurationPresent"])
        self.assertTrue(result["controllerAlertTenantMatches"])
        self.assertEqual(result["appServicesDefenderTier"], "Standard")
        self.assertEqual(result["enabledExactTargetSecurityRuleCandidates"], 1)
        self.assertFalse(result["automaticProtectionVerified"])
        self.assertNotIn("synthetic-not-output", json.dumps(result))
        self.assertNotIn(TENANT, json.dumps(result))
        for call in azure.call_args_list:
            self.assertTrue(any(word in call.args[0] for word in ("show", "list")))
            self.assertFalse(any(word in call.args[0] for word in ("create", "set", "start", "stop", "delete", "update")))

    def test_missing_source_or_unreadable_pricing_is_unknown_and_never_enables_a_plan(self):
        with patch.object(check.setup, "azure", side_effect=self.fake(configured=False, unknown=True)):
            result = check.inspect()
        self.assertFalse(result["controllerAlertConfigurationPresent"])
        self.assertIsNone(result["controllerAlertTenantMatches"])
        self.assertEqual(result["appServicesDefenderTier"], "Unknown")
        self.assertIsNone(result["enabledExactTargetSecurityRuleCandidates"])
        self.assertNotIn("Private diagnostic", json.dumps(result))

    def test_other_target_or_unexpected_secret_field_is_refused(self):
        for fake in (self.fake(wrong_target=True), self.fake(unexpected_setting=True)):
            with patch.object(check.setup, "azure", side_effect=fake):
                with self.assertRaises(check.setup.SetupError) as error:
                    check.inspect()
                self.assertNotIn("never-print-this", str(error.exception))

    def test_rule_candidates_are_not_security_decisions_and_unrecognized_shapes_are_safe(self):
        self.assertFalse(check.has_security_category(None))
        self.assertFalse(check.has_security_category({"allOf": None}))
        self.assertFalse(check.has_security_category({"allOf": "Security"}))
        self.assertTrue(check.has_security_category({"anyOf": [{"field": "category", "equals": "Security"}]}))


if __name__ == "__main__":
    unittest.main()
