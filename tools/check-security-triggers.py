#!/usr/bin/env python3
"""Read-only project-scoped preflight for the automatic lockdown connection."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("manual_control_setup", Path(__file__).with_name("setup-manual-controls.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

CONTROLLER = "budget-security-77hl2mdzm5osq"
PUBLIC_SETTINGS = ["SERVICE_ROLE", "BUDGET_FUNCTION_RESOURCE_ID", "ALERT_AUTH_ISSUER",
                   "ALERT_AUTH_AUDIENCE", "ALERT_AUTH_TENANT_ID", "ALERT_ALLOWED_CALLER_IDS",
                   "ALERT_ALLOWED_RULE_IDS", "ALERT_ALLOWED_MONITORING_SERVICES"]
ALERT_SETTINGS = PUBLIC_SETTINGS[2:]


def has_security_category(condition, depth=0):
    """Identify candidates for review, never authorize an alert or a shutdown."""
    if depth > 8 or not isinstance(condition, dict):
        return False
    if str(condition.get("field", "")).lower() == "category" and condition.get("equals") == "Security":
        return True
    for key in ("allOf", "anyOf"):
        items = condition.get(key)
        if isinstance(items, list) and any(has_security_category(item, depth + 1) for item in items[:100]):
            return True
    return False


def inspect():
    account = setup.azure(["account", "show", "--subscription", setup.SUBSCRIPTION])
    tenant = setup.guid(account.get("tenantId") if isinstance(account, dict) else None)
    if not isinstance(account, dict) or account.get("id") != setup.SUBSCRIPTION:
        raise setup.SetupError("The expected project subscription was not selected.")
    deployment = setup.azure(["deployment", "group", "show", "--name", "budget-lockdown",
                              "--resource-group", setup.BUDGET_GROUP, "--subscription", setup.SUBSCRIPTION,
                              "--query", "properties.outputs"])
    def output(name):
        value = deployment.get(name) if isinstance(deployment, dict) else None
        return value.get("value") if isinstance(value, dict) else None
    if output("budgetFunctionResourceId") != setup.BUDGET_ID or output("functionAppName") != CONTROLLER:
        raise setup.SetupError("The existing lockdown deployment did not match the approved project resources.")

    # Filter in Azure CLI before capturing output. Never print/capture the rest
    # of the controller's application settings, signed endpoints or credentials.
    names = " || ".join("name=='" + name + "'" for name in PUBLIC_SETTINGS)
    items = setup.azure(["functionapp", "config", "appsettings", "list", "--name", CONTROLLER,
                         "--resource-group", setup.BUDGET_GROUP, "--subscription", setup.SUBSCRIPTION,
                         "--query", "[?" + names + "].{name:name,value:value}"])
    if not isinstance(items, list) or any(not isinstance(item, dict) or item.get("name") not in PUBLIC_SETTINGS for item in items):
        raise setup.SetupError("The controller returned unexpected configuration fields. No configuration values were printed.")
    settings = {item["name"]: item.get("value") for item in items}
    if len(settings) != len(items) or settings.get("SERVICE_ROLE") != "security-controller" or settings.get("BUDGET_FUNCTION_RESOURCE_ID") != setup.BUDGET_ID:
        raise setup.SetupError("The controller role or its approved Budget target did not match.")
    configured = all(isinstance(settings.get(name), str) and bool(settings[name].strip()) for name in ALERT_SETTINGS)
    tenant_matches = settings.get("ALERT_AUTH_TENANT_ID") == tenant if configured else None

    # AppServices pricing is subscription-level metadata. Reading it neither
    # changes a plan nor reads security-alert contents or financial records.
    try:
        pricing = setup.azure(["security", "pricing", "show", "--name", "AppServices",
                               "--subscription", setup.SUBSCRIPTION, "--query", "{tier:pricingTier}"])
        tier = pricing.get("tier") if isinstance(pricing, dict) else None
        tier = tier if tier in ("Free", "Standard") else "Unknown"
    except setup.SetupError:
        tier = "Unknown"

    try:
        rules = setup.azure(["monitor", "activity-log", "alert", "list", "--resource-group", setup.BUDGET_GROUP,
                             "--subscription", setup.SUBSCRIPTION,
                             "--query", "[].{enabled:enabled,scopes:scopes,condition:condition}"])
        if not isinstance(rules, list) or len(rules) > 1000:
            raise setup.SetupError("Alert-rule metadata was not recognized.")
        candidates = sum(1 for rule in rules if isinstance(rule, dict) and rule.get("enabled") is True
                         and isinstance(rule.get("scopes"), list)
                         and any(isinstance(scope, str) and scope.lower() == setup.BUDGET_ID.lower() for scope in rule["scopes"])
                         and has_security_category(rule.get("condition")))
    except (setup.SetupError, TypeError, ValueError):
        candidates = None
    return {"readOnly": True, "projectResourcesVerified": True,
            "controllerAlertConfigurationPresent": configured,
            "controllerAlertTenantMatches": tenant_matches,
            "appServicesDefenderTier": tier,
            "enabledExactTargetSecurityRuleCandidates": candidates,
            "automaticProtectionVerified": False,
            "nextStep": "Review the real security-alert source, exact rule and dedicated adapter identity before activation."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Read existing project metadata in your own Azure Cloud Shell; never change resources.")
    args = parser.parse_args(argv)
    if not args.check:
        print("Plan only. No Azure access or changes performed.")
        print("The check reads the existing Budget controller's public alert settings, AppServices Defender pricing tier, and exact-target security-rule candidates.")
        print("It never reads financial records, passwords, actual alert payloads or secret settings; it does not enable paid plans, register triggers, or stop/start the service.")
        print("Run --check in your own Azure Cloud Shell. Only the fixed safe summary should be shared.")
        return
    print(json.dumps(inspect(), indent=2))


if __name__ == "__main__":
    try:
        main()
    except setup.SetupError:
        print("Security-trigger preflight could not verify this project's configuration. Check the current Azure subscription and read permissions; no raw diagnostics or secrets were printed.", file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print("Security-trigger preflight stopped safely. No resource or service state was changed; no raw diagnostics were printed.", file=sys.stderr)
        raise SystemExit(1)
