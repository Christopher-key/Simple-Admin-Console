#!/usr/bin/env python3
"""Connect manual controls from a trusted Azure Cloud Shell. Never use real credentials in Codex."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

SUBSCRIPTION = "70620dac-9725-46a9-b2c6-f02a9c1e31df"
ADMIN_GROUP = "SimpleProdcutGroup"
ADMIN_HOST = "happy-water-081843810.4.azurestaticapps.net"
BUDGET_GROUP = "Simpleudget_group"
BUDGET_ID = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + BUDGET_GROUP + "/providers/Microsoft.Web/sites/simplebudget-q5q2a6ddopmq4"
GRAPH = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
DAYS = 90
POWER_ACTIONS = ["Microsoft.Web/sites/read", "Microsoft.Web/sites/start/action", "Microsoft.Web/sites/stop/action"]
BLOB_ACTIONS = ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"]
CONTROL_SETTINGS = ["BUDGET_CONTROL_BLOB_URL", "BUDGET_CONTROL_TENANT_ID", "BUDGET_CONTROL_CLIENT_ID", "BUDGET_CONTROL_CLIENT_SECRET", "BUDGET_FUNCTION_RESOURCE_ID"]
# Blob read includes the list suboperation: explicitly exclude it as well as
# requiring the exact blob path. The assignment is additionally container-scoped.
BLOB_CONDITION = "((!(ActionMatches{'" + BLOB_ACTIONS[0] + "'}) AND !(ActionMatches{'" + BLOB_ACTIONS[1] + "'})) OR (!(SubOperationMatches{'Blob.List'}) AND @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringEquals 'lockdown.json'))"


class SetupError(Exception):
    pass


def guid(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):
        raise SetupError("Azure returned an invalid identity identifier.")
    return str(uuid.UUID(value))


def azure(arguments, *, output="json", allow_missing=False):
    """Capture CLI output privately; raw errors can contain credentials."""
    command = ["az", *arguments, "--only-show-errors", "--output", output]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=55)
    except (OSError, subprocess.TimeoutExpired):
        raise SetupError("Azure CLI could not complete this step. Run in your own Azure Cloud Shell and check Portal activity.") from None
    if result.returncode:
        match = re.search(r"\b(ResourceNotFound|AuthorizationFailed|Authorization_RequestDenied|Forbidden|RequestDisallowedByPolicy|RoleDefinitionDoesNotExist|PrincipalNotFound|BadRequest)\b", result.stderr)
        code = match.group(1) if match else "operation rejected"
        if allow_missing and code in {"ResourceNotFound", "RoleDefinitionDoesNotExist"}:
            return None
        raise SetupError("Azure returned " + code + ". Check Entra application permissions and scoped Azure role-assignment rights. No raw diagnostic was printed.")
    if output == "none":
        return None
    try:
        return json.loads(result.stdout)
    except (TypeError, ValueError):
        raise SetupError("Azure returned an unrecognized result. No raw response was printed.") from None


def private_json_request(method, url, value):
    """Neither credentials nor current application settings enter process arguments."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", prefix="simple-manual-control-", suffix=".json", delete=False) as handle:
            path = Path(handle.name)
            os.chmod(path, 0o600)
            json.dump(value, handle)
        return azure(["rest", "--method", method, "--url", url,
                      "--headers", "Content-Type=application/json", "--body", "@" + str(path)])
    finally:
        if path is not None:
            path.unlink(missing_ok=True)


def settings(site):
    result = azure(["staticwebapp", "appsettings", "list", "--name", site["name"],
                    "--resource-group", ADMIN_GROUP, "--subscription", SUBSCRIPTION])
    value = result.get("properties") if isinstance(result, dict) else None
    if not isinstance(value, dict):
        raise SetupError("Existing administrator settings were not recognized; refusing to replace them.")
    return value


def put_settings(site, updates):
    # Reread immediately before PUT so enrollment settings and unrelated values
    # are preserved. Do not run concurrent Portal/settings changes during setup.
    current = settings(site)
    current.update(updates)
    private_json_request("PUT", ARM + site["id"] + "/config/appsettings?api-version=2023-12-01", {"properties": current})


def discover():
    account = azure(["account", "show", "--subscription", SUBSCRIPTION])
    if not isinstance(account, dict) or guid(account.get("id")) != SUBSCRIPTION:
        raise SetupError("Use the existing Simple Budget Azure subscription.")
    tenant = guid(account.get("tenantId"))
    # Graph/az ad follow the active CLI tenant, even when ARM commands name a
    # subscription explicitly. Refuse a mismatch before creating any identity.
    active = azure(["account", "show"])
    if not isinstance(active, dict) or guid(active.get("tenantId")) != tenant:
        raise SetupError("The active Azure CLI tenant differs from the Budget subscription. Run az account set --subscription " + SUBSCRIPTION + " in your own Cloud Shell, then retry.")
    sites = azure(["staticwebapp", "list", "--resource-group", ADMIN_GROUP, "--subscription", SUBSCRIPTION])
    matches = [site for site in sites if isinstance(site, dict) and site.get("defaultHostname") == ADMIN_HOST] if isinstance(sites, list) else []
    if len(matches) != 1:
        raise SetupError("The exact administrator website was not found in SimpleProdcutGroup.")
    site = matches[0]
    prefix = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + ADMIN_GROUP + "/providers/Microsoft.Web/staticSites/"
    if not isinstance(site.get("id"), str) or not site["id"].startswith(prefix) or "/" in site["id"][len(prefix):] or not site["id"][len(prefix):]:
        raise SetupError("The administrator resource identity did not match this deployment.")
    deployment = azure(["deployment", "group", "show", "--name", "budget-lockdown", "--resource-group", BUDGET_GROUP, "--subscription", SUBSCRIPTION])
    outputs = deployment.get("properties", {}).get("outputs", {}) if isinstance(deployment, dict) else {}
    def output(name):
        item = outputs.get(name)
        return item.get("value") if isinstance(item, dict) else None
    if output("budgetFunctionResourceId") != BUDGET_ID:
        raise SetupError("The lockdown deployment does not target the approved Budget API.")
    storage_id = output("controlStorageAccountId")
    prefix = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + BUDGET_GROUP + "/providers/Microsoft.Storage/storageAccounts/"
    if not isinstance(storage_id, str) or not storage_id.startswith(prefix) or not re.fullmatch(r"[a-z0-9]{3,24}", storage_id[len(prefix):]):
        raise SetupError("The existing independent security storage was not recognized.")
    blob_url = "https://" + storage_id[len(prefix):] + ".blob.core.windows.net/service-control/lockdown.json"
    if output("controlBlobUrl") != blob_url:
        raise SetupError("The lockdown deployment did not identify the exact security-control blob.")
    storage = azure(["storage", "account", "show", "--ids", storage_id, "--subscription", SUBSCRIPTION])
    if not isinstance(storage, dict) or storage.get("allowBlobPublicAccess") is not False or storage.get("allowSharedKeyAccess") is not False:
        raise SetupError("Existing security storage must remain private with shared-key access disabled.")
    return site, tenant, blob_url, storage_id + "/blobServices/default/containers/service-control"


def app_identity(site, tenant, existing_settings):
    marker = hashlib.sha256(site["id"].lower().encode()).hexdigest()[:24]
    name = "simple-admin-manual-" + marker
    tags = ["simple-admin-manual-controls-v1", "admin-site-" + marker]
    user = azure(["ad", "signed-in-user", "show"])
    owner = guid(user.get("id") if isinstance(user, dict) else None)
    prior_id = existing_settings.get("BUDGET_CONTROL_CLIENT_ID")
    if prior_id:
        app = azure(["ad", "app", "show", "--id", guid(prior_id)])
    else:
        apps = azure(["ad", "app", "list", "--filter", "displayName eq '" + name + "'"])
        if not isinstance(apps, list) or len(apps) > 1:
            raise SetupError("The dedicated manual-control application is ambiguous. Review Entra applications before retrying.")
        if apps:
            app = apps[0]
        else:
            app = private_json_request("POST", GRAPH + "/applications", {
                "displayName": name, "signInAudience": "AzureADMyOrg", "tags": tags,
                "owners@odata.bind": [GRAPH + "/directoryObjects/" + owner],
            })
    if not isinstance(app, dict) or app.get("displayName") != name or sorted(app.get("tags", [])) != sorted(tags) or app.get("signInAudience") != "AzureADMyOrg":
        raise SetupError("The existing Entra application deployment markers do not match this administrator website.")
    app_id, object_id = guid(app.get("appId")), guid(app.get("id"))
    if prior_id and app_id != guid(prior_id):
        raise SetupError("The Entra application does not match the previously pinned control identity.")
    owners = azure(["ad", "app", "owner", "list", "--id", object_id])
    if not isinstance(owners, list) or len(owners) != 1 or not isinstance(owners[0], dict) or guid(owners[0].get("id")) != owner:
        raise SetupError("The dedicated application must be owned only by the currently signed-in operator. Review Entra owners before continuing.")
    # No delegated/API permissions are needed; this identity uses Azure RBAC only.
    if app.get("requiredResourceAccess"):
        raise SetupError("The dedicated control application has unexpected API permissions. Review it in Entra before continuing.")
    if app.get("keyCredentials"):
        raise SetupError("The dedicated control application has unexpected certificate credentials. Review Entra before continuing.")
    passwords = app.get("passwordCredentials", [])
    if not isinstance(passwords, list) or any(not isinstance(item, dict) or item.get("displayName") != name for item in passwords):
        raise SetupError("The dedicated control application has an unexpected password credential. No credential was deleted.")
    for item in passwords:
        guid(item.get("keyId"))
    if not prior_id and passwords:
        raise SetupError("An unpinned same-name application already has credentials. Review and remove the unused application in Entra before retrying; it was not adopted.")
    federated = azure(["rest", "--method", "GET", "--url", GRAPH + "/applications/" + object_id + "/federatedIdentityCredentials"])
    if not isinstance(federated, dict) or federated.get("value") != [] or federated.get("@odata.nextLink"):
        raise SetupError("The dedicated application has unexpected federated credentials or an unreadable credential list. Review Entra before continuing.")
    principals = azure(["ad", "sp", "list", "--filter", "appId eq '" + app_id + "'"])
    if not isinstance(principals, list) or len(principals) > 1:
        raise SetupError("The dedicated service principal is ambiguous.")
    principal = principals[0] if principals else private_json_request("POST", GRAPH + "/servicePrincipals", {"appId": app_id})
    if principal.get("appId") != app_id or principal.get("appOwnerOrganizationId") != tenant or principal.get("servicePrincipalType") != "Application":
        raise SetupError("The service principal tenant or application did not match.")
    if principal.get("accountEnabled") is not True:
        raise SetupError("The dedicated control service principal is disabled. Review the reason before enabling it in Entra.")
    principal_id = guid(principal.get("id"))
    if principal.get("keyCredentials") or principal.get("passwordCredentials"):
        raise SetupError("The dedicated service principal has unexpected direct credentials. Review Entra before continuing.")
    principal_owners = azure(["ad", "sp", "owner", "list", "--id", principal_id])
    if not isinstance(principal_owners, list) or len(principal_owners) > 1 or any(not isinstance(item, dict) or guid(item.get("id")) != owner for item in principal_owners):
        raise SetupError("The dedicated service principal has an unexpected owner. Review Entra before continuing.")
    return app_id, object_id, principal_id, name, passwords


def role_spec(name, actions, data_actions):
    return {
        "roleName": name,
        "description": "Simple Admin Console manual Budget control only. No budget records, secrets, code, settings, role changes, or deletes.",
        "type": "CustomRole",
        "assignableScopes": ["/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + BUDGET_GROUP],
        "permissions": [{"actions": actions, "notActions": [], "dataActions": data_actions, "notDataActions": []}],
    }


def grant_roles(principal_id, container_id, marker):
    group_id = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + BUDGET_GROUP
    for suffix, scope, actions, data_actions, condition in [
        ("power", BUDGET_ID, POWER_ACTIONS, [], None),
        ("gate", container_id, [], BLOB_ACTIONS, BLOB_CONDITION),
    ]:
        role_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "simple-admin-manual-v1:" + group_id + ":" + suffix))
        role_id = "/subscriptions/" + SUBSCRIPTION + "/providers/Microsoft.Authorization/roleDefinitions/" + role_uuid
        specification = role_spec("Simple Admin manual Budget " + suffix, actions, data_actions)
        # Deterministic definitions are compared before reuse. Never broaden or
        # overwrite an existing role used by another operator or service.
        old = azure(["rest", "--method", "GET", "--url", ARM + role_id + "?api-version=2022-04-01"], allow_missing=True)
        if old is None:
            private_json_request("PUT", ARM + role_id + "?api-version=2022-04-01", {"properties": specification})
        elif not isinstance(old, dict) or not isinstance(old.get("properties"), dict) or any(old["properties"].get(key) != value for key, value in specification.items()):
            raise SetupError("An existing manual-control role has unexpected permissions. No role definition was overwritten.")
        assignment_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "simple-admin-manual-v1:" + marker + ":" + principal_id + ":" + scope))
        assignment_url = ARM + scope + "/providers/Microsoft.Authorization/roleAssignments/" + assignment_uuid + "?api-version=2022-04-01"
        properties = {"roleDefinitionId": role_id, "principalId": principal_id, "principalType": "ServicePrincipal"}
        if condition:
            properties.update({"conditionVersion": "2.0", "condition": condition})
        # PUT of an existing matching deterministic assignment is idempotent.
        private_json_request("PUT", assignment_url, {"properties": properties})


def add_credential(object_id, name):
    expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = private_json_request("POST", GRAPH + "/applications/" + object_id + "/addPassword", {
        "passwordCredential": {"displayName": name, "endDateTime": expiry},
    })
    if not isinstance(result, dict) or not isinstance(result.get("secretText"), str) or not 16 <= len(result["secretText"]) <= 2048:
        raise SetupError("Entra did not return the new control credential. No raw response was printed.")
    return result["secretText"], guid(result.get("keyId")), expiry


def remove_credential(object_id, key_id):
    private_json_request("POST", GRAPH + "/applications/" + object_id + "/removePassword", {"keyId": guid(key_id)})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Connect only the explicit manual controls; default shows a plan without Azure access.")
    args = parser.parse_args(argv)
    if not args.apply:
        print("Plan only. No Azure resources, application settings, account state or control record were read or changed.")
        print("Connect https://" + ADMIN_HOST + " to the existing Budget maintenance gate and API start/stop operations.")
        print("Create/reuse one dedicated single-tenant Entra application and service principal; no API/delegated permissions.")
        print("Grant only sites/read, sites/start/action, sites/stop/action at the exact Budget Function App.")
        print("Grant blob read/write at the existing service-control container, with an ABAC condition allowing only lockdown.json and excluding Blob.List.")
        print("Keep shared-key access disabled. No storage keys, SAS, budget data, API settings, code, or account records are used.")
        print("Runtime credentials stay in the admin managed API's encrypted settings; rotate every 90 days by repeating --apply.")
        print("Requires Entra application creation/ownership and Azure Owner or scoped custom-role/role-assignment administrator rights.")
        print("No new compute, database, or storage account. Existing Azure/API/storage request charges may apply.")
        print("Review MANUAL-CONTROLS.md, then run --apply in your own Azure Cloud Shell. No shutdown or reopen occurs during setup.")
        return

    os.umask(0o077)
    stage = "discover the existing administrator and security resources"
    credential_id = application_id = None
    connected = False
    try:
        site, tenant, blob_url, container_id = discover()
        print("Verified the exact administrator site and existing independent security storage.")
        stage = "create or verify the dedicated Entra control identity"
        prior_settings = settings(site)
        app_id, application_id, principal_id, name, old_credentials = app_identity(site, tenant, prior_settings)
        print("Dedicated single-tenant control identity verified.")
        if not prior_settings.get("BUDGET_CONTROL_CLIENT_ID"):
            # Pin a vetted, credential-free application's public identity before
            # issuing a secret. Interrupted setup can then safely verify/reuse it;
            # an unrelated same-name app with credentials is never bootstrapped.
            stage = "pin the vetted public control identity"
            put_settings(site, {"BUDGET_CONTROL_CLIENT_ID": app_id, "BUDGET_CONTROL_TENANT_ID": tenant})
        stage = "grant exact maintenance-gate and API power permissions"
        grant_roles(principal_id, container_id, name)
        print("Scoped control permissions configured. Azure permission propagation may take several minutes.")
        stage = "create the new private runtime credential"
        secret, credential_id, expiry = add_credential(application_id, name)
        stage = "connect the administrator managed API settings"
        put_settings(site, {
            "BUDGET_CONTROL_BLOB_URL": blob_url,
            "BUDGET_CONTROL_TENANT_ID": tenant,
            "BUDGET_CONTROL_CLIENT_ID": app_id,
            "BUDGET_CONTROL_CLIENT_SECRET": secret,
            "BUDGET_FUNCTION_RESOURCE_ID": BUDGET_ID,
        })
        secret = None
        connected = True
        stage = "remove superseded tool-created runtime credentials"
        # Never remove other credential names or delete credentials until the
        # replacement settings write has succeeded.
        for old in old_credentials:
            if isinstance(old, dict) and old.get("displayName") == name and old.get("keyId") != credential_id:
                remove_credential(application_id, old.get("keyId"))
        print("Manual controls connected. No shutdown, reopen, automatic trigger, or budget-data access was performed.")
        print("Control credential expires: " + expiry + ". Repeat this same --apply command before that date to renew.")
        print("Open https://" + ADMIN_HOST + "/ and sign in, then refresh service status. A successful status check confirms runtime access.")
    except SetupError as error:
        # If settings PUT was rejected, its result might be ambiguous: retain
        # the newly issued credential so a committed write does not break.
        # A later successful rerun removes all superseded tool-created keys.
        suffix = " Previous credentials were retained; retry --apply after checking Portal." if credential_id and not connected else ""
        raise SetupError("Stopped at: " + stage + ". " + str(error) + suffix) from None


if __name__ == "__main__":
    try:
        main()
    except SetupError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("Setup cancelled. Inspect Portal state before retrying; no credentials were printed.", file=sys.stderr)
        raise SystemExit(130)
    except Exception:
        print("Setup stopped unexpectedly. Inspect Azure Portal before retrying; credentials and raw diagnostics were not printed.", file=sys.stderr)
        raise SystemExit(1)
