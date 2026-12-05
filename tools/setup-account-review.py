#!/usr/bin/env python3
"""Connect account archive review in your private Azure Cloud Shell; default is an offline plan."""

import argparse
import base64
import copy
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid


def _load(filename, name):
    specification = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


login = _load("setup-admin-login.py", "account_review_login")
manual = _load("setup-manual-controls.py", "account_review_manual")
SetupError = login.SetupError
SUBSCRIPTION = manual.SUBSCRIPTION
ADMIN_GROUP, ADMIN_HOST = manual.ADMIN_GROUP, manual.ADMIN_HOST
BUDGET_GROUP, BUDGET_ID, ARM = manual.BUDGET_GROUP, manual.BUDGET_ID, manual.ARM
BUDGET_NAME = BUDGET_ID.rsplit("/", 1)[1]
BUDGET_HOST = BUDGET_NAME + ".azurewebsites.net"
EVENTS_URL = "https://" + ADMIN_HOST + "/api/console/archive-events"
CONTAINER, BLOB, SAS_DAYS = "admin-notifications", "archives.json", 90
HMAC_SETTINGS = ("ARCHIVE_REVIEW_KEY", "ARCHIVE_EVENTS_KEY")
PUSH_SETTINGS = ("ADMIN_PUSH_PUBLIC_KEY", "ADMIN_PUSH_PRIVATE_KEY")
QUERY_ACTION = "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/executeQuery"
ITEM_PREFIX = "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/"
BASE_ACTIONS = ["Microsoft.DocumentDB/databaseAccounts/readMetadata"] + [ITEM_PREFIX + name for name in ("read", "create", "replace", "delete")]
METADATA_INDEXES = ("/id/?", "/state/?", "/archive/notificationPending/?")
COSMOS_API = "2024-05-15"


def azure(arguments, *, output="json", allow_missing=False, env=None):
    """Capture CLI output and sanitize failures, including signed URLs and settings."""
    try:
        result = subprocess.run(["az", *arguments, "--only-show-errors", "--output", output],
                                capture_output=True, text=True, check=False, timeout=55, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise SetupError("Azure CLI could not complete this step. Use your private Azure Cloud Shell and inspect Portal activity.") from None
    if result.returncode:
        match = re.search(r"\b(ResourceNotFound|StorageAccountNotFound|AuthorizationFailed|Forbidden|AuthenticationFailed|Conflict|RequestDisallowedByPolicy|BadRequest)\b", result.stderr)
        code = match.group(1) if match else "operation rejected"
        if allow_missing and code in {"ResourceNotFound", "StorageAccountNotFound"}:
            return None
        raise SetupError("Azure returned " + code + ". No credentials or raw diagnostics were printed.")
    if output == "none":
        return None
    if output == "tsv":
        return result.stdout.strip()
    try:
        return json.loads(result.stdout)
    except (TypeError, ValueError):
        raise SetupError("Azure returned an unrecognized response. No raw response was printed.") from None


def private_json_request(method, url, value):
    """Secret-bearing request bodies only enter a removed, mode-0600 JSON file."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", prefix="simple-account-review-", suffix=".json", delete=False) as handle:
            path = Path(handle.name)
            os.chmod(path, 0o600)
            json.dump(value, handle)
        return azure(["rest", "--method", method, "--url", url,
                      "--headers", "Content-Type=application/json", "--body", "@" + str(path)], output="none")
    finally:
        if path is not None:
            path.unlink(missing_ok=True)


def get_json(url):
    return azure(["rest", "--method", "GET", "--url", url])


def settings(resource, budget=False):
    if budget:
        value = azure(["rest", "--method", "POST", "--url", ARM + resource["id"] + "/config/appsettings/list?api-version=2023-12-01"])
    else:
        value = azure(["staticwebapp", "appsettings", "list", "--name", resource["id"].rsplit("/", 1)[1],
                       "--resource-group", ADMIN_GROUP, "--subscription", SUBSCRIPTION])
    properties = value.get("properties") if isinstance(value, dict) else None
    if not isinstance(properties, dict) or any(not isinstance(key, str) or not isinstance(item, str) for key, item in properties.items()):
        raise SetupError("Existing application settings were not recognized; refusing to replace them.")
    return properties


def put_settings(resource, updates, budget=False):
    # The settings APIs replace the entire collection. Reread immediately before
    # writing and fail if concurrent setup installed a different archive key.
    current = settings(resource, budget)
    for name in (*HMAC_SETTINGS, *PUSH_SETTINGS):
        if name in updates and name in current and current[name] != updates[name]:
            raise SetupError("An archive or push key changed during setup. No key was silently rotated; inspect private Portal settings.")
    current.update(updates)
    url = ARM + resource["id"] + "/config/appsettings?api-version=2023-12-01"
    private_json_request("PUT", url, {"properties": current})


def decoded_key(value, length):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise SetupError("An existing archive or push key has invalid encoding; no key was changed.")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error):
        raise SetupError("An existing archive or push key has invalid encoding; no key was changed.") from None
    if len(decoded) != length or login.b64url(decoded) != value:
        raise SetupError("An existing archive or push key has invalid length; no key was changed.")
    return decoded


def shared_keys(admin_settings, budget_settings):
    result = {}
    for name in HMAC_SETTINGS:
        left, right = admin_settings.get(name), budget_settings.get(name)
        if name in admin_settings:
            decoded_key(left, 32)
        if name in budget_settings:
            decoded_key(right, 32)
        if left is not None and right is not None and not secrets.compare_digest(left, right):
            raise SetupError("Archive keys differ between the applications. Refusing to rotate or overwrite them; review privately in Portal.")
        result[name] = left or right or login.b64url(secrets.token_bytes(32))
    if secrets.compare_digest(result[HMAC_SETTINGS[0]], result[HMAC_SETTINGS[1]]):
        raise SetupError("Archive review and event keys must be distinct. No key was changed.")
    return result


def push_keys(admin_settings):
    existing = any(name in admin_settings for name in PUSH_SETTINGS)
    if existing:
        if not all(name in admin_settings for name in PUSH_SETTINGS):
            raise SetupError("Only one push key exists. Refusing to replace the existing key pair.")
        public = decoded_key(admin_settings[PUSH_SETTINGS[0]], 65)
        private = decoded_key(admin_settings[PUSH_SETTINGS[1]], 32)
        if public[0] != 4 or not any(private):
            raise SetupError("Existing push keys are not an uncompressed P-256 pair; no key was changed.")
    # Existing private keys enter Node only through stdin, never process arguments.
    # Both pipes remain private and are never forwarded, including diagnostics.
    program = """const c=require('node:crypto').createECDH('prime256v1');
let input='';process.stdin.on('data',v=>input+=v);process.stdin.on('end',()=>{
try { const pair=JSON.parse(input);
if(pair){c.setPrivateKey(Buffer.from(pair.private,'base64url'));
if(c.getPublicKey(null,'uncompressed').toString('base64url')!==pair.public)process.exit(1);}
else c.generateKeys();
process.stdout.write(JSON.stringify({public:c.getPublicKey(null,'uncompressed').toString('base64url'),
private:Buffer.concat([Buffer.alloc(32),c.getPrivateKey()]).subarray(-32).toString('base64url')}));
} catch {process.exit(1);} });"""
    value = {"public": admin_settings[PUSH_SETTINGS[0]], "private": admin_settings[PUSH_SETTINGS[1]]} if existing else None
    try:
        result = subprocess.run(["node", "-e", program], input=json.dumps(value), capture_output=True, text=True, check=False, timeout=20)
        if result.returncode:
            raise ValueError()
        pair = json.loads(result.stdout)
        generated = {PUSH_SETTINGS[0]: pair["public"], PUSH_SETTINGS[1]: pair["private"]}
        public, private = decoded_key(pair["public"], 65), decoded_key(pair["private"], 32)
        if public[0] != 4 or not any(private) or existing and generated != {name: admin_settings[name] for name in PUSH_SETTINGS}:
            raise ValueError()
        return generated
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        raise SetupError("Local Node.js with P-256 crypto is required to generate or verify matching push keys. Existing keys were not rotated; no private output was printed.") from None


def check_policy():
    """Public deployment check only: no authentication, cookies, or user data."""
    request = urllib.request.Request("https://" + BUDGET_HOST + "/api/security/policy",
                                     headers={"Accept": "application/json", "Cache-Control": "no-store"}, method="GET")
    try:
        with urllib.request.build_opener(login.NoRedirect).open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError()
            body = response.read(4097)
            if len(body) > 4096:
                raise ValueError()
            policy = json.loads(body)
        if not isinstance(policy, dict) or policy.get("policyVersion") != 2 or policy.get("passwordUnlock") is not True or policy.get("archiveOnFailures") is not True:
            raise ValueError()
    except (urllib.error.URLError, OSError, ValueError, TypeError):
        raise SetupError("Budget password policy v2 is unavailable. Publish the reviewed Budget API first, then retry; setup did not change policy or application settings.") from None


def _output(outputs, name):
    value = outputs.get(name)
    return value.get("value") if isinstance(value, dict) else None


def discover():
    account = azure(["account", "show", "--subscription", SUBSCRIPTION])
    if not isinstance(account, dict) or account.get("id", "").lower() != SUBSCRIPTION:
        raise SetupError("The approved Azure subscription was not found.")
    sites = azure(["staticwebapp", "list", "--resource-group", ADMIN_GROUP, "--subscription", SUBSCRIPTION])
    matches = [site for site in sites if isinstance(site, dict) and site.get("defaultHostname") == ADMIN_HOST] if isinstance(sites, list) else []
    prefix = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + ADMIN_GROUP + "/providers/Microsoft.Web/staticSites/"
    if len(matches) != 1 or not isinstance(matches[0].get("id"), str) or not matches[0]["id"].startswith(prefix) or not re.fullmatch(r"[^/]+", matches[0]["id"][len(prefix):]):
        raise SetupError("The exact administrator website was not found in the approved resource group.")
    site = matches[0]
    budget = get_json(ARM + BUDGET_ID + "?api-version=2023-12-01")
    identity = budget.get("identity") if isinstance(budget, dict) else None
    try:
        principal = manual.guid(identity.get("principalId") if isinstance(identity, dict) else None)
    except manual.SetupError:
        raise SetupError("The approved Budget Function App has no recognized runtime identity.") from None
    if budget.get("id", "").lower() != BUDGET_ID.lower() or budget.get("properties", {}).get("defaultHostName") != BUDGET_HOST:
        raise SetupError("The Budget Function App resource or hostname did not match.")
    outputs = azure(["deployment", "group", "show", "--name", "budget-backend", "--resource-group", BUDGET_GROUP,
                     "--subscription", SUBSCRIPTION, "--query", "properties.outputs"])
    if not isinstance(outputs, dict) or _output(outputs, "functionAppName") != BUDGET_NAME or _output(outputs, "apiBaseUrl") != "https://" + BUDGET_HOST:
        raise SetupError("The existing budget-backend deployment does not identify the approved API.")
    if _output(outputs, "functionPrincipalId") != principal:
        raise SetupError("The Budget runtime identity differs from its deployment. Review the deployment before granting query permission.")
    endpoint = _output(outputs, "cosmosEndpoint")
    match = re.fullmatch(r"https://([a-z0-9-]+)\.documents\.azure\.com(?::443)?/?", endpoint or "")
    database, container = _output(outputs, "cosmosDatabaseName"), _output(outputs, "cosmosContainerName")
    if not match or database != "budget" or container != "accounts":
        raise SetupError("The existing Budget Cosmos endpoint or metadata container was not recognized.")
    cosmos_id = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + BUDGET_GROUP + "/providers/Microsoft.DocumentDB/databaseAccounts/" + match.group(1)
    return site, budget, {"id": cosmos_id, "principal": principal, "database": database, "container": container, "endpoint": endpoint}


def runtime_config(cosmos):
    return {"COSMOS_ENDPOINT": cosmos["endpoint"], "DATABASE_NAME": cosmos["database"], "CONTAINER_NAME": cosmos["container"]}


def verify_runtime_settings(budget_settings, cosmos):
    for name, expected in runtime_config(cosmos).items():
        actual = budget_settings.get(name)
        if name == "COSMOS_ENDPOINT":
            if not isinstance(actual, str) or actual.rstrip("/").lower() != expected.rstrip("/").lower():
                raise SetupError("Budget runtime settings differ from its deployment; no permission or settings changes were applied.")
        elif actual != expected:
            raise SetupError("Budget runtime settings differ from its deployment; no permission or settings changes were applied.")


def review_cosmos(cosmos):
    """Inspect ARM configuration only. This never executes a document query."""
    account = get_json(ARM + cosmos["id"] + "?api-version=" + COSMOS_API)
    if not isinstance(account, dict) or account.get("id", "").lower() != cosmos["id"].lower():
        raise SetupError("The deployed Cosmos account identity did not match.")
    cosmos_id = account["id"]
    container_scope = cosmos_id + "/dbs/" + cosmos["database"] + "/colls/" + cosmos["container"]
    assignments = get_json(ARM + cosmos_id + "/sqlRoleAssignments?api-version=" + COSMOS_API)
    if not isinstance(assignments, dict) or not isinstance(assignments.get("value"), list) or assignments.get("nextLink"):
        raise SetupError("Cosmos role assignments could not be inspected completely.")
    if any(not isinstance(item, dict) or not isinstance(item.get("properties"), dict) or
           not isinstance(item["properties"].get("principalId"), str) or not isinstance(item["properties"].get("roleDefinitionId"), str)
           for item in assignments["value"]):
        raise SetupError("Cosmos role assignments were not recognized completely; no role was changed.")
    runtime_assignments = [item["properties"] for item in assignments["value"] if item["properties"]["principalId"].lower() == cosmos["principal"].lower()]
    if len(runtime_assignments) != 1 or runtime_assignments[0].get("scope", "").lower() != container_scope.lower():
        raise SetupError("The Budget runtime must have exactly its existing container-scoped Cosmos assignment. No assignment was changed.")
    role_id = runtime_assignments[0].get("roleDefinitionId")
    # ARM/Bicep guid() uses this published namespace and a '-' joined input.
    role_guid = str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"), cosmos_id + "-budget-point-reads-atomic-writes"))
    expected_id = cosmos_id + "/sqlRoleDefinitions/" + role_guid
    if not isinstance(role_id, str) or role_id.lower() != expected_id.lower():
        raise SetupError("The Budget runtime role is not the existing deployment's deterministic item role. No role was changed.")
    role_assignments = [item.get("properties", {}) for item in assignments["value"] if isinstance(item, dict) and
                        isinstance(item.get("properties"), dict) and isinstance(item["properties"].get("roleDefinitionId"), str) and
                        item["properties"]["roleDefinitionId"].lower() == expected_id.lower()]
    if len(role_assignments) != 1:
        raise SetupError("The existing Budget runtime role is shared by another assignment. No other principal may receive query permission.")
    role_url = ARM + role_id + "?api-version=" + COSMOS_API
    role = get_json(role_url)
    properties = role.get("properties") if isinstance(role, dict) else None
    if not isinstance(properties, dict) or properties.get("roleName") != "Budget point reads and atomic item writes" or properties.get("type") != "CustomRole" or properties.get("assignableScopes") != [cosmos_id]:
        raise SetupError("The existing Budget Cosmos role identity or scope is unexpected; no role was changed.")
    permissions = properties.get("permissions")
    if not isinstance(permissions, list) or len(permissions) != 1 or not isinstance(permissions[0], dict):
        raise SetupError("The existing Budget Cosmos role permissions are unexpected; no role was changed.")
    permission = permissions[0]
    actions = permission.get("dataActions")
    if (set(permission) - {"dataActions", "notDataActions"} or permission.get("notDataActions") not in (None, []) or
            not isinstance(actions, list) or any(not isinstance(action, str) for action in actions) or len(actions) != len(set(actions)) or
            set(actions) not in (set(BASE_ACTIONS), set(BASE_ACTIONS + [QUERY_ACTION]))):
        raise SetupError("The existing Budget Cosmos role has unexpected permissions; no role was changed.")
    new_role = copy.deepcopy(properties)
    if QUERY_ACTION not in actions:
        new_role["permissions"][0]["dataActions"].append(QUERY_ACTION)
    container_url = ARM + cosmos_id + "/sqlDatabases/" + cosmos["database"] + "/containers/" + cosmos["container"] + "?api-version=" + COSMOS_API
    configured = get_json(container_url)
    old = configured.get("properties") if isinstance(configured, dict) else None
    resource = old.get("resource") if isinstance(old, dict) else None
    if not isinstance(resource, dict) or resource.get("id") != cosmos["container"] or resource.get("partitionKey", {}).get("paths") != ["/ownerId"]:
        raise SetupError("The Budget container configuration was not recognized; no index was changed.")
    indexing = resource.get("indexingPolicy")
    if not isinstance(indexing, dict) or indexing.get("indexingMode") != "consistent" or not isinstance(indexing.get("includedPaths"), list):
        raise SetupError("The existing consistent indexing policy was not recognized; no index was changed.")
    new_properties = copy.deepcopy(old)
    included = new_properties["resource"]["indexingPolicy"]["includedPaths"]
    existing_paths = {item.get("path") for item in included if isinstance(item, dict)}
    for path in METADATA_INDEXES:
        if path not in existing_paths:
            included.append({"path": path})
    changed = new_properties != old
    # These server-generated document fields are not writable configuration.
    for name in ("_rid", "_ts", "_etag", "_self", "_attachments"):
        new_properties["resource"].pop(name, None)
    return (role_url, {"properties": new_role}, QUERY_ACTION not in actions,
            container_url, {"properties": new_properties}, changed, copy.deepcopy(properties), copy.deepcopy(old))


def apply_cosmos(plan):
    role_url, role, role_changed, container_url, container, indexes_changed, previous_role, previous_container = plan
    if role_changed:
        if get_json(role_url).get("properties") != previous_role:
            raise SetupError("The Budget runtime role changed during setup; no role was overwritten. Retry without concurrent Azure configuration changes.")
        private_json_request("PUT", role_url, role)
    if indexes_changed:
        if get_json(container_url).get("properties") != previous_container:
            raise SetupError("Budget metadata indexing changed during setup; no container configuration was overwritten. Retry without concurrent Azure configuration changes.")
        private_json_request("PUT", container_url, container)


def review_storage(site):
    marker = hashlib.sha256(site["id"].lower().encode("utf-8")).hexdigest()[:20]
    name = "sadm" + marker
    storage = azure(["storage", "account", "show", "--name", name, "--resource-group", ADMIN_GROUP,
                     "--subscription", SUBSCRIPTION], allow_missing=True)
    expected_id = "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/" + ADMIN_GROUP + "/providers/Microsoft.Storage/storageAccounts/" + name
    if (not isinstance(storage, dict) or storage.get("id", "").lower() != expected_id.lower() or
            storage.get("tags", {}).get("app") != "Simple-Admin-Console" or storage.get("tags", {}).get("admin-site") != marker or
            storage.get("allowBlobPublicAccess") is not False or storage.get("allowSharedKeyAccess") is not True or
            storage.get("enableHttpsTrafficOnly", storage.get("supportsHttpsTrafficOnly")) is not True):
        raise SetupError("The existing dedicated administrator authentication storage is missing or its ownership/privacy differs. Complete ADMIN-LOGIN.md first; no storage policy was weakened.")
    return name


def initialize_inbox(url):
    # Only create the exact empty blob. An existing inbox is neither read nor
    # replaced; account metadata is never printed or downloaded by setup.
    state = {"schemaVersion": 1, "accounts": [], "events": [], "subscriptions": []}
    request = urllib.request.Request(url, method="PUT", data=json.dumps(state, separators=(",", ":")).encode(),
                                     headers={"x-ms-version": "2023-11-03", "x-ms-blob-type": "BlockBlob", "Content-Type": "application/json", "If-None-Match": "*"})
    try:
        with urllib.request.build_opener(login.NoRedirect).open(request, timeout=20):
            pass
    except urllib.error.HTTPError as error:
        code = error.headers.get("x-ms-error-code") if error.headers else None
        if error.code == 412 and code == "ConditionNotMet" or error.code == 409 and code == "BlobAlreadyExists":
            return  # Existing inbox, deliberately not read or overwritten.
        raise SetupError("Private notification storage rejected initialization. No signed URL was printed.") from None
    except (urllib.error.URLError, OSError):
        raise SetupError("Private notification storage could not be reached. No signed URL was printed.") from None


def configure_inbox(storage_name):
    keys = azure(["storage", "account", "keys", "list", "--account-name", storage_name,
                  "--resource-group", ADMIN_GROUP, "--subscription", SUBSCRIPTION])
    key = next((item.get("value") for item in keys if isinstance(item, dict) and item.get("keyName") == "key1"), None) if isinstance(keys, list) else None
    if not isinstance(key, str) or not key:
        raise SetupError("Azure did not return the dedicated admin-storage signing credential.")
    environment = {name: value for name, value in os.environ.items() if not name.startswith("AZURE_STORAGE_")}
    environment["AZURE_STORAGE_KEY"] = key
    keys = key = None
    try:
        azure(["storage", "container", "create", "--account-name", storage_name, "--name", CONTAINER,
               "--public-access", "off", "--auth-mode", "key"], env=environment, output="none")
        # Refuse a pre-existing public container; never silently change its ACL.
        container = azure(["storage", "container", "show", "--account-name", storage_name, "--name", CONTAINER, "--auth-mode", "key"], env=environment)
        if not isinstance(container, dict) or container.get("properties", {}).get("publicAccess") not in (None, "None", "off"):
            raise SetupError("The notification container is not private; no inbox credential was configured.")
        now = dt.datetime.now(dt.timezone.utc)
        expiry = (now + dt.timedelta(days=SAS_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        start = (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sas = azure(["storage", "blob", "generate-sas", "--account-name", storage_name, "--container-name", CONTAINER,
                     "--name", BLOB, "--permissions", "rw", "--start", start, "--expiry", expiry, "--https-only", "--auth-mode", "key"], env=environment, output="tsv")
    finally:
        environment.pop("AZURE_STORAGE_KEY", None)
    try:
        values = urllib.parse.parse_qs(sas.lstrip("?"), strict_parsing=True, keep_blank_values=True)
    except (ValueError, TypeError, AttributeError):
        raise SetupError("Azure returned an unrecognized private notification credential.") from None
    if (set(values) - {"sv", "st", "se", "sr", "sp", "spr", "sig"} or any(len(value) != 1 for value in values.values()) or
            values.get("sp") != ["rw"] or values.get("sr") != ["b"] or values.get("spr") != ["https"] or
            values.get("st") != [start] or values.get("se") != [expiry] or not values.get("sv", [""])[0] or not values.get("sig", [""])[0]):
        raise SetupError("Azure did not return an HTTPS-only, read/write, single-blob credential.")
    url = "https://" + storage_name + ".blob.core.windows.net/" + CONTAINER + "/" + BLOB + "?" + sas.lstrip("?")
    sas = None
    initialize_inbox(url)
    return url, expiry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Apply in your private Azure Cloud Shell; default prints an offline plan.")
    args = parser.parse_args(argv)
    if not args.apply:
        print("Plan only. No Azure resources, settings, account metadata, credentials or public endpoint were read or changed.")
        print("Target admin: https://" + ADMIN_HOST + " in " + ADMIN_GROUP + "; Budget API: " + BUDGET_NAME + " in " + BUDGET_GROUP + ".")
        print("Requires deployed Budget password policy v2; setup never changes password policy or presses shutdown/reopen.")
        print("Generate/reuse distinct private review/event HMAC keys; preserve every existing application setting and refuse mismatched keys.")
        print("Reuse existing private admin-auth storage; create only private admin-notifications/archives.json if absent.")
        print("Admin runtime SAS: exact single blob, HTTPS-only read/write, 90 days. Generate/reuse P-256 push keys privately.")
        print("Extend only the existing Budget runtime Cosmos item role with executeQuery and add three metadata index paths; preserve TTL, scopes and existing rights.")
        print("No Admin Cosmos access, financial-record reads, key rotation, new compute/database/storage account, or test notifications.")
        print("Existing Azure storage, Cosmos query and Function usage charges may apply; browser push requires permission.")
        print("Review ACCOUNT-REVIEW.md, then repeat with --apply in your own private Azure Cloud Shell.")
        return
    os.umask(0o077)
    stage = "verify the deployed public Budget password policy"
    try:
        check_policy()
        stage = "identify the exact existing application resources"
        site, budget, cosmos = discover()
        admin_settings, budget_settings = settings(site), settings(budget, True)
        verify_runtime_settings(budget_settings, cosmos)
        stage = "verify existing private archive and push keys"
        shared = shared_keys(admin_settings, budget_settings)
        push = push_keys(admin_settings)
        stage = "verify existing dedicated administrator storage"
        storage_name = review_storage(site)
        expected_auth = "https://" + storage_name + ".blob.core.windows.net/admin-auth/account.json"
        auth = urllib.parse.urlsplit(admin_settings.get("ADMIN_AUTH_BLOB_URL", ""))
        if urllib.parse.urlunsplit((auth.scheme, auth.netloc, auth.path, "", "")) != expected_auth or not auth.query:
            raise SetupError("The administrator login is not configured to its exact dedicated authentication blob. Complete ADMIN-LOGIN.md first.")
        stage = "review the existing Budget runtime Cosmos role and metadata indexing configuration"
        cosmos_plan = review_cosmos(cosmos)
        stage = "prepare private metadata-only notification storage"
        inbox, expiry = configure_inbox(storage_name)
        # Pin shared keys in Admin first. A later interrupted/rejected write can
        # reuse them; this script never silently rotates persistent HMAC keys.
        stage = "connect administrator review and push settings"
        put_settings(site, {**shared, **push, "ADMIN_ARCHIVE_INBOX_BLOB_URL": inbox})
        stage = "extend only the existing Budget runtime query permission and metadata indexes"
        apply_cosmos(cosmos_plan)
        stage = "connect Budget metadata-only event delivery"
        put_settings(budget, {**shared, "ADMIN_ARCHIVE_EVENTS_URL": EVENTS_URL}, True)
        shared = push = inbox = admin_settings = budget_settings = None
        print("Account review settings connected. No account, password verifier, encrypted record, shutdown or reopen was read or changed.")
        print("Only Budget's existing runtime identity received query permission; Admin received no Cosmos access.")
        print("Notification storage credential expires: " + expiry + ". Repeat --apply before this date; existing HMAC/push keys are reused.")
        print("Setup does not publish code. Verify the reviewed Admin API is deployed; Budget's timer retries pending metadata every minute. Sign in to Admin and enable browser notifications if desired.")
    except SetupError as error:
        raise SetupError("Stopped at: " + stage + ". " + str(error) + " Inspect private Portal state and rerun after resolving the issue; earlier completed steps may persist.") from None


if __name__ == "__main__":
    try:
        main()
    except SetupError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("Setup cancelled. Inspect private Portal state before retrying; no credentials were printed.", file=sys.stderr)
        raise SystemExit(130)
    except Exception:
        print("Setup stopped unexpectedly. Inspect private Portal state before retrying; credentials and raw diagnostics were not printed.", file=sys.stderr)
        raise SystemExit(1)
