#!/usr/bin/env python3
"""Private Azure Cloud Shell enrollment/recovery. Never run with real credentials in Codex."""

import argparse
import base64
import copy
import datetime as dt
import getpass
import hashlib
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

DEFAULT_HOST = "happy-water-081843810.4.azurestaticapps.net"
CONTAINER = "admin-auth"
BLOB = "account.json"
SAS_DAYS = 90
MAX_STATE_BYTES = 32768
AUDIT_KINDS = {"login_failed", "login_succeeded", "account_locked", "logout",
               "shutdown_requested", "shutdown_succeeded", "shutdown_unconfirmed", "shutdown_rejected",
               "reopen_requested", "reopen_succeeded", "reopen_unconfirmed", "reopen_rejected"}


class SetupError(Exception):
    pass


def preserved_audit(previous):
    """Retain only strictly recognized log metadata during explicit recovery."""
    audit = previous.get("audit") if isinstance(previous, dict) else None
    def stamp(value):
        return type(value) is int and 0 <= value <= 9007199254740991
    if not isinstance(audit, dict) or set(audit) != {"startedAt", "totalFailedLogins", "lastFailedAt", "events"}:
        return None
    if (not stamp(audit["startedAt"]) or not stamp(audit["totalFailedLogins"]) or
            not (audit["lastFailedAt"] is None or stamp(audit["lastFailedAt"])) or
            (audit["totalFailedLogins"] == 0) != (audit["lastFailedAt"] is None) or
            not isinstance(audit["events"], list) or len(audit["events"]) > 100):
        return None
    ids = set()
    failures = 0
    for event in audit["events"]:
        if (not isinstance(event, dict) or set(event) != {"id", "at", "kind", "resolution"} or
                not isinstance(event["id"], str) or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", event["id"]) or
                event["id"] in ids or not stamp(event["at"]) or not isinstance(event["kind"], str) or event["kind"] not in AUDIT_KINDS or
                not (event["resolution"] is None or event["kind"].startswith("reopen_") and event["resolution"] in ("false-positive", "remediated"))):
            return None
        ids.add(event["id"])
        failures += event["kind"] == "login_failed"
    return copy.deepcopy(audit) if failures <= audit["totalFailedLogins"] else None


def reset_with_preserved_audit(previous, replacement):
    """Never restore old credentials or sessions alongside valid log metadata."""
    result = copy.deepcopy(replacement)
    audit = preserved_audit(previous)
    if audit is not None:
        result["audit"] = audit
    return result


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_account_state(identifier, password):
    if not isinstance(identifier, str) or any(ord(c) < 32 or ord(c) > 126 for c in identifier):
        raise SetupError("Use a printable ASCII administrator ID.")
    identifier = identifier.strip().lower()
    if not 1 <= len(identifier) <= 128:
        raise SetupError("Administrator ID must contain 1–128 characters.")
    if not isinstance(password, str) or not 16 <= len(password.encode("utf-16-le")) // 2 <= 256 or len(password.encode("utf-8")) > 1024:
        raise SetupError("Use a password of 16–256 characters (at most 1,024 UTF-8 bytes).")
    identifier_salt = secrets.token_bytes(16)
    password_salt = secrets.token_bytes(16)
    verifier = hashlib.scrypt(password.encode("utf-8"), salt=password_salt,
                              n=32768, r=8, p=3, dklen=32, maxmem=64 * 1024 * 1024)
    return {
        "schemaVersion": 1,
        "account": {
            "enabled": True,
            "revision": str(uuid.uuid4()),
            "identifierSalt": b64url(identifier_salt),
            "identifierHash": b64url(hashlib.sha256(identifier_salt + identifier.encode("utf-8")).digest()),
            "password": {"algorithm": "scrypt", "n": 32768, "r": 8, "p": 3,
                         "keyLength": 32, "salt": b64url(password_salt), "hash": b64url(verifier)},
        },
        "security": {"failedAttempts": 0, "lockedUntil": 0},
        "sessions": [],
    }


def revoke_state(state, disable=False):
    state = copy.deepcopy(state)
    if state.get("schemaVersion") != 1 or not isinstance(state.get("account"), dict):
        raise SetupError("Account state is not recognized. Use the explicit reset action to replace it.")
    if "audit" in state and preserved_audit(state) is None:
        raise SetupError("Log metadata is invalid. Use explicit reset to recover credentials without retaining invalid metadata.")
    state["account"]["revision"] = str(uuid.uuid4())
    state["security"] = {"failedAttempts": 0, "lockedUntil": 0}
    state["sessions"] = []
    if disable:
        # Replace verifiers as well as disabling access; no usable old credential remains.
        state["account"]["enabled"] = False
        state["account"]["identifierSalt"] = b64url(secrets.token_bytes(16))
        state["account"]["identifierHash"] = b64url(secrets.token_bytes(32))
        state["account"]["password"] = {
            "algorithm": "scrypt", "n": 32768, "r": 8, "p": 3,
            "keyLength": 32, "salt": b64url(secrets.token_bytes(16)), "hash": b64url(secrets.token_bytes(32)),
        }
    return state


def azure(args, *, subscription=None, env=None, output="json", allow_missing=False):
    command = ["az", *args]
    if subscription:
        command += ["--subscription", subscription]
    command += ["--only-show-errors", "--output", output]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False, env=env)
    except FileNotFoundError:
        raise SetupError("Azure CLI is required. Run this script in your own Azure Cloud Shell.") from None
    if result.returncode:
        # Azure diagnostics may contain signed URLs. Never print their raw contents.
        match = re.search(r"\b(ResourceNotFound|StorageAccountNotFound|AuthorizationFailed|AuthorizationPermissionMismatch|Forbidden|AuthenticationFailed|InvalidAuthenticationInfo|SubscriptionNotFound|MissingSubscriptionRegistration|RequestDisallowedByPolicy|Conflict)\b", result.stderr)
        code = match.group(1) if match else "operation rejected"
        if allow_missing and code in {"ResourceNotFound", "StorageAccountNotFound"}:
            return None
        raise SetupError("Azure returned " + code + ". Check the current login, resource permissions and Portal activity log.")
    if output == "none":
        return None
    if output == "tsv":
        return result.stdout.strip()
    try:
        return json.loads(result.stdout)
    except (ValueError, TypeError):
        raise SetupError("Azure returned an unrecognized result; no raw diagnostics were printed.") from None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def blob_request(url, *, state=None, etag=None, create=False):
    headers = {"x-ms-version": "2023-11-03", "Cache-Control": "no-store"}
    if state is None:
        request = urllib.request.Request(url, headers=headers, method="GET")
    else:
        headers.update({"x-ms-blob-type": "BlockBlob", "Content-Type": "application/json"})
        if create:
            headers["If-None-Match"] = "*"
        elif etag:
            headers["If-Match"] = etag
        else:
            raise SetupError("Refusing an unconditional account overwrite.")
        body = json.dumps(state, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(url, headers=headers, data=body, method="PUT")
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
            if state is not None:
                return None
            body = response.read(MAX_STATE_BYTES + 1)
            if len(body) > MAX_STATE_BYTES or not response.headers.get("ETag"):
                raise SetupError("Account state is too large or is missing its version identifier.")
            try:
                existing = json.loads(body)
            except ValueError:
                existing = None  # Explicit reset can recover invalid JSON using the existing ETag.
            return existing, response.headers["ETag"]
    except urllib.error.HTTPError as error:
        if error.code == 404 and state is None:
            return None
        if error.code in {409, 412}:
            raise SetupError("Account state changed during setup. No overwrite occurred; retry the explicit action.") from None
        raise SetupError("Private account storage rejected the operation (HTTP " + str(error.code) + ").") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise SetupError("Private account storage could not be reached. No signed URL was printed.") from None


def put_app_settings(site, subscription, blob_url, origin):
    current = azure(["staticwebapp", "appsettings", "list", "--name", site["name"],
                     "--resource-group", site["resourceGroup"]], subscription=subscription)
    properties = current.get("properties") if isinstance(current, dict) else None
    if not isinstance(properties, dict):
        raise SetupError("The existing Static Web App settings were not recognized; refusing to replace them.")
    properties.update({"ADMIN_AUTH_BLOB_URL": blob_url, "ADMIN_ALLOWED_ORIGIN": origin})
    temporary_path = None
    try:
        # Only the scoped storage credential goes in this private temporary file, never the password.
        with tempfile.NamedTemporaryFile(mode="w", prefix="simple-admin-settings-", suffix=".json", delete=False) as temporary:
            temporary_path = Path(temporary.name)
            os.chmod(temporary.name, 0o600)
            json.dump({"properties": properties}, temporary)
        azure(["rest", "--method", "PUT", "--url", "https://management.azure.com" + site["id"] + "/config/appsettings?api-version=2023-12-01",
               "--body", "@" + str(temporary_path), "--headers", "Content-Type=application/json"], output="none")
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", help="Azure subscription ID; otherwise uses the current Azure CLI subscription")
    parser.add_argument("--resource-group", default="SimpleProdcutGroup")
    parser.add_argument("--site-host", default=DEFAULT_HOST)
    parser.add_argument("--location", default="eastus", help="Region for the dedicated authentication storage account")
    parser.add_argument("--action", choices=["enroll", "reset", "unlock", "disable", "configure", "rotate-access"], default="enroll")
    parser.add_argument("--apply", action="store_true", help="Apply this explicitly selected action; default is a resource plan only")
    args = parser.parse_args(argv)
    if args.site_host != DEFAULT_HOST:
        raise SetupError("This login setup is restricted to the configured admin website: " + DEFAULT_HOST + ".")
    if not args.apply:
        print("Plan only. No Azure resource, setting or account was read or changed.")
        print("Target admin site: https://" + args.site_host)
        print("Resource group: " + args.resource_group)
        print("Action: " + args.action)
        print("Enrollment creates one dedicated Standard LRS Azure Storage account, a private container and one authentication-state blob.")
        print("Azure storage/request charges may apply; managed API usage follows the Static Web App's existing plan quotas.")
        print("Runtime storage access is scoped to this one blob, read/write only, expires after 90 days, and grants no Budget access.")
        print("Review ADMIN-LOGIN.md, then repeat with --apply in your own Azure Cloud Shell. Do not enter credentials in chat.")
        return

    stage = "identify the admin Static Web App"
    try:
        subscription = args.subscription or azure(["account", "show"])["id"]
        sites = azure(["staticwebapp", "list", "--resource-group", args.resource_group], subscription=subscription)
        matches = [site for site in sites if site.get("defaultHostname") == args.site_host]
        if len(matches) != 1:
            raise SetupError("The exact admin hostname was not found in this resource group and subscription. No changes applied.")
        site = matches[0]
        site["resourceGroup"] = args.resource_group
        marker = hashlib.sha256(site["id"].lower().encode("utf-8")).hexdigest()[:20]
        storage_name = "sadm" + marker
        print("Admin site verified. No Budget resource is being used.")

        stage = "inspect dedicated authentication storage"
        storage = azure(["storage", "account", "show", "--name", storage_name, "--resource-group", args.resource_group],
                        subscription=subscription, allow_missing=True)
        if storage is None:
            if args.action != "enroll":
                raise SetupError("Authentication storage does not exist. Use enrollment before recovery actions.")
            print("Creating dedicated private authentication storage; storage/request charges may apply.")
            storage = azure(["storage", "account", "create", "--name", storage_name, "--resource-group", args.resource_group,
                             "--location", args.location, "--sku", "Standard_LRS", "--kind", "StorageV2", "--https-only", "true",
                             "--min-tls-version", "TLS1_2", "--allow-blob-public-access", "false", "--allow-shared-key-access", "true",
                             "--tags", "app=Simple-Admin-Console", "admin-site=" + marker], subscription=subscription)
            azure(["storage", "account", "blob-service-properties", "update", "--account-name", storage_name,
                   "--resource-group", args.resource_group, "--enable-versioning", "false", "--enable-delete-retention", "false",
                   "--enable-container-delete-retention", "false", "--enable-change-feed", "false"], subscription=subscription, output="none")
        elif storage.get("tags", {}).get("admin-site") != marker or storage.get("allowBlobPublicAccess") is not False:
            raise SetupError("Existing storage ownership or privacy settings did not match. Refusing to use it.")

        stage = "configure blob-scoped storage access"
        if args.action == "rotate-access":
            print("Revoking previous admin-storage credentials. Sign-in will remain unavailable until the new credential is configured.")
            azure(["storage", "account", "keys", "renew", "--account-name", storage_name,
                   "--resource-group", args.resource_group, "--key", "primary"], subscription=subscription, output="none")
        keys = azure(["storage", "account", "keys", "list", "--account-name", storage_name,
                      "--resource-group", args.resource_group], subscription=subscription)
        key = next((item.get("value") for item in keys if item.get("keyName") == "key1"), None) if isinstance(keys, list) else None
        if not key:
            raise SetupError("Azure did not return the storage signing credential.")
        # A pre-existing connection string/SAS must never redirect these operations
        # to another application's storage account.
        credential_environment = {name: value for name, value in os.environ.items() if not name.startswith("AZURE_STORAGE_")}
        credential_environment["AZURE_STORAGE_KEY"] = key
        keys = key = None
        azure(["storage", "container", "create", "--account-name", storage_name, "--name", CONTAINER,
               "--public-access", "off", "--auth-mode", "key"], env=credential_environment, output="none")
        now = dt.datetime.now(dt.timezone.utc)
        expiry = (now + dt.timedelta(days=SAS_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        start = (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sas = azure(["storage", "blob", "generate-sas", "--account-name", storage_name, "--container-name", CONTAINER,
                     "--name", BLOB, "--permissions", "rw", "--start", start, "--expiry", expiry, "--https-only", "--auth-mode", "key"],
                    env=credential_environment, output="tsv")
        credential_environment.pop("AZURE_STORAGE_KEY", None)
        url = "https://" + storage_name + ".blob.core.windows.net/" + CONTAINER + "/" + BLOB + "?" + sas.lstrip("?")
        sas = None
        stage = "read the single administrator account version"
        existing = blob_request(url)
        if args.action == "enroll" and existing is not None:
            raise SetupError("An account already exists. Enrollment cannot overwrite it. Use configure to finish setup, or explicit reset for credential recovery.")
        if args.action != "enroll" and existing is None:
            raise SetupError("No administrator account exists. Use enrollment.")

        stage = "apply the selected private account action"
        if args.action in {"enroll", "reset"}:
            if not sys.stdin.isatty():
                raise SetupError("Use an interactive private terminal; credentials cannot be passed as command arguments or piped input.")
            if args.action == "reset":
                print("Reset replaces the sole administrator's credentials and revokes every session.")
            identifier = input("Choose administrator ID (not echoed in results): ")
            password = getpass.getpass("Choose password (at least 16 characters; hidden): ")
            confirmation = getpass.getpass("Repeat password (hidden): ")
            if password != confirmation:
                raise SetupError("Passwords did not match; the account was not changed.")
            state = create_account_state(identifier, password)
            if args.action == "reset":
                state = reset_with_preserved_audit(existing[0], state)
            password = confirmation = identifier = None
            blob_request(url, state=state, etag=existing[1] if existing else None, create=existing is None)
            state = None
        elif args.action in {"unlock", "disable"}:
            if not isinstance(existing[0], dict):
                raise SetupError("Account state is invalid. Use explicit reset for credential recovery.")
            state = revoke_state(existing[0], disable=args.action == "disable")
            blob_request(url, state=state, etag=existing[1])
            state = None

        stage = "connect only the admin website API settings"
        put_app_settings(site, subscription, url, "https://" + args.site_host)
        print("Administrator action completed: " + args.action + ". No password, verifier, storage key, session or signed URL was printed.")
        print("Storage access expires: " + expiry + ". Before that date, repeat with --action configure --apply to renew it.")
        print("Open https://" + args.site_host + "/ . This account action did not change Budget's service state.")
    except SetupError as error:
        raise SetupError("Stopped at: " + stage + ". " + str(error)) from None


if __name__ == "__main__":
    try:
        main()
    except SetupError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        print("Setup cancelled. No raw diagnostics were printed.", file=sys.stderr)
        raise SystemExit(130)
    except Exception:
        print("Setup stopped unexpectedly. No credentials or raw diagnostics were printed. Check Azure Portal before retrying the explicit action.", file=sys.stderr)
        raise SystemExit(1)
