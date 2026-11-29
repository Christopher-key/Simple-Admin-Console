# Administrator login — private setup and recovery

The separate Simple Admin Console website authenticates one administrator. Login
setup grants no access to Simple Budget. Optional [manual controls](MANUAL-CONTROLS.md)
require a separate private Azure configuration and add only maintenance-gate and
API start/stop permissions. Budget accounts and financial records remain outside
the console's permissions.

The site's red/amber/green indicator describes **administrator sign-in
availability**. It is not the status of the Budget service. Green means the
account service is available, amber means checking or temporarily locked, and
red means the account service could not be reached or needs configuration.

## What runs in Azure

The existing Static Web App deploys its managed Node.js API on the same origin.
Explicit HTTP trigger definitions are included in the API package so Azure can
discover the login, session and logout routes without additional indexing settings.
They use `/api/console/`: Azure reserves route names beginning with `admin` and
`runtime`. CI checks that deployed route definitions avoid those reserved names.
Private setup creates one **dedicated Standard LRS Storage account**, a private
container and one authentication-state blob in `SimpleProdcutGroup`. This is
separate from every Budget resource. Storage capacity and request charges can
apply; managed API usage follows the Static Web App's existing plan and quotas.
This does not require upgrading the site's plan or creating an App Service plan.
No cost-free guarantee is made.

The managed API receives an HTTPS credential scoped to **read/write of one
existing blob**, without list or delete permissions. It receives no storage
account key or Azure management role. That credential expires after **90 days**;
renew it with the configure command below. Expiry stops sign-in rather than
opening access. The storage endpoint is publicly reachable over HTTPS with
authentication required; the container does not allow anonymous access.

## Create your single administrator account

After the GitHub deployment succeeds, open your **own Azure Cloud Shell in Bash**.
Do not run enrollment inside a shared AI session, paste a password into chat,
save credentials in GitHub, or enable shell debug tracing.

```bash
budget_admin_setup_dir=$(mktemp -d)
git clone --quiet --depth 1 \
  https://github.com/Christopher-key/Simple-Admin-Console.git \
  "$budget_admin_setup_dir/repository"
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py"
```

This first command shows a plan only. After reviewing the resources and charges:

```bash
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" \
  --subscription 70620dac-9725-46a9-b2c6-f02a9c1e31df \
  --apply
```

The script verifies the exact admin hostname
`happy-water-081843810.4.azurestaticapps.net` before connecting anything. It
prompts for an administrator ID and a password of **at least 16 characters**.
Passwords are hidden while typed. Choose a long unique password and keep it in
your own password manager. The account ID is trimmed and case-insensitive;
passwords are case-sensitive and are not trimmed.

Only salted scrypt password verifiers and a salted account-ID digest are saved.
No plaintext password is saved or printed. The script uses the Azure operator's
authority to configure the dedicated storage and the admin website's settings;
it grants no additional Azure roles. Azure-managed encryption protects storage
at rest. This is not end-to-end encryption: Azure and authorized infrastructure
operators remain within the system's trust boundary.

Repository writers and deployment administrators are also trusted because they
can change the code running this service. Restrict those permissions and keep
deployment credentials private; a password hash alone does not remove that
infrastructure trust boundary.

The settings update uses a temporary private file for the scoped storage
credential and removes it afterward; it never contains the password. The
script captures Azure output privately and prints neither keys nor signed URLs.
There is no public registration/bootstrap endpoint. Repeating enrollment cannot
overwrite an existing account. If setup stopped after account creation, finish
with `--action configure --apply` instead of enrolling again.

When setup succeeds, open:

https://happy-water-081843810.4.azurestaticapps.net/

If the first request is unavailable while Azure applies settings, retry after
the managed API has restarted. Do not enter your password until using this HTTPS
site and the expected administrator sign-in page.

If the page reports incomplete account setup, finish the private enrollment
command above (or `--action configure --apply` if the account already exists).
After a site update, refresh the page to load its current API paths. Request
errors show a safe HTTP status for troubleshooting; never include your password
or private setup output when reporting an error.

## Login protections and limits

- One persisted administrator account; no public create/list account routes.
- Fixed scrypt parameters (`N=32768`, `r=8`, `p=3`, 32-byte key, random salts).
- Five consecutive incorrect entries cause a **15-minute account-wide lock**.
  Failed logins do not delete Budget data or shut down its service. Someone can
  deliberately lock this admin account; Cloud Shell recovery stays independent.
- Opaque random session credentials, stored server-side only as SHA-256 hashes.
  Cookies are `Secure`, `HttpOnly`, `SameSite=Strict` and use the `__Host-` prefix.
  Protected requests also require a separate random page key issued only after
  credential sign-in. Only its hash is persisted on the server; the raw key stays
  in the current page's memory and is excluded from logs and browser storage.
- Fixed **10-minute unlock limit**, matching Simple Budget's unlock lease.
  Activity and status checks do not extend it. Refresh, navigation, tab hiding,
  loss of browser focus and page freezing clear the page key and require a fresh
  sign-in. A cookie alone cannot restore access. At most three sessions can be
  active for the same administrator.
- Every write checks the exact origin; no cross-origin access is enabled. Blob
  writes compare versions so concurrent failures/resets do not overwrite each
  other. Storage failures deny access.
- No credential-bearing browser storage, third-party scripts, analytics,
  financial records or Budget account lists. Manual controls recheck the durable
  session and exact origin before each action.

These checks are not a penetration test or a claim of zero vulnerabilities.
MFA/passkeys, automatic security alerts and operational monitoring remain future
work. Manual controls use this administrator password and expiring session;
deploying them does not add a second authentication factor.

## Azure Shell recovery and access rotation

Use the same checked-out script in your own Cloud Shell. These actions require
the Azure operator's existing permissions. They do not depend on signing into
the admin website and they do not change the Budget service's lockdown state.

```bash
# Reset the sole account's ID/password and revoke all active sessions.
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" --action reset --apply

# Clear a temporary lock and revoke all sessions without changing the password.
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" --action unlock --apply

# Disable the account, replace its usable verifiers and revoke all sessions.
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" --action disable --apply

# Renew the blob-scoped credential before its 90-day expiry; account unchanged.
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" --action configure --apply

# Revoke all earlier storage credentials and configure a new one.
python3 "$budget_admin_setup_dir/repository/tools/setup-admin-login.py" --action rotate-access --apply
```

Add `--subscription` if your current Azure subscription is different. Keep the
setup folder path for the current shell session, or clone again into a new
temporary directory before recovery. Do not restore old authentication blobs:
that could restore old verifiers or sessions. Versioning, soft delete and change
feed are disabled on storage created by this script; Azure's platform retention
and any subscription-level policies still apply. A complete data-retention
policy remains a separate deployment-readiness task.

Scheduled `configure` renewal does not revoke still-valid older storage
credentials. `rotate-access` renews the dedicated account's primary signing key
to revoke them, so sign-in will fail closed if configuration is interrupted.
After suspected credential exposure, also use `reset` to replace account
verifiers and revoke sessions. This storage account must remain dedicated to
this authentication service; do not reuse its keys or blobs for other apps.

## Verification

Automated checks use only synthetic credentials and mocked storage: password
verification, failed-attempt concurrency, lock expiry, credential reset races,
cookie/session handling, CSRF rejection, bounded request bodies and conditional
Blob writes. The private Python enrollment verifier is also exercised against
the JavaScript backend. No actual account or Budget record belongs in fixtures,
logs or GitHub commits.

Browser-level checks in `verification/browser` verify the actual request-origin
and referrer behavior, including a synthetic page with a private path/query.
API requests use `strict-origin` to send only the public site origin. Page
navigation keeps `no-referrer`; same-origin mode, cookie scope, redirect blocking
and the server's exact-origin check remain enforced. The browser dependency is
used only for verification and is excluded from the deployed website and API.

The signed-in [Logs screen](ADMIN-LOGS.md) retains a failed-sign-in total from
tracking start and the latest 100 events. It upgrades existing account records
automatically and requires no additional Azure setup. Use the current private
recovery script to preserve valid log metadata when resetting credentials.

## Automatic relocking

Relocking immediately clears the displayed controls, logs, temporary password
and page key. It invalidates in-flight responses so they cannot unlock the page
again. A best-effort keepalive logout then revokes that page's server session.
Automatic revocation is bound to its old page key and does not clear cookies in
the reply; protected-request denials also leave cookies unchanged, so late
responses cannot erase a newer sign-in. If the network is
unavailable, the local lock still applies; the server's ten-minute expiry remains
the backstop. Reloading requires credentials even if revocation was not delivered.

Safari and other browsers control when focus/visibility events and app-switcher
snapshots occur. A website cannot guarantee that it locks before every operating
system preview is captured. An already accepted shutdown/reopen may finish after
the page locks; it is never automatically repeated. Sign in and refresh service
status before deciding whether another manual action is needed.

Existing accounts and log history require no reenrollment. Old cookie-only
sessions are recognized for cleanup but cannot authorize protected requests.
After this schema upgrade, rollbacks must retain support for the new session
fields; older API code will reject those records rather than grant access.
