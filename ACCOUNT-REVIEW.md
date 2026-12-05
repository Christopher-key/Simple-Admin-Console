# Account archive review and browser notifications

The console can review Budget accounts archived after **three consecutive
incorrect account-password attempts** across sign-in and unlock. Archiving
revokes account sessions and access grants while preserving the password
credentials and encrypted budget. Reopening restores account availability;
the user still needs the existing account password. The administrator cannot
reset a forgotten Budget password or decrypt financial records.

The review screen contains an opaque account reference, archive/reopening
times, the three-attempt count, a suggested assessment and bounded signals.
Multiple sources, rapid attempts or repeat archiving can suggest an attack;
these signals do not prove one. Choose **User error** or **Security reviewed**
only after reviewing the event. A stale account version cannot be reopened;
refresh and review its current state first. Reopening preserves the encrypted
ledger and existing password, clears the failure count, and leaves old sessions
revoked.

This is separate from the administrator's existing sign-in lock and the
optional [manual service controls](MANUAL-CONTROLS.md). Account archiving does
not shut down the whole Budget service. Setup preserves administrator login,
manual-control credentials, every other application setting and the current
service lockdown state.

## Deployment comes before private configuration

Source changes alone do not activate this feature. Publish the reviewed
**Budget API artifact**, including password policy v2, account-review routes
and the notification retry timer, to the existing Budget Function App. Updating
the Budget website alone does not publish its API. Use the existing Budget
repository's `infra/publish-github-build.sh` process with the reviewed commit's
`budget-api.zip` and checksum and a new immutable release blob name. Do not
redeploy infrastructure to publish code or create a second backend.

Publish this console's portal and managed API through its existing **Deploy
admin console** workflow. The deployment must include the archive and
notification routes, `archives.mjs`, the service worker and web manifest.
Complete [administrator enrollment](ADMIN-LOGIN.md) first if it is not already
configured. Manual service controls remain optional.

Deployment verification sends anonymous requests only to the administrator
log, service-control, account-review and notification-management routes. Each
must reject those requests before accessing control configuration, account
metadata or Azure operations. These probes never sign in, reopen an account,
register a notification endpoint or change the service state.

The private setup script checks this public, unauthenticated endpoint before
any Azure write:

```text
https://simplebudget-q5q2a6ddopmq4.azurewebsites.net/api/security/policy
```

It must return HTTP 200 with `policyVersion: 2`, `passwordUnlock: true` and
`archiveOnFailures: true`. Redirects, an old deployment, an unavailable service
or a closed maintenance gate stop setup. Publish/verify the Budget API and
resolve the existing operational state before retrying. Setup never opens the
gate, starts/stops the API, changes password policy or enables a paid plan.

## Configure once in your private Azure Cloud Shell

Use your own **Azure Cloud Shell in Bash**, with Azure CLI, Python 3 and Node.js
available. Node's built-in P-256 crypto generates or verifies the push key pair;
no Python Azure SDK or additional package installation is needed. Your Azure
operator identity needs its existing authority to read/update these two apps,
read the dedicated admin-storage signing key, update the existing custom Cosmos
role and update its existing container configuration. The script creates no
operator role assignments.

| Target | Fixed value |
| --- | --- |
| Subscription | `70620dac-9725-46a9-b2c6-f02a9c1e31df` |
| Admin site | `happy-water-081843810.4.azurestaticapps.net` in `SimpleProdcutGroup` |
| Budget API | `simplebudget-q5q2a6ddopmq4` in `Simpleudget_group` |
| Cosmos | Existing `budget-backend` deployment's `budget/accounts` container and Budget runtime identity |

The [finish-account-review.sh helper](tools/finish-account-review.sh) combines
API publication and private setup in the required order. It is pinned to Budget
commit `72ad594401b79dc7f0f10de034a296bb4b8c5654`; it verifies the cloned source
HEAD before invoking the existing publisher for that exact API build. The
publisher verifies the package checksum. A failure stops before later steps;
the helper never changes the service gate or automatically deploys the website.

Run this in that private shell, without debug tracing:

```bash
account_review_setup_dir=$(mktemp -d)
git clone --quiet --depth 1 \
  https://github.com/Christopher-key/Simple-Admin-Console.git \
  "$account_review_setup_dir/repository"
bash "$account_review_setup_dir/repository/tools/finish-account-review.sh"
```

The default prints an offline plan. It does not contact Azure or the public
policy endpoint, read application settings, read account metadata or generate
credentials. After reviewing the plan, publish the pinned API and configure the
fixed existing resources:

```bash
bash "$account_review_setup_dir/repository/tools/finish-account-review.sh" --apply
```

After success, open **Budget-App → Actions → Azure Static Web Apps CI/CD → Run
workflow** on `main`. Confirm the actual website deployment step ran; upload is
held if the API does not confirm password policy v2. Then sign in to this console
and enable notifications in **Account review** on each administrator browser.
Use a planned release window: after API publication, an older PIN-based website
cannot unlock until the matching password-only website is deployed.

For later private-credential renewal after the API is already published, run
`python3 tools/setup-account-review.py --apply` directly from this checkout. It
also defaults to an offline plan without `--apply`.

Do not paste app settings, signed URLs, private keys or passwords into chat,
GitHub or troubleshooting logs. Setup does not ask for either account password,
download an authentication record, query account documents or send a test push.
It captures CLI output privately and removes mode-0600 temporary JSON files
after the settings writes. Storage signing keys enter child-process environment
variables, never command arguments; existing push private keys enter local Node
through stdin. Only public resource names, progress/failure categories and the
credential expiry date are printed.

Do not edit Azure settings, roles or indexes concurrently with setup. It rereads
settings before replacement and checks Cosmos configuration for drift before
writes. Azure operations are not one transaction: if a later step fails, earlier
completed steps can persist. Inspect the named stage privately in Portal, fix
the cause and rerun; setup reuses existing keys and creates the inbox only when
absent. Conflicting, incomplete or mismatched existing keys stop setup instead
of being silently rotated.

## Exact configuration and permissions

Two distinct random 32-byte HMAC secrets, `ARCHIVE_REVIEW_KEY` and
`ARCHIVE_EVENTS_KEY`, are shared **only by the existing Admin and Budget apps**.
Budget receives this exact event destination:

```text
ADMIN_ARCHIVE_EVENTS_URL=https://happy-water-081843810.4.azurestaticapps.net/api/console/archive-events
```

Admin receives an uncompressed 65-byte P-256 public key and matching 32-byte
private key as `ADMIN_PUSH_PUBLIC_KEY` and `ADMIN_PUSH_PRIVATE_KEY`. The browser
receives only the public push key. HMAC and push keys are reused on subsequent
setup runs. Key-pair validation rejects invalid curve keys or mismatched pairs.

The script reuses the existing dedicated admin authentication storage account:
`sadm` plus the first 20 hexadecimal characters of SHA-256 of the lowercase
admin site resource ID. Its ownership tags, account identity, HTTPS requirement
and disabled anonymous blob access must match. It creates only the private
`admin-notifications` container and, if absent, `archives.json` with this state:

```json
{"schemaVersion":1,"accounts":[],"events":[],"subscriptions":[]}
```

An existing inbox is never read or replaced during setup. Runtime uses
`ADMIN_ARCHIVE_INBOX_BLOB_URL`, an HTTPS-only SAS scoped to **read/write of that
single blob for 90 days**, without list/delete permission or an account key.
The inbox stores bounded archive metadata, event delivery state and browser
subscription endpoints. Subscription endpoints are private delivery credentials;
keep them out of logs and exports. The storage endpoint remains reachable over
HTTPS with authentication required; the container is not anonymously public.

Only Budget's existing runtime identity gets the new Cosmos `executeQuery`
data action, by extending its existing deterministic custom item role. Its
existing item rights and sole `budget/accounts` assignment stay intact. Setup
refuses a broader assignment, an unexpected role or another assignment sharing
that role. It adds only these metadata index paths:

```text
/id/?
/state/?
/archive/notificationPending/?
```

The existing TTL, partition key, excluded paths and other container settings are
preserved. No financial or password field is added to the index. Admin receives
no Cosmos identity, role or direct document access. Its server calls Budget's
signed metadata-only list/reopen API; event callbacks use the separate event
key. Neither API returns password verifiers, wrapped keys, source tags, raw
network addresses or encrypted financial records to Admin.

No compute, database, storage account, paid-plan upgrade or unrelated project
is created or changed. Existing storage transactions, Cosmos queries/index
updates, Function execution and network usage can still incur charges.

## Enable notifications on each browser

After both deployments and private configuration succeed, sign in at:

https://happy-water-081843810.4.azurestaticapps.net/

Open **Account review** and select **Enable notifications**. Browser permission
requires that explicit user action; setup cannot grant it. On iPhone/iPad,
install this console on the **Home Screen**, launch the installed app, then
enable notifications there. Web Push requires iOS/iPadOS 16.4 or later and a
supported browser/platform. A denied permission must be changed in browser or
device settings. Each browser/device needs its own registration.

Notifications contain only “Budget account requires review” and a generic
prompt to open the console. Push sends an empty payload; account identifiers,
assessments and financial information do not appear on the lock screen.
Selecting a notification opens account review and requires administrator
sign-in; it does not create or restore a session. The signed-in screen shows
the metadata and reopening controls after authentication. Disable notifications
for a browser using its **Disable notifications** control.

Budget retries pending metadata delivery every minute. Archive protection does
not depend on a push being delivered. Offline devices, platform delivery limits,
expired credentials or missing configuration can delay notices; inspect the
authenticated review screen directly. Once connected, pending events may begin
delivery without creating a new test account or changing any live account.

## Renewal and verification

Repeat `setup-account-review.py --apply` before the printed 90-day inbox
credential expiry. This renews the scoped SAS while keeping the inbox and
existing HMAC/push keys. Older valid SAS credentials remain usable until expiry.
The login helper's `rotate-access` action rotates the shared dedicated storage
account's signing key, invalidating both login and notification SAS credentials;
rerun this setup after such a rotation. No archive key-rotation or forgotten
Budget-password recovery operation is provided by this helper.

Offline verification uses synthetic configuration, mocked Azure/HTTP and local
Node crypto only:

```bash
python3 -m unittest tools/test_setup_account_review.py tools/test_finish_account_review.py
```

The checks cover the public policy preflight, exact resources, private file
cleanup, key reuse/mismatch handling, scoped SAS generation, conditional empty
inbox creation, role sharing/scope rejection, metadata-only index additions,
TTL preservation, configuration drift and settings preservation. No actual
account record or live Azure credential belongs in a test fixture. The operator
helper tests replace all external clients with local fakes and verify offline
defaults, the pinned source check, publication-before-setup ordering, immediate
stop on failures and cleanup limited to the helper’s own temporary directory.
