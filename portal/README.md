# Simple Admin Console website

The static website calls its own `/api/console/login`, `/api/console/session` and
`/api/console/logout` endpoints. It does not call Simple Budget. A valid server
session is required before displaying the signed-in confirmation.

Public site: https://happy-water-081843810.4.azurestaticapps.net/

## Setup and recovery

Follow [ADMIN-LOGIN.md](../ADMIN-LOGIN.md) in your own Azure Cloud Shell to create
the sole administrator account. Never send an actual password, storage key,
session token or signed storage URL to chat or commit one to this repository.

The top indicator describes sign-in availability: green for a ready account
service, amber while checking or temporarily locked, and red when unavailable.
There is no browser-side service-status polling.

## Deployment

The [Deploy admin console workflow](../.github/workflows/azure-static-web-apps-happy-water-081843810.yml)
tests authentication, packages four public static files, and deploys a separate
managed API package containing only the authentication runtime and explicit
HTTP route definitions. The API uses Node's built-in libraries and has no
third-party runtime dependencies. Azure performs the normal managed API build
from that isolated package; the static website needs no build. The workflow
preserves Azure's generated deployment-secret reference and
identity-token authentication. Native, bridge, infrastructure, account state,
documentation and test files are not published as website content.

Changes to `portal/`, `api/`, `tools/` or this workflow on `main` start a deployment;
**Actions → Deploy admin console → Run workflow → main** also runs it manually.
Only the `main` branch can publish production. No pull-request workflow receives
the Azure deployment credential.

## Local interface preview

From the repository root, run `python3 -m http.server 4174 --directory portal`.
This displays the page on that computer but does not run its authentication API;
the indicator will report unavailable. Use only synthetic credentials during
local testing. Azure response headers are configured in `staticwebapp.config.json`.
