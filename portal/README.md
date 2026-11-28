# Admin login page — stage 1

This is a static design preview for the separate Simple Admin Console website.
It does not authenticate, provision accounts, or contact Simple Budget. Use sample
details only. The password is cleared when the form is submitted. No credentials
are sent or stored by the page. The browser's own password manager is outside
the page's control; never enter a real password into this preview.

## Preview locally

From the repository root, run `python3 -m http.server 4174 --directory portal` and
open http://localhost:4174 on that computer. A basic local server does not apply
the Azure response headers; the HTML also carries the restrictive content policy.

## Azure Static Web Apps

Target preview: https://happy-water-081843810.4.azurestaticapps.net/

The workflow [Deploy admin login preview](../.github/workflows/azure-static-web-apps-happy-water-081843810.yml)
deploys from `main`. It copies only the four public static files into a clean
publish directory, skips app/API builds, and never publishes the native app,
bridge, infrastructure, documentation or repository files. No Function App or
database is needed for this stage. It uses the existing Static Web App and does
not create or upgrade Azure resources.

### Run the deployment

Azure added the site's workflow and deployment-secret reference. This workflow
preserves that reference and Azure's GitHub identity-token authentication. Open
**Actions → Deploy admin login preview** in GitHub. A change to the portal or its
workflow on `main` starts deployment automatically; **Run workflow** on `main`
also runs it manually. Once it succeeds, open the preview URL above.

### If the site's deployment secret is missing

1. In Azure Portal, open the **admin** Static Web App whose default domain is
   `happy-water-081843810.4.azurestaticapps.net`. Confirm the resource is in
   `SimpleProdcutGroup`.
2. Open **Manage deployment token** and copy the token privately. This token
   grants deployment access to the selected site. Do not use the Budget site's
   token, paste it into chat, or commit it to a file.
3. Open the GitHub repository's **Settings → Secrets and variables → Actions →
   New repository secret**. Set the name to `AZURE_STATIC_WEB_APPS_API_TOKEN_HAPPY_WATER_081843810`
   and the value to that token. If this exact secret already exists, check it
   belongs to the admin site; no additional secret is needed.
4. Under **Actions → Deploy admin login preview**, choose **Run workflow** on
   `main`. Later changes to the portal will deploy automatically.
5. Wait for the workflow to succeed, then open the public URL above. It should
   show **Stage 1 · Login preview**. Sign-in remains disconnected.

The GitHub token has `contents: read` only. The separate `id-token: write`
permission allows the workflow to request the identity token used by Azure's
deployment authentication; it does not grant repository write access. The Azure
deployment token is used only by this production workflow; no pull-request
workflows use it. No runtime npm packages are installed for deployment. The site
content policy blocks outgoing connections and form submission. The Azure
response headers also block framing and caching. Rotating or removing the Azure
token requires updating or removing this repository secret.

If Azure created another deployment workflow later, disable that duplicate or
use just this workflow to avoid concurrent publishers. If GitHub reports that
the deployment secret is missing, complete step 3 and run the workflow again.
If Azure reports an invalid deployment token, confirm it came from the admin
Static Web App and replace the secret. Never post the raw token in diagnostics.

## Stage boundary

Stop after reviewing this login page. Authentication, one-admin enrollment,
recovery, sanitized account metadata, shutdown/reopening controls and attack
monitoring are future stages. Nothing in this preview grants administrator
access or changes any service state. The existing Cloud Shell recovery path is
unchanged.
