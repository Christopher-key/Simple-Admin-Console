# Manual Budget controls

The admin website uses its existing one-administrator login to offer **Shutdown** and **Reopen** for Simple Budget. It does not enable automatic triggers or read budget accounts, transactions, balances, savings, passwords, or financial records. Enrollment and login recovery remain separate in [ADMIN-LOGIN.md](ADMIN-LOGIN.md).

Shutdown changes the existing maintenance gate before stopping the Budget Function App. The website displays its maintenance screen on its next status check; existing Budget tabs check approximately every 10 seconds. Reopen requires a current control version and an explicit **False positive** or **Issue resolved** resolution. A concurrent security event or failed recovery must keep the service closed. These actions change service availability; use them deliberately. A deployment or successful setup does not itself shut down or reopen Budget.

## Connect the deployed buttons

Run the following in **your own Azure Cloud Shell, Bash**. The code is public, but the generated credential must stay in your private Azure session. Do not paste Azure settings, credentials, tokens, signed URLs, or account records into chat or GitHub. Clone into a new folder so existing local work is preserved.

```bash
set -euo pipefail
umask 077
budget_controls_dir=$(mktemp -d)
git clone --quiet --depth 1 \
  https://github.com/Christopher-key/Simple-Admin-Console.git \
  "$budget_controls_dir/repository"
python3 "$budget_controls_dir/repository/tools/setup-manual-controls.py"
python3 "$budget_controls_dir/repository/tools/setup-manual-controls.py" --apply
```

The first Python command prints a resource/permission plan without accessing Azure. The second applies it. The script identifies the exact administrator hostname `happy-water-081843810.4.azurestaticapps.net` in `SimpleProdcutGroup` and the existing `budget-lockdown` deployment in `Simpleudget_group`. It refuses other Budget API targets. If your Azure login cannot create Entra applications or assign the narrowly scoped roles, setup stops with a safe error. An Azure Owner or equivalent scoped custom-role/role-assignment administrator and an Entra identity allowed to create/own applications must perform setup. Azure resource-group Contributor alone cannot assign roles.

The setup creates/reuses a dedicated single-tenant Entra application and service principal. It verifies actual application ownership by the currently signed-in operator, rejects unexpected credential types and owners, and pins a vetted public client ID in the admin settings before creating its first secret. An unpinned same-name application with existing credentials is refused. The application receives no delegated or application API consent grants. Azure RBAC grants only:

| Scope | Permissions |
| --- | --- |
| Existing Budget Function App | `Microsoft.Web/sites/read`, `Microsoft.Web/sites/start/action`, `Microsoft.Web/sites/stop/action` |
| Existing security `service-control` container | Blob read/write, with an ABAC condition restricting the blob path to `lockdown.json` and explicitly excluding `Blob.List` |

It grants no code deployment, API-settings read, subscription Contributor, database access, blob deletion, or financial-data permission. The container assignment cannot access the controller's separate `function-packages` container. The existing independent security storage keeps shared-key access disabled; the script never reads storage keys, creates a SAS, or weakens this policy. The admin backend obtains short-lived Azure access tokens using its dedicated application credential. That credential is stored only in the admin managed API's Azure application settings, along with public resource identifiers. Existing administrator login settings are preserved.

No new Function App, compute plan, database, or storage account is created. Existing Azure/API/storage request charges and Static Web Apps plan quotas still apply. Entra application registration/client-credential authentication does not itself require purchasing a separate MFA provider; this does not add MFA to the administrator login.

After setup, wait for Azure role propagation, open the admin website, sign in, and refresh service status. **Only a successful live status response confirms that the runtime has access.** Test Shutdown and Reopen during a planned test window. Do not enter real financial records as test fixtures. The setup never presses either control.

## Renewal and revocation

The application credential expires after **90 days**. Repeat the same `--apply` command before the printed expiry date using the same application owner. The replacement is added before settings are updated; only older credentials created by this tool for this dedicated application are removed after that settings write succeeds. Unexpected credentials cause setup to stop for review; they are never silently deleted. If setup is interrupted, inspect Portal state and rerun; a later successful run cleans up superseded tool-created credentials. Avoid simultaneous Portal/app-settings changes while running setup because Azure's settings update replaces the settings collection.

If a connection credential is suspected compromised, use your trusted Azure operator account to disable the dedicated `simple-admin-manual-…` enterprise application and remove its two specific role assignments; remove its generated password credentials in Entra. Azure token/permission caches can delay revocation, so use the independent emergency lockdown procedure immediately when denial is required. Do not delete the Budget service-control blob or disable the independent security controller. Restore the dedicated connection only after review. Removing or disabling the connection does not automatically change Budget's gate or power state.

The existing trusted Azure Cloud Shell `Budget-App/infra/lockdown-control.py` remains available for manual emergency shutdown/recovery even if the admin website is unavailable. It requires its own Azure operator permissions and a freshly reviewed generation for reopening. This admin connection does not change that procedure.

## Verification limits

Repository tests use synthetic control documents, mocked Azure operations, and local/intercepted browser requests. They cannot prove permissions or live recovery in your tenant before private setup is run. No live shutdown/reopen is performed by CI or by Codex, and automatic security alert integration remains disabled/unconfigured by this change.
