# Automatic security lockdown: source verification

The backend and lifecycle relock changes are complete. Automatic site-wide
lockdown is a separate stage: it needs a verified security detector, not merely
the existing manual button or a count of failed sign-ins.

The existing independent Budget security controller supports authenticated
high-severity alerts, exact source/rule/target restrictions, replay handling and
maintenance-gate shutdown. Its automatic source remains unconfigured until a
dedicated trusted adapter is connected. Reopening stays manual. Ordinary failed
logins must not become a site-wide shutdown trigger.

## Read-only Azure preflight

Run in your own Azure Cloud Shell, using your existing project checkout:

```bash
python3 tools/check-security-triggers.py
python3 tools/check-security-triggers.py --check
```

The first command describes the check without accessing Azure. The second reads
only the existing project controller's nonsecret alert configuration, the
subscription's AppServices Defender plan tier, and candidate security-rule
metadata scoped to the exact Budget Function App. It outputs a fixed safe JSON
summary. It does not read actual alert payloads, account or financial records,
webhook credentials, or other repositories. It does not create resources, enable
paid plans, register triggers, grant roles, shut down the site, or reopen it.

`Unknown` means the operator's permissions or available metadata could not verify
a field. A nonzero rule count is only a review candidate, not proof that a
trusted detector or a functioning automated shutdown exists. Defender
AppServices detection may require an existing paid plan; the check never changes
its pricing tier or promises free monitoring.

## Remaining activation work

- Confirm the actual security source and any costs before enabling new services.
- Approve exact high-severity rules and the existing Budget API target.
- Enroll a dedicated adapter identity with trigger-only authority. Keep automatic
  detection separate from the administrator's manual reopening permissions.
- Verify the alert against the source; do not trust an arbitrary webhook body,
  a URL key, browser identity, or a shared monitoring principal by itself.
- Test rejected/low-severity/wrong-target/replayed alerts with synthetic inputs.
- Test a controlled lockdown and reviewed reopening in a deliberate test window.
- Verify independent Azure Shell recovery and record the operating procedure.

Any required change in another repository will be identified and permission
requested before editing it. Repository changes at this stage stay within
Simple-Admin-Console. Azure management authentication is still required in the
operator's private session; permission to make changes does not itself create
an authenticated Azure connection in this Codex workspace.
