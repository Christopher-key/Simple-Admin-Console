# Simple Admin Console

The administrator website lives in [portal/](portal/) with a separate managed
authentication API in [api/](api/). It supports one privately enrolled administrator,
temporary failed-attempt locks, expiring sessions and private Cloud Shell recovery.

See [administrator setup and recovery](ADMIN-LOGIN.md) before entering credentials.
The GitHub Actions workflow deploys the administrator website and API to
https://happy-water-081843810.4.azurestaticapps.net/ using Azure's generated secret reference.
Optional [manual Budget controls](MANUAL-CONTROLS.md) add shutdown and reviewed
reopening through the existing maintenance gate. They require separate private
Azure configuration; deploying the website alone grants no service permissions.
No Budget accounts or financial records are accessed. Automatic security triggers
are not configured by this feature.

The authenticated [Logs screen](ADMIN-LOGS.md) shows recorded failed sign-ins
and the latest 100 administrator events using the existing private auth storage.

Administrator access relocks on refresh, leaving the page or browser focus, and
after a fixed ten minutes. The page key stays in memory; a session cookie alone
cannot unlock the console. See [automatic relocking](ADMIN-LOGIN.md#automatic-relocking).

[Automatic security-trigger preparation](SECURITY-TRIGGERS.md) starts with a
read-only Azure source check. Automatic site-wide lockdown is not activated yet.
