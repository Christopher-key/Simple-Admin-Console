# Simple Admin Console

The administrator website lives in [portal/](portal/) with a separate managed
authentication API in [api/](api/). It supports one privately enrolled administrator,
temporary failed-attempt locks, expiring sessions and private Cloud Shell recovery.

See [administrator setup and recovery](ADMIN-LOGIN.md) before entering credentials.
The GitHub Actions workflow deploys the administrator website and API to
https://happy-water-081843810.4.azurestaticapps.net/ using Azure's generated secret reference.
No Budget accounts, financial records or live service controls are connected.
