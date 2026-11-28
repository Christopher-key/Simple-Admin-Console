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

Publish **only** `portal/` as the static content. Use these settings in the Azure
GitHub deployment workflow:

| Setting | Value |
| --- | --- |
| Branch | `main` |
| Build preset | Custom |
| App location | `/portal` |
| API location | Empty |
| Output location | Empty |
| `skip_app_build` | `true` |

Keep the Azure-generated deployment secret reference. Never put a deployment
token in source code. The repository's paused native app and bridge files must
not be included in the static website. No generated Azure deployment workflow
was present in the repository when this page was prepared.

## Stage boundary

Stop after reviewing this login page. Authentication, one-admin enrollment,
recovery, sanitized account metadata, shutdown/reopening controls and attack
monitoring are future stages. Nothing in this preview grants administrator
access or changes any service state. The existing Cloud Shell recovery path is
unchanged.
