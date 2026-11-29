# Administrator logs

After signing into the admin website, select **Logs**. **Refresh logs** reads
the current server record; there is no polling or automatic control action.

The screen shows:

- Recorded failed administrator sign-ins, counted from the displayed tracking start.
- The current consecutive-failure count and the last recorded failure time.
- The latest 100 sign-in, temporary-lock, sign-out and manual-control events.
- Explicit reopening reasons and requested, verified, rejected or unconfirmed outcomes.

Successful sign-in clears the consecutive-failure count but retains the recorded
total. A rejected credential check is counted atomically with its failure event
and existing lock counter. Requests blocked before checking credentials, such as
an active lock, malformed request or busy password checker, do not inflate this
total. Older cumulative failures were not stored and cannot be reconstructed.

Existing account documents remain valid. Tracking starts with the first newly
recorded event, without reenrollment or additional Azure permissions. The record
uses the existing private administrator-authentication blob. Removing old events
to keep the latest 100 does not decrease the recorded failure total. The total
and remaining events persist until that auth state is explicitly replaced or
deleted. Use the current private recovery script to preserve valid audit data
during reset, unlock or disable; explicit reset can discard invalid log metadata
while recovering credentials. The full product data-retention policy is separate.

Log reads and service-action logging require a current server-validated admin
session and its page-memory key. Anonymous and cookie-only requests cannot read
logs. The browser clears rendered logs on logout, ten-minute expiry, navigation,
loss of focus and page hiding; it does not save them in
localStorage or sessionStorage. API replies use `Cache-Control: no-store`.

Only generated event IDs, timestamps, fixed event types and fixed reopening
reasons are retained. No administrator IDs, entered passwords, session tokens,
hashes, IP addresses, browser identifiers, provider diagnostics or financial
records enter the audit. These are console events: Budget-user logins and
changes performed directly in Azure Cloud Shell are outside this log.

For a manual control action, the API saves intent before changing availability.
It records success only after verifying the expected gate and API state. If the
outcome or its saved receipt cannot be confirmed, the UI requires a fresh status
review and never automatically repeats the action. This small application log
is not an immutable forensic store; infrastructure administrators remain trusted.
