#!/usr/bin/env python3
"""Anonymous denial probes only: never authenticate or change service state."""

import importlib.util
from pathlib import Path
import json
import time

spec = importlib.util.spec_from_file_location("admin_deployment_probe", Path(__file__).with_name("verify-admin-deployment.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def verify():
    for path, body in [("/api/console/logs", None),
                       ("/api/console/budget", None),
                       ("/api/console/budget/shutdown", b"{}"),
                       ("/api/console/budget/reopen", b"{}"),
                       ("/api/console/archives", None),
                       ("/api/console/accounts/reopen", b"{}"),
                       ("/api/console/notifications/config", None),
                       ("/api/console/notifications/subscribe", b"{}"),
                       ("/api/console/notifications/unsubscribe", b"{}")]:
        # Deliberately no cookie, user ID or password. Authentication must run
        # before control configuration, input validation or Azure operations.
        status, headers, raw = probe.send(path, body=body)
        if "application/json" not in headers.get("Content-Type", "").lower() or "no-store" not in headers.get("Cache-Control", "").lower():
            raise ValueError("Manual control denial headers missing (HTTP " + str(status) + ")")
        try:
            data = json.loads(raw)
        except ValueError:
            raise ValueError("Manual control denial returned invalid JSON") from None
        if status == 401 and data == {"authenticated": False}:
            continue
        if status == 429 and data in ({"error": "account_locked"}, {"error": "auth_busy"}):
            continue
        if status == 503 and data in ({"error": "auth_unavailable"}, {"error": "auth_not_configured"}):
            continue
        raise ValueError("Manual control route did not confirm anonymous denial (HTTP " + str(status) + ")")
    return "Manual Budget, administrator log and account-review routes verified: anonymous requests denied. Live controls and notifications require private Azure configuration."


if __name__ == "__main__":
    for attempt in range(24):
        try:
            print("::notice::" + verify())
            break
        except (ValueError, OSError) as error:
            if attempt == 23:
                reason = str(error) if type(error) is ValueError else "HTTPS request unavailable"
                raise SystemExit("Manual control deployment verification failed: " + reason) from None
            time.sleep(5)
