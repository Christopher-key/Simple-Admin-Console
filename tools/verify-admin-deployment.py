#!/usr/bin/env python3
"""Check only the public login page and anonymous API readiness; no credentials."""

import json
import time
import urllib.error
import urllib.request

ORIGIN = "https://happy-water-081843810.4.azurestaticapps.net"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def send(path, *, body=None):
    headers = {"Cache-Control": "no-cache"}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Origin": ORIGIN})
    request = urllib.request.Request(ORIGIN + path, headers=headers, data=body)
    try:
        response = urllib.request.build_opener(NoRedirect).open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read(131073)
        if len(body) > 131072:
            raise ValueError("Unexpected public response size")
        return response.status, response.headers, body


def get(path):
    return send(path)


def post():
    # No cookie or credentials: logout only clears this probe's nonexistent
    # session and must never call the password checker or change account state.
    return send("/api/console/logout", body=b"{}")


def check_anonymous_post(session_status):
    status, headers, body = post()
    safe_metadata = "HTTP " + str(status)
    if "application/json" not in headers.get("Content-Type", "").lower() or "no-store" not in headers.get("Cache-Control", "").lower():
        raise ValueError("Anonymous POST headers check failed (" + safe_metadata + ")")
    try:
        data = json.loads(body)
    except ValueError:
        raise ValueError("Anonymous POST returned invalid JSON (" + safe_metadata + ")") from None
    if status == 200 and data == {"authenticated": False}:
        return
    if session_status == 503 and status == 503 and data in ({"error": "auth_unavailable"}, {"error": "auth_not_configured"}):
        return
    raise ValueError("Anonymous POST request-format check failed (" + safe_metadata + ")")


def verify():
    status, _, body = get("/")
    if status != 200 or b'id="sign-in-status"' not in body or b'Administrator sign-in' not in body:
        raise ValueError("Public page check failed (HTTP " + str(status) + "; expected login markers missing)")
    if b'Login page preview' in body or b'No live service connection' in body:
        raise ValueError("Old preview page still available")
    status, headers, body = get("/api/console/session")
    json_header = "application/json" in headers.get("Content-Type", "").lower()
    private_header = "no-store" in headers.get("Cache-Control", "").lower()
    safe_metadata = "HTTP " + str(status) + "; JSON header=" + str(json_header) + "; no-store=" + str(private_header)
    if not json_header or not private_header:
        raise ValueError("Anonymous API headers check failed (" + safe_metadata + ")")
    try:
        data = json.loads(body)
    except ValueError:
        raise ValueError("Anonymous API returned invalid JSON (" + safe_metadata + ")") from None
    if status == 401 and data == {"authenticated": False}:
        result = "Admin page and GET/POST API verified. Private account service is ready for sign-in."
    elif status == 429 and data in ({"error": "account_locked"}, {"error": "auth_busy"}):
        result = "Admin page and GET/POST API verified. Administrator sign-in is temporarily rate-limited."
    elif status == 503 and data == {"error": "auth_not_configured"}:
        result = "Admin page and GET/POST API verified. Private Azure Shell account setup is still required."
    elif status == 503 and data == {"error": "auth_unavailable"}:
        result = "Admin page and GET/POST API verified. Private account setup or storage configuration is still required."
    else:
        raise ValueError("Unexpected anonymous API response (" + safe_metadata + ")")
    check_anonymous_post(status)
    return result


if __name__ == "__main__":
    for attempt in range(24):
        try:
            print("::notice::" + verify())
            break
        except (ValueError, OSError) as error:
            # Only our fixed messages and numeric response metadata may reach logs.
            # Provider/transport exception text can contain signed URLs or internals.
            reason = str(error) if type(error) is ValueError else "HTTPS request failed (" + type(error).__name__ + ")"
            if attempt == 23:
                print("::error::Administrator deployment verification failed: " + reason)
                raise SystemExit("No response body or credentials were printed.") from None
            time.sleep(5)
