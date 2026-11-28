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


def get(path):
    request = urllib.request.Request(ORIGIN + path, headers={"Cache-Control": "no-cache"})
    try:
        response = urllib.request.build_opener(NoRedirect).open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read(131073)
        if len(body) > 131072:
            raise ValueError("Unexpected public response size")
        return response.status, response.headers, body


def verify():
    status, _, body = get("/")
    if status != 200 or b'id="sign-in-status"' not in body or b'Administrator sign-in' not in body:
        raise ValueError("New administrator page not available")
    if b'Login page preview' in body or b'No live service connection' in body:
        raise ValueError("Old preview page still available")
    status, headers, body = get("/api/admin/session")
    if "application/json" not in headers.get("Content-Type", "").lower() or "no-store" not in headers.get("Cache-Control", "").lower():
        raise ValueError("Expected private API response headers missing")
    data = json.loads(body)
    if status == 401 and data == {"authenticated": False}:
        return "Admin page and API verified. Private account service is ready for sign-in."
    if status == 429 and data in ({"error": "account_locked"}, {"error": "auth_busy"}):
        return "Admin page and API verified. Administrator sign-in is temporarily rate-limited."
    if status == 503 and data == {"error": "auth_unavailable"}:
        return "Admin page and API verified. Private account setup or storage configuration is still required."
    raise ValueError("Unexpected anonymous API response")


if __name__ == "__main__":
    for attempt in range(12):
        try:
            print(verify())
            break
        except (ValueError, OSError):
            if attempt == 11:
                raise SystemExit("Could not verify the new administrator page and API. No response body or credentials were printed.") from None
            time.sleep(5)
