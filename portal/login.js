"use strict";

const form = document.querySelector("#login-form");
const identifier = document.querySelector("#admin-id");
const password = document.querySelector("#admin-password");
const passwordToggle = document.querySelector("#password-toggle");
const feedback = document.querySelector("#form-feedback");
const submitButton = document.querySelector("#submit-button");
const submitLabel = document.querySelector("#submit-label");
const signOutButton = document.querySelector("#sign-out-button");
const sessionPanel = document.querySelector("#session-panel");
const sessionDescription = document.querySelector("#session-description");
const title = document.querySelector("#login-title");
const accessDescription = document.querySelector("#access-description");
const signInStatus = document.querySelector("#sign-in-status");
const statusLabel = document.querySelector("#status-label");

const REQUEST_TIMEOUT_MS = 10_000;
const SESSION_LIFETIME_MS = 15 * 60_000;
const CLOCK_SKEW_ALLOWANCE_MS = 5 * 60_000;
const SETUP_MESSAGE = "Administrator account setup is incomplete. Complete the private Azure Shell setup, then refresh this page.";
const UNAVAILABLE_MESSAGE = "Administrator sign-in is temporarily unavailable. Ask your console operator to restore the sign-in service, then try again.";
const INVALID_SESSION_MESSAGE = "The sign-in service returned an invalid or expired session. Check your device date and time, refresh this page, and sign in again.";

let authenticated = false;
let signOutUnconfirmed = false;
let pending = null;
let requestGeneration = 0;
let requestController = null;
let expiryTimer = null;
let revalidateRequested = false;
let pageActive = true;
let settledAvailability = "unavailable";

function hidePassword() {
  password.type = "password";
  passwordToggle.textContent = "Show";
  passwordToggle.setAttribute("aria-label", "Show password");
  passwordToggle.setAttribute("aria-pressed", "false");
}

function notice(message = "", isError = false) {
  feedback.textContent = message;
  feedback.hidden = message === "";
  feedback.dataset.tone = isError ? "error" : "status";
}

function availability(state) {
  if (state !== "checking") settledAvailability = state;
  signInStatus.dataset.state = state;
  statusLabel.textContent = state === "available" ? "Sign-in available"
    : state === "checking" ? "Checking sign-in"
      : state === "locked" ? "Sign-in temporarily locked"
        : "Sign-in unavailable";
}

function render() {
  const busy = pending !== null;
  form.hidden = authenticated || signOutUnconfirmed;
  form.setAttribute("aria-busy", String(busy));
  identifier.disabled = busy;
  password.disabled = busy;
  passwordToggle.disabled = busy;
  submitButton.disabled = busy;
  submitLabel.textContent = pending === "login" ? "Signing in…" : "Sign in";
  sessionPanel.hidden = !authenticated && !signOutUnconfirmed;
  sessionPanel.setAttribute("aria-busy", String(busy));
  signOutButton.disabled = busy;
  signOutButton.textContent = pending === "logout" ? "Signing out…" : "Sign out";

  if (authenticated) {
    title.textContent = "You’re signed in";
    accessDescription.textContent = "Your administrator session is active.";
    sessionDescription.textContent = "Service controls are not connected yet.";
  } else if (signOutUnconfirmed) {
    title.textContent = pending === "logout" ? "Signing out…" : "Confirm sign-out";
    accessDescription.textContent = pending === "logout"
      ? "Ending your administrator session." : "Sign-out could not be confirmed.";
    sessionDescription.textContent = pending === "logout"
      ? "Waiting for the sign-in service to confirm sign-out."
      : "Your session may still be active. Sign out again to confirm it has ended.";
  } else {
    title.textContent = "Administrator sign-in";
    accessDescription.textContent = "Sign in with your administrator account.";
  }
}

function clearExpiry() {
  window.clearTimeout(expiryTimer);
  expiryTimer = null;
}

function clearSession() {
  authenticated = false;
  clearExpiry();
}

function invalidateRequest() {
  requestGeneration += 1;
  requestController?.abort();
  requestController = null;
  pending = null;
  revalidateRequested = false;
}

// Only a fresh, valid server response can establish the signed-in view.
function acceptSession(data) {
  const now = Date.now();
  if (data?.authenticated !== true || !Number.isSafeInteger(data.expiresAt)
      || data.expiresAt <= now
      || data.expiresAt > now + SESSION_LIFETIME_MS + CLOCK_SKEW_ALLOWANCE_MS) {
    return false;
  }

  clearExpiry();
  authenticated = true;
  signOutUnconfirmed = false;
  form.reset();
  hidePassword();
  // A slow client clock must never extend the local view beyond 15 minutes.
  expiryTimer = window.setTimeout(() => {
    invalidateRequest();
    clearSession();
    availability(settledAvailability);
    notice("Your session has ended. Sign in again.");
    render();
  }, Math.min(data.expiresAt - now, SESSION_LIFETIME_MS));
  return true;
}

async function request(kind, path, method, body, handleResponse, handleFailure) {
  const generation = ++requestGeneration;
  requestController?.abort();
  const controller = new AbortController();
  requestController = controller;
  pending = kind;
  availability("checking");
  render();
  const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const headers = { Accept: "application/json" };
    if (method === "POST") headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method,
      credentials: "same-origin",
      mode: "same-origin",
      // A no-referrer document plus same-origin mode can produce Origin:null.
      // Share only the public origin with our own API, never page paths/queries.
      referrerPolicy: "strict-origin",
      cache: "no-store",
      redirect: "error",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
      // Preserve the HTTP status when a platform error page is not JSON.
    }
    if (controller.signal.aborted) throw new Error("Request aborted");
    if (generation === requestGeneration && pageActive) {
      availability(statusIsAvailable(response.status, data) ? "available"
        : response.status === 429 ? "locked" : "unavailable");
      handleResponse(response.status, data);
    }
  } catch {
    if (generation === requestGeneration && pageActive) {
      availability("unavailable");
      handleFailure();
    }
  } finally {
    window.clearTimeout(timeout);
    if (generation === requestGeneration && pageActive) {
      requestController = null;
      pending = null;
      render();
      if (revalidateRequested) {
        revalidateRequested = false;
        checkSession();
      }
    }
  }
}

function isUnauthenticatedResponse(data) {
  return data?.authenticated === false || data?.error === "invalid_credentials";
}

function statusIsAvailable(status, data) {
  return status === 200 || (status === 401 && isUnauthenticatedResponse(data));
}

function responseErrorMessage(status, data, fallback) {
  if (status === 400) {
    return "The sign-in request format was rejected. Check the entered values, refresh this page, and try again (HTTP 400).";
  }
  if (status === 401) {
    return "Administrator sign-in is unavailable because the service returned an unexpected authentication response. Refresh this page and try again (HTTP 401).";
  }
  if (status === 403) {
    return "Sign-in was blocked for this site address. Open https://happy-water-081843810.4.azurestaticapps.net and refresh the page before trying again (HTTP 403).";
  }
  if (status === 404) {
    return "The sign-in connection is out of date or unavailable. Refresh this page to load the latest connection, then try again (HTTP 404).";
  }
  if (status === 503) return data?.error === "auth_not_configured" ? SETUP_MESSAGE : UNAVAILABLE_MESSAGE;
  return fallback;
}

function checkSession() {
  if (!pageActive || document.visibilityState === "hidden") return;
  if (pending !== null) {
    if (pending !== "session") revalidateRequested = true;
    return;
  }

  authenticated = false;
  notice("Checking your session…");
  request("session", "/api/console/session", "GET", undefined, (status, data) => {
    if (status === 200 && !signOutUnconfirmed && acceptSession(data)) {
      notice();
      return;
    }
    clearSession();
    if (status === 401 && isUnauthenticatedResponse(data)) {
      const signedOut = signOutUnconfirmed;
      signOutUnconfirmed = false;
      notice(signedOut ? "You’re signed out." : "");
    } else if (status === 429) {
      availability("locked");
      notice("Sign-in is temporarily locked. Try again later.", true);
    } else if (status === 200 && signOutUnconfirmed && data?.authenticated === true) {
      notice("Sign-out could not be confirmed. Try again.", true);
    } else {
      availability("unavailable");
      notice(responseErrorMessage(status, data, status === 200
        ? INVALID_SESSION_MESSAGE : "Your session could not be verified. Try again."), true);
    }
  }, () => {
    clearSession();
    notice("Unable to reach the sign-in service. Try again.", true);
  });
}

passwordToggle.hidden = false;
document.querySelector("#script-unavailable").hidden = true;

passwordToggle.addEventListener("click", () => {
  const shouldShow = password.type === "password";
  password.type = shouldShow ? "text" : "password";
  passwordToggle.textContent = shouldShow ? "Hide" : "Show";
  passwordToggle.setAttribute("aria-label", shouldShow ? "Hide password" : "Show password");
  passwordToggle.setAttribute("aria-pressed", String(shouldShow));
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (pending !== null || !pageActive) {
    password.value = "";
    hidePassword();
    return;
  }

  clearSession();
  signOutUnconfirmed = false;
  notice("Signing in…");
  request("login", "/api/console/login", "POST", {
    identifier: identifier.value.trim(),
    password: password.value
  }, (status, data) => {
    if (status === 200 && acceptSession(data)) {
      notice();
      return;
    }
    clearSession();
    if (status === 200) availability("unavailable");
    const message = status === 401 && isUnauthenticatedResponse(data)
      ? "Sign-in failed. Check your administrator ID and password."
      : status === 429
        ? "Sign-in is temporarily locked. Try again later."
        : responseErrorMessage(status, data, status === 200
          ? INVALID_SESSION_MESSAGE : "Sign-in could not be completed. Try again.");
    notice(message, true);
  }, () => {
    clearSession();
    notice("Unable to reach the sign-in service. Try again.", true);
  });
  password.value = "";
  hidePassword();
});

signOutButton.addEventListener("click", () => {
  if (pending !== null || !pageActive) return;
  clearSession();
  signOutUnconfirmed = true;
  form.reset();
  hidePassword();
  notice("Signing out…");
  request("logout", "/api/console/logout", "POST", {}, (status, data) => {
    if (status === 200 && data?.authenticated === false) {
      signOutUnconfirmed = false;
      notice("You’re signed out.");
    } else {
      availability("unavailable");
      notice("Sign-out could not be confirmed. Try again.", true);
    }
  }, () => {
    notice("Sign-out could not be confirmed. Try again.", true);
  });
});

window.addEventListener("focus", checkSession);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") checkSession();
});

// Clear temporary fields and invalidate in-flight responses on navigation.
window.addEventListener("pagehide", () => {
  pageActive = false;
  invalidateRequest();
  clearSession();
  signOutUnconfirmed = false;
  form.reset();
  hidePassword();
  notice();
  render();
});

window.addEventListener("pageshow", () => {
  pageActive = true;
  checkSession();
});

checkSession();
