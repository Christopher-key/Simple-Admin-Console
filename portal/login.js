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
const loginLayout = document.querySelector(".login-layout");
const introPanel = document.querySelector(".intro-panel");
const budgetControls = document.querySelector("#budget-controls");
const budgetStatus = document.querySelector("#budget-status");
const budgetStatusLabel = document.querySelector("#budget-status-label");
const budgetDetail = document.querySelector("#budget-detail");
const budgetRefresh = document.querySelector("#budget-refresh");
const budgetShutdown = document.querySelector("#budget-shutdown");
const budgetReopen = document.querySelector("#budget-reopen");
const budgetConfirmation = document.querySelector("#budget-confirmation");
const budgetConfirmTitle = document.querySelector("#budget-confirm-title");
const budgetConfirmDescription = document.querySelector("#budget-confirm-description");
const budgetResolutionField = document.querySelector("#budget-resolution-field");
const budgetResolution = document.querySelector("#budget-resolution");
const budgetConfirm = document.querySelector("#budget-confirm");
const budgetCancel = document.querySelector("#budget-cancel");
const budgetFeedback = document.querySelector("#budget-feedback");
const consoleNav = document.querySelector("#console-nav");
const controlsTab = document.querySelector("#controls-tab");
const logsTab = document.querySelector("#logs-tab");
const logsScreen = document.querySelector("#logs-screen");
const logsRefresh = document.querySelector("#logs-refresh");
const failedLoginTotal = document.querySelector("#failed-login-total");
const failedLoginStreak = document.querySelector("#failed-login-streak");
const logsTracking = document.querySelector("#logs-tracking");
const logsLastFailed = document.querySelector("#logs-last-failed");
const logEvents = document.querySelector("#log-events");
const logsFeedback = document.querySelector("#logs-feedback");

const EVENT_LABELS = Object.freeze({
  login_failed: "Sign-in failed", login_succeeded: "Signed in", account_locked: "Temporary sign-in lock started",
  logout: "Signed out", shutdown_requested: "Shutdown requested", shutdown_succeeded: "Shutdown verified",
  shutdown_unconfirmed: "Shutdown result unconfirmed", shutdown_rejected: "Shutdown rejected",
  reopen_requested: "Reopening requested", reopen_succeeded: "Reopening verified",
  reopen_unconfirmed: "Reopening result unconfirmed", reopen_rejected: "Reopening rejected"
});

const REQUEST_TIMEOUT_MS = 10_000;
const SESSION_LIFETIME_MS = 10 * 60_000;
const CLOCK_SKEW_ALLOWANCE_MS = 5 * 60_000;
const PAGE_KEY_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const RELOCK_MESSAGE = "Console locked. Sign in again.";
const ACTION_RELOCK_MESSAGE = "Console locked. A service action may still complete. Sign in again and refresh status before taking further action.";
const SETUP_MESSAGE = "Administrator account setup is incomplete. Complete the private Azure Shell setup, then refresh this page.";
const UNAVAILABLE_MESSAGE = "Administrator sign-in is temporarily unavailable. Ask your console operator to restore the sign-in service, then try again.";
const INVALID_SESSION_MESSAGE = "The sign-in service returned an invalid or expired session. Check your device date and time, refresh this page, and sign in again.";

let authenticated = false;
// Only an explicit credential login may populate this page's in-memory proof.
let pageKey = null;
let signOutUnconfirmed = false;
let pending = null;
let requestGeneration = 0;
let requestController = null;
let expiryTimer = null;
let pageActive = document.visibilityState !== "hidden";
let relockMessage = "";
let settledAvailability = "unavailable";
let budgetState = null;
let budgetAction = null;
let budgetRefreshRequested = false;
let selectedView = "controls";
let logsRefreshRequested = false;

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
  const unlockedLayout = authenticated;
  introPanel.hidden = unlockedLayout;
  loginLayout.classList.toggle("is-unlocked", unlockedLayout);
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
    sessionDescription.textContent = "Review the current service state before taking an action.";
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
  renderBudget();
  renderLogs();
  consoleNav.hidden = !authenticated;
  controlsTab.disabled = busy || !authenticated;
  logsTab.disabled = busy || !authenticated;
  controlsTab.setAttribute("aria-pressed", String(selectedView === "controls"));
  logsTab.setAttribute("aria-pressed", String(selectedView === "logs"));
}

function clearExpiry() {
  window.clearTimeout(expiryTimer);
  expiryTimer = null;
}

function clearSession() {
  authenticated = false;
  pageKey = null;
  password.value = "";
  hidePassword();
  clearBudget();
  clearLogs();
  selectedView = "controls";
  clearExpiry();
}

function invalidateRequest() {
  requestGeneration += 1;
  requestController?.abort();
  requestController = null;
  pending = null;
  budgetRefreshRequested = false;
  logsRefreshRequested = false;
}

function revokePage(key) {
  if (!key) return;
  // This response never changes UI state. The server binds revocation to the
  // old proof and does not clear cookies, so a later login remains independent.
  void fetch("/api/console/logout", {
    method: "POST", credentials: "same-origin", mode: "same-origin",
    referrerPolicy: "strict-origin", cache: "no-store", redirect: "error", keepalive: true,
    headers: { Accept: "application/json", "Content-Type": "application/json",
      "X-Console-Relock": "1", "X-Console-Page-Key": key },
    body: "{}"
  }).catch(() => {});
}

function relock(message = RELOCK_MESSAGE) {
  const key = pageKey;
  const actionPending = pending === "budget-shutdown" || pending === "budget-reopen";
  invalidateRequest();
  clearSession();
  signOutUnconfirmed = false;
  form.reset();
  hidePassword();
  // Duplicate lifecycle events and readiness checks must retain this warning.
  relockMessage = actionPending || relockMessage === ACTION_RELOCK_MESSAGE ? ACTION_RELOCK_MESSAGE : message;
  availability(settledAvailability);
  notice(relockMessage);
  render();
  revokePage(key);
}

// Session/readiness replies cannot establish access or extend this fixed lease.
function acceptLogin(data) {
  const now = Date.now();
  if (data?.authenticated !== true || !Number.isSafeInteger(data.expiresAt)
      || typeof data.pageKey !== "string" || !PAGE_KEY_PATTERN.test(data.pageKey)
      || data.expiresAt <= now
      || data.expiresAt > now + SESSION_LIFETIME_MS + CLOCK_SKEW_ALLOWANCE_MS) {
    return false;
  }

  clearExpiry();
  authenticated = true;
  pageKey = data.pageKey;
  relockMessage = "";
  signOutUnconfirmed = false;
  budgetRefreshRequested = selectedView === "controls";
  logsRefreshRequested = selectedView === "logs";
  form.reset();
  hidePassword();
  // Readiness checks and activity never restart this timer.
  expiryTimer = window.setTimeout(() => {
    relock("Your session has ended. Sign in again.");
  }, Math.min(data.expiresAt - now, SESSION_LIFETIME_MS));
  return true;
}

async function request(kind, path, method, body, handleResponse, handleFailure, key = pageKey) {
  const generation = ++requestGeneration;
  requestController?.abort();
  const controller = new AbortController();
  requestController = controller;
  pending = kind;
  const isControlRequest = kind.startsWith("budget-");
  const updatesAvailability = !isControlRequest && kind !== "logs";
  if (updatesAvailability) availability("checking");
  render();
  const timeout = window.setTimeout(() => controller.abort(), isControlRequest ? 45_000 : REQUEST_TIMEOUT_MS);

  try {
    const headers = { Accept: "application/json" };
    if (key) headers["X-Console-Page-Key"] = key;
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
      if (updatesAvailability) availability(statusIsAvailable(response.status, data) ? "available"
        : response.status === 429 ? "locked" : "unavailable");
      handleResponse(response.status, data);
    }
  } catch {
    if (generation === requestGeneration && pageActive) {
      if (updatesAvailability) availability("unavailable");
      handleFailure();
    }
  } finally {
    window.clearTimeout(timeout);
    if (generation === requestGeneration && pageActive) {
      requestController = null;
      pending = null;
      render();
      if (logsRefreshRequested && authenticated) {
        logsRefreshRequested = false;
        loadLogs();
      } else if (budgetRefreshRequested && authenticated) {
        budgetRefreshRequested = false;
        loadBudgetStatus();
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
  if (!pageActive || document.visibilityState === "hidden" || authenticated || pending !== null) return;

  authenticated = false;
  clearBudget();
  clearLogs();
  notice(relockMessage || "Checking sign-in availability…");
  request("session", "/api/console/session", "GET", undefined, (status, data) => {
    clearSession();
    if (relockMessage === ACTION_RELOCK_MESSAGE) {
      notice(relockMessage);
      return;
    }
    if (status === 401 && isUnauthenticatedResponse(data)) {
      const signedOut = signOutUnconfirmed;
      signOutUnconfirmed = false;
      notice(signedOut ? "You’re signed out." : relockMessage);
    } else if (status === 429) {
      availability("locked");
      notice("Sign-in is temporarily locked. Try again later.", true);
    } else if (status === 200 && signOutUnconfirmed && data?.authenticated === true) {
      notice("Sign-out could not be confirmed. Try again.", true);
    } else if (status === 200) {
      notice(relockMessage);
    } else {
      availability("unavailable");
      notice(responseErrorMessage(status, data, status === 200
        ? INVALID_SESSION_MESSAGE : "Your session could not be verified. Try again."), true);
    }
  }, () => {
    clearSession();
    notice(relockMessage === ACTION_RELOCK_MESSAGE ? relockMessage : "Unable to reach the sign-in service. Try again.", true);
  }, null);
}

function logsNotice(message = "", isError = false) {
  logsFeedback.textContent = message;
  logsFeedback.hidden = message === "";
  logsFeedback.dataset.tone = isError ? "error" : "status";
}

function clearLogs() {
  logsRefreshRequested = false;
  failedLoginTotal.textContent = "—";
  failedLoginStreak.textContent = "—";
  logsTracking.textContent = "Open this screen to load the recorded history.";
  logsLastFailed.textContent = "";
  logEvents.replaceChildren();
  logsNotice();
}

function renderLogs() {
  logsScreen.hidden = !authenticated || selectedView !== "logs";
  logsScreen.setAttribute("aria-busy", String(pending === "logs"));
  logsRefresh.disabled = pending !== null || !authenticated;
}

function validLogs(data) {
  const stamp = value => Number.isSafeInteger(value) && value >= 0 && Number.isFinite(new Date(value).getTime());
  return data && typeof data === "object"
    && (data.startedAt === null || stamp(data.startedAt))
    && Number.isSafeInteger(data.totalFailedLogins) && data.totalFailedLogins >= 0
    && Number.isInteger(data.consecutiveFailedLogins) && data.consecutiveFailedLogins >= 0 && data.consecutiveFailedLogins <= 5
    && (data.lastFailedAt === null || stamp(data.lastFailedAt))
    && Array.isArray(data.events) && data.events.length <= 100
    && new Set(data.events.map(event => event?.id)).size === data.events.length
    && data.events.every(event => event && typeof event === "object"
      && typeof event.id === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(event.id)
      && stamp(event.at) && typeof event.kind === "string" && Object.hasOwn(EVENT_LABELS, event.kind)
      && [null, "false-positive", "remediated"].includes(event.resolution));
}

function displayLogs(data) {
  failedLoginTotal.textContent = data.totalFailedLogins.toLocaleString();
  failedLoginStreak.textContent = String(data.consecutiveFailedLogins);
  logsTracking.textContent = data.startedAt === null
    ? "Tracking begins with the next recorded sign-in or service action."
    : "Tracking began " + new Date(data.startedAt).toLocaleString() + ". Counts continue after a successful sign-in.";
  logsLastFailed.textContent = data.lastFailedAt === null
    ? "No failed sign-ins recorded during this tracking period."
    : "Last failed sign-in: " + new Date(data.lastFailedAt).toLocaleString() + ".";
  const fragment = document.createDocumentFragment();
  for (const event of data.events) {
    const item = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = EVENT_LABELS[event.kind] + (event.resolution === "false-positive" ? " · False positive"
      : event.resolution === "remediated" ? " · Issue resolved" : "");
    const time = document.createElement("time");
    time.dateTime = new Date(event.at).toISOString();
    time.textContent = new Date(event.at).toLocaleString();
    item.append(label, time);
    fragment.append(item);
  }
  logEvents.replaceChildren(fragment);
  logsNotice(data.events.length === 0 ? "No recent activity has been recorded yet." : "");
}

function loadLogs() {
  if (!authenticated || selectedView !== "logs" || pending !== null || !pageActive) return;
  clearLogs();
  logsNotice("Loading administrator logs…");
  request("logs", "/api/console/logs", "GET", undefined, (status, data) => {
    if (status === 200 && validLogs(data)) {
      displayLogs(data);
    } else if (status === 401) {
      clearSession();
      notice("Your session has ended. Sign in again.");
    } else {
      logsNotice("Administrator logs could not be loaded. Refresh logs to try again.", true);
    }
  }, () => logsNotice("Administrator logs could not be loaded. Refresh logs to try again.", true));
}

function selectView(view) {
  if (!authenticated || pending !== null || !pageActive || selectedView === view) return;
  selectedView = view;
  budgetAction = null;
  budgetResolution.value = "";
  clearLogs();
  render();
  if (view === "logs") loadLogs();
  else loadBudgetStatus();
}

controlsTab.addEventListener("click", () => selectView("controls"));
logsTab.addEventListener("click", () => selectView("logs"));
logsRefresh.addEventListener("click", loadLogs);

function budgetNotice(message = "", isError = false) {
  budgetFeedback.textContent = message;
  budgetFeedback.hidden = message === "";
  budgetFeedback.dataset.tone = isError ? "error" : "status";
}

function clearBudget() {
  budgetState = null;
  budgetAction = null;
  budgetRefreshRequested = false;
  budgetResolution.value = "";
  budgetNotice();
}

function renderBudget() {
  budgetControls.hidden = !authenticated || selectedView !== "controls";
  const busy = pending !== null;
  budgetControls.setAttribute("aria-busy", String(busy));
  budgetRefresh.disabled = busy || !authenticated;
  budgetShutdown.disabled = busy || !authenticated || !budgetState
    || (budgetState.control.locked && budgetState.runtime.state === "Stopped");
  budgetReopen.disabled = busy || !authenticated || !budgetState || !budgetState.control.locked;
  budgetConfirmation.hidden = !authenticated || !budgetAction;
  budgetConfirm.disabled = busy || !budgetState || (budgetAction === "reopen" && !budgetResolution.value);
  budgetCancel.disabled = busy;
  budgetResolution.disabled = busy;
  if (!budgetState) {
    budgetStatus.dataset.state = "checking";
    budgetStatusLabel.textContent = pending === "budget-status" ? "Checking service" : "Status unavailable";
    budgetDetail.textContent = pending === "budget-status" ? "Loading the current service state." : "Refresh the service status before taking an action.";
    return;
  }
  const { control, runtime } = budgetState;
  const needsReview = control.locked && control.reason === "verified-alert";
  const open = !control.locked && runtime.state === "Running";
  budgetStatus.dataset.state = needsReview ? "review" : open ? "open"
    : control.locked || runtime.state === "Stopped" ? "shutdown" : "checking";
  budgetStatusLabel.textContent = needsReview ? "Security Trigger Pending Review" : open ? "Open"
    : control.locked || runtime.state === "Stopped" ? "Shutdown" : "Status unavailable";
  budgetDetail.textContent = control.locked
    ? runtime.state === "Stopped" ? "Maintenance gate closed; Budget API stopped."
      : "Maintenance gate closed. The Budget API stop has not been confirmed."
    : open ? "The maintenance gate is open and the Budget API is running."
      : "The maintenance gate is open, but the Budget API is not confirmed running.";
}

function validBudgetState(data) {
  return data && typeof data === "object" && typeof data.control?.locked === "boolean"
    && Number.isSafeInteger(data.control.generation) && data.control.generation >= 1
    && typeof data.control.updatedAt === "string" && data.control.updatedAt.endsWith("Z")
    && Number.isFinite(Date.parse(data.control.updatedAt))
    && ["initialization", "manual", "verified-alert", "recovery"].includes(data.control.reason)
    && ["none", "pending", "confirmed", "false-positive", "remediated"].includes(data.control.review)
    && ["Running", "Stopped", "Unknown"].includes(data.runtime?.state)
    && typeof data.etag === "string" && /^"[\x21\x23-\x7e]{1,200}"$/.test(data.etag);
}

function controlError(status, data, wasAction = false) {
  // An uncertain action is never replayed. Its result must be checked afresh.
  budgetState = null;
  budgetAction = null;
  budgetResolution.value = "";
  if (status === 401) {
    clearSession();
    notice("Your session has ended. Sign in again.");
    return;
  }
  const message = data?.error === "control_not_configured"
    ? "Manual service access needs private Azure setup. Your administrator sign-in is working."
    : status === 409 ? "The service state changed. Refresh status and review it before trying again."
      : data?.error === "stop_unconfirmed" ? "Shutdown was not fully confirmed. Refresh status and check the Budget API in Azure."
        : data?.error === "recovery_failed" ? "Reopening was not verified. Emergency stop was requested; refresh status and review the service in Azure."
          : status === 403 ? "The service action was blocked for this site address. Refresh the page and try again."
            : wasAction ? "The action result could not be confirmed. Refresh status before taking any further action."
              : "Service status is unavailable. Check the private Azure connection, then refresh status.";
  budgetNotice(message, true);
}

function loadBudgetStatus() {
  if (!authenticated || pending !== null || !pageActive) return;
  budgetState = null;
  budgetAction = null;
  budgetResolution.value = "";
  budgetNotice();
  request("budget-status", "/api/console/budget", "GET", undefined, (status, data) => {
    if (status === 200 && validBudgetState(data)) {
      budgetState = data;
      return;
    }
    controlError(status, data);
  }, () => controlError(0, null));
}

function prepareBudgetAction(action) {
  if (!authenticated || pending !== null || !budgetState || !pageActive) return;
  if (action === "reopen" ? !budgetState.control.locked
    : budgetState.control.locked && budgetState.runtime.state === "Stopped") return;
  budgetAction = action;
  budgetResolution.value = "";
  budgetConfirmTitle.textContent = action === "shutdown" ? "Confirm shutdown" : "Confirm reopening";
  budgetConfirmDescription.textContent = action === "shutdown"
    ? "Close Simple Budget for Unscheduled Maintenance and stop its API. No budget records will be erased."
    : "Reopen Simple Budget only after reviewing the incident. Choose why it is safe to restore service.";
  budgetResolutionField.hidden = action !== "reopen";
  budgetConfirm.textContent = action === "shutdown" ? "Confirm shutdown" : "Confirm reopening";
  budgetConfirm.classList.toggle("danger-button", action === "shutdown");
  budgetNotice();
  render();
  budgetConfirmTitle.focus();
}

budgetRefresh.addEventListener("click", loadBudgetStatus);
budgetShutdown.addEventListener("click", () => prepareBudgetAction("shutdown"));
budgetReopen.addEventListener("click", () => prepareBudgetAction("reopen"));
budgetResolution.addEventListener("change", renderBudget);
budgetCancel.addEventListener("click", () => {
  if (pending !== null) return;
  const action = budgetAction;
  budgetAction = null;
  budgetResolution.value = "";
  render();
  (action === "shutdown" ? budgetShutdown : budgetReopen).focus();
});
budgetConfirm.addEventListener("click", () => {
  if (!authenticated || pending !== null || !budgetState || !budgetAction || !pageActive) return;
  const action = budgetAction;
  if (action === "reopen" && !["false-positive", "remediated"].includes(budgetResolution.value)) return;
  const expectedGeneration = budgetState.control.generation;
  const wasLocked = budgetState.control.locked;
  const body = { expectedGeneration, expectedETag: budgetState.etag };
  if (action === "reopen") body.resolution = budgetResolution.value;
  budgetAction = null;
  budgetResolution.value = "";
  budgetState = null;
  budgetNotice(action === "shutdown" ? "Requesting shutdown…" : "Requesting reopening…");
  request("budget-" + action, "/api/console/budget/" + action, "POST", body, (status, data) => {
    if (status === 200 && validBudgetState(data)
        && (data.control.generation > expectedGeneration
          || (action === "shutdown" && wasLocked && data.control.generation === expectedGeneration))
        && data.control.locked === (action === "shutdown")
        && data.runtime.state === (action === "shutdown" ? "Stopped" : "Running")) {
      budgetState = data;
      budgetNotice(action === "shutdown" ? "Shutdown verified. Simple Budget is closed for Unscheduled Maintenance."
        : "Reopening verified. Simple Budget is open.");
      return;
    }
    controlError(status, data, true);
  }, () => controlError(0, null, true));
});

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

  const credentials = { identifier: identifier.value.trim(), password: password.value };
  clearSession();
  signOutUnconfirmed = false;
  relockMessage = "";
  notice("Signing in…");
  request("login", "/api/console/login", "POST", credentials, (status, data) => {
    if (status === 200 && acceptLogin(data)) {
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
  const key = pageKey;
  clearSession();
  relockMessage = "";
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
  }, key);
});

function suspendPage() {
  pageActive = false;
  relock();
}

function resumePage() {
  pageActive = document.visibilityState !== "hidden";
  if (pageActive) checkSession();
}

window.addEventListener("blur", suspendPage);
window.addEventListener("focus", resumePage);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") suspendPage();
  else resumePage();
});
document.addEventListener("freeze", suspendPage);

// pagehide runs before a page enters the back/forward cache.
window.addEventListener("pagehide", suspendPage);

window.addEventListener("pageshow", (event) => {
  if (event.persisted) relock();
  resumePage();
});

if (pageActive) checkSession();
else relock();
