"use strict";

// Stage 1 is a local interface preview. Never send or persist these fields.
const form = document.querySelector("#login-form");
const password = document.querySelector("#admin-password");
const passwordToggle = document.querySelector("#password-toggle");
const feedback = document.querySelector("#form-feedback");
const submitButton = document.querySelector("#submit-button");

function hidePassword() {
  password.type = "password";
  passwordToggle.textContent = "Show";
  passwordToggle.setAttribute("aria-label", "Show password");
  passwordToggle.setAttribute("aria-pressed", "false");
}

passwordToggle.hidden = false;
submitButton.disabled = false;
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
  password.value = "";
  hidePassword();
  feedback.textContent = "Authentication will be connected in the next stage. No credentials were sent or saved.";
  feedback.hidden = false;
});

// Clear temporary fields when leaving; browsers may restore pages from memory.
window.addEventListener("pagehide", () => {
  form.reset();
  hidePassword();
  feedback.hidden = true;
  feedback.textContent = "";
});
