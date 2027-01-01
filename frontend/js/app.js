/**
 * SentinelGuard - Real-Time Banking Fraud Intelligence Platform
 * Frontend Application Logic & Backend Integration
 */

// Determine API Base URL
const API_BASE =
  window.location.protocol.startsWith("http") &&
  (window.location.port === "8000" || window.location.port === "")
    ? window.location.origin
    : "http://127.0.0.1:8000";

const ADMIN_ROUTE_RE = /(?:^|\/)(admin|admins|administrator|wp-admin|sysadmin|superadmin|superuser|admin-panel|admin_panel|cpanel|phpmyadmin)(?:\/|$)/i;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getStoredToken() {
  return localStorage.getItem("sg_token") || sessionStorage.getItem("sg_token") || null;
}

function getStoredUser() {
  return localStorage.getItem("sg_user") || sessionStorage.getItem("sg_user") || "Analyst";
}

function persistAuth(token, user, remember = true) {
  localStorage.removeItem("sg_token");
  localStorage.removeItem("sg_user");
  sessionStorage.removeItem("sg_token");
  sessionStorage.removeItem("sg_user");
  const store = remember ? localStorage : sessionStorage;
  store.setItem("sg_token", token);
  store.setItem("sg_user", user);
  state.token = token;
  state.user = user;
}

function clearAuth() {
  localStorage.removeItem("sg_token");
  localStorage.removeItem("sg_user");
  sessionStorage.removeItem("sg_token");
  sessionStorage.removeItem("sg_user");
  state.token = null;
  state.user = "Analyst";
  state.history = [];
  state.stats = defaultStats();
}

function defaultStats() {
  return {
    total: 0,
    fraud: 0,
    legitimate: 0,
    latency: "—",
    accuracy: 0,
    precision: 0,
    recall: 0,
    f1: 0
  };
}

let otpResendTimer = null;
let lastForgotEmail = "";

window.closeAuthModals = function() {
  document.querySelectorAll(".auth-modal-overlay").forEach(m => m.classList.remove("active"));
};

// Application State
const state = {
  token: getStoredToken(),
  user: getStoredUser(),
  activeView: "login", // 'login' or 'dashboard'
  activeTab: "dashboard",
  systemStatus: "Online",
  charts: {},
  stats: defaultStats(),
  history: [],
  historyQuery: ""
};

// ============================================================================
// INITIALIZATION
// ============================================================================
document.addEventListener("DOMContentLoaded", async () => {
  // Client-side guard against admin URL/hash/query routes
  const urlParams = new URLSearchParams(window.location.search);
  const hashVal = (window.location.hash || "").replace(/^#\/?/, "");
  const tabParam = urlParams.get("tab") || "";
  if (
    ADMIN_ROUTE_RE.test(window.location.pathname) ||
    ADMIN_ROUTE_RE.test(hashVal) ||
    ADMIN_ROUTE_RE.test(tabParam)
  ) {
    showToast("Access denied: admin routes are blocked.", "error");
    window.history.replaceState({}, document.title, "/");
  }

  initClock();
  initAuthEvents();
  initForgotPasswordFlow();
  initNavigationEvents();
  initPredictionForms();
  initHistorySearch();
  initAnalystEvents();

  // Check URL query parameters for password reset link token
  const resetTokenFromUrl = urlParams.get("reset_token");
  if (resetTokenFromUrl) {
    const resetModal = document.getElementById("modal-reset-password");
    if (resetModal) resetModal.classList.add("active");
  }

  // Check URL query parameters for Google OAuth redirect token
  const tokenFromUrl = urlParams.get("access_token");
  if (tokenFromUrl) {
    persistAuth(tokenFromUrl, "Google User", true);
    window.history.replaceState({}, document.title, window.location.pathname);
    try {
      const meRes = await fetch(`${API_BASE}/auth/me`, {
        headers: { "Authorization": `Bearer ${tokenFromUrl}` }
      });
      if (meRes.ok) {
        const me = await meRes.json();
        if (me.email) persistAuth(tokenFromUrl, me.email, true);
      }
    } catch (_) {
      // Fallback label kept
    }
  }

  // Check login state
  if (state.token) {
    showDashboardView();
  } else {
    showLoginView();
  }
});

// ============================================================================
// CLOCK & STATUS
// ============================================================================
function initClock() {
  const clockEl = document.getElementById("status-live-clock");
  function updateTime() {
    const now = new Date();
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const month = months[now.getMonth()];
    const day = now.getDate();
    const year = now.getFullYear();
    const hours = String(now.getHours()).padStart(2, "0");
    const mins = String(now.getMinutes()).padStart(2, "0");
    const secs = String(now.getSeconds()).padStart(2, "0");
    if (clockEl) {
      clockEl.textContent = `Last Updated: ${month} ${day}, ${year} • ${hours}:${mins}:${secs}`;
    }
  }
  updateTime();
  setInterval(updateTime, 1000);
}

// ============================================================================
// VIEW SWITCHING (LOGIN VS DASHBOARD)
// ============================================================================
function showLoginView() {
  state.activeView = "login";
  document.getElementById("login-screen").classList.add("active");
  document.getElementById("dashboard-screen").classList.remove("active");
}

function showDashboardView() {
  state.activeView = "dashboard";
  document.getElementById("login-screen").classList.remove("active");
  document.getElementById("dashboard-screen").classList.add("active");
  
  // Update user info
  const userEl = document.getElementById("user-display-email");
  if (userEl) userEl.textContent = state.user;

  // Initialize or update charts
  initOrUpdateCharts();
  loadBackendData();
}

// ============================================================================
// AUTHENTICATION LOGIC
// ============================================================================
function initAuthEvents() {
  // Password visibility toggle (swaps eye-off / eye-on icons)
  const togglePassBtn = document.getElementById("toggle-password-visibility");
  const passwordInput = document.getElementById("login-password");
  if (togglePassBtn && passwordInput) {
    const eyeOff = togglePassBtn.querySelector(".icon-eye-off");
    const eyeOn = togglePassBtn.querySelector(".icon-eye-on");
    togglePassBtn.addEventListener("click", () => {
      const showing = passwordInput.getAttribute("type") === "text";
      passwordInput.setAttribute("type", showing ? "password" : "text");
      if (eyeOff && eyeOn) {
        eyeOff.style.display = showing ? "block" : "none";
        eyeOn.style.display = showing ? "none" : "block";
      }
      togglePassBtn.setAttribute("title", showing ? "Show password" : "Hide password");
      togglePassBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    });
  }

  // Close modals on backdrop click or Escape key
  document.querySelectorAll(".auth-modal-overlay").forEach(overlay => {
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) window.closeAuthModals();
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") window.closeAuthModals();
  });

  // Login Form Submit
  const loginForm = document.getElementById("form-login-inner");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = document.getElementById("login-email").value.trim();
      const password = document.getElementById("login-password").value;
      const rememberEl = document.getElementById("remember-me");
      const remember = rememberEl ? rememberEl.checked : true;
      const btn = loginForm.querySelector("button[type='submit']");
      const originalText = btn.innerHTML;
      btn.innerHTML = `<span class="spinner"></span> <span>Authenticating...</span>`;
      btn.disabled = true;

      try {
        const response = await fetch(`${API_BASE}/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password })
        });

        if (!response.ok) {
          const errData = await response.json().catch(() => ({}));
          throw new Error(errData.detail || "Invalid email or password");
        }

        const data = await response.json();
        persistAuth(data.access_token, data.email || email, remember);
        showToast("Signed in successfully!", "success");
        showDashboardView();
      } catch (err) {
        showToast(err.message || "Unable to connect to authentication server.", "error");
      } finally {
        btn.innerHTML = originalText;
        btn.disabled = false;
      }
    });
  }

  // Create New Account Link -> Open Register modal directly
  const createAccountLink = document.getElementById("link-create-account");
  if (createAccountLink) {
    createAccountLink.addEventListener("click", () => {
      window.closeAuthModals();
      const modal = document.getElementById("modal-register");
      if (modal) modal.classList.add("active");
    });
  }

  // Contact Administrator Link -> Open Contact Admin modal
  const adminLink = document.getElementById("link-contact-admin");
  if (adminLink) {
    adminLink.addEventListener("click", () => {
      window.closeAuthModals();
      const modal = document.getElementById("modal-contact-admin");
      if (modal) modal.classList.add("active");
    });
  }

  // Open Register Modal from Contact Administrator modal
  const openRegFromContact = document.getElementById("btn-open-register-from-contact");
  if (openRegFromContact) {
    openRegFromContact.addEventListener("click", () => {
      window.closeAuthModals();
      const modal = document.getElementById("modal-register");
      if (modal) modal.classList.add("active");
    });
  }

  // Reset Password via Email Link (?reset_token=...)
  const resetPasswordForm = document.getElementById("form-modal-reset");
  if (resetPasswordForm) {
    resetPasswordForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const token = new URLSearchParams(window.location.search).get("reset_token");
      const password = document.getElementById("modal-reset-password-value").value;
      const confirm = document.getElementById("modal-reset-confirm-value").value;
      if (!token) { showToast("Reset token is missing. Open the latest email link.", "error"); return; }
      if (password !== confirm) { showToast("Passwords do not match.", "error"); return; }
      const btn = document.getElementById("btn-link-reset-submit");
      const orig = btn.textContent;
      btn.textContent = "Updating...";
      btn.disabled = true;
      try {
        const res = await fetch(`${API_BASE}/auth/reset-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, new_password: password })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Password reset failed.");
        window.history.replaceState({}, document.title, window.location.pathname);
        resetPasswordForm.reset();
        window.closeAuthModals();
        showToast("Password updated. Sign in with your new password.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.textContent = orig;
        btn.disabled = false;
      }
    });
  }

  // Modal Register Submit
  const modalRegForm = document.getElementById("form-modal-register");
  if (modalRegForm) {
    modalRegForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = document.getElementById("modal-reg-email").value.trim();
      const password = document.getElementById("modal-reg-password").value;
      const confirm = document.getElementById("modal-reg-confirm").value;

      if (password !== confirm) {
        showToast("Passwords do not match", "error");
        return;
      }

      const btn = document.getElementById("btn-reg-submit");
      const orig = btn.textContent;
      btn.textContent = "Creating...";
      btn.disabled = true;

      try {
        const res = await fetch(`${API_BASE}/auth/register`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password })
        });

        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.detail || "Registration failed");
        }

        const data = await res.json();
        persistAuth(data.access_token, data.email || email, true);
        modalRegForm.reset();
        showToast("Account created successfully!", "success");
        window.closeAuthModals();
        showDashboardView();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.textContent = orig;
        btn.disabled = false;
      }
    });
  }

  // Google Sign In Button
  const googleBtn = document.getElementById("btn-google-auth");
  if (googleBtn) {
    googleBtn.addEventListener("click", () => {
      window.location.href = `${API_BASE}/auth/google/login`;
    });
  }

  // Sign out button
  const signOutBtn = document.getElementById("btn-signout");
  if (signOutBtn) {
    signOutBtn.addEventListener("click", () => {
      clearAuth();
      updateDashboardKPIs();
      initOrUpdateCharts();
      renderHistoryTable();
      showToast("Signed out successfully", "info");
      showLoginView();
    });
  }
}

// ============================================================================
// FORGOT PASSWORD FLOW (OPTIONAL: OTP CODE, RESET LINK, OR BOTH)
// ============================================================================
function setForgotStep(stepId) {
  document.querySelectorAll("#modal-forgot-password .forgot-step").forEach(el => {
    el.classList.remove("active");
  });
  const target = document.getElementById(stepId);
  if (target) target.classList.add("active");
}

function getOtpValue() {
  return Array.from(document.querySelectorAll("#otp-boxes .otp-digit-input"))
    .map(input => input.value.trim())
    .join("");
}

function clearOtpBoxes() {
  document.querySelectorAll("#otp-boxes .otp-digit-input").forEach(input => {
    input.value = "";
  });
}

function startOtpResendCooldown(seconds = 30) {
  const btn = document.getElementById("btn-resend-otp");
  if (!btn) return;
  if (otpResendTimer) clearInterval(otpResendTimer);
  let remaining = seconds;
  btn.disabled = true;
  btn.textContent = `Resend OTP (${remaining}s)`;
  otpResendTimer = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(otpResendTimer);
      otpResendTimer = null;
      btn.disabled = false;
      btn.textContent = "Resend OTP";
    } else {
      btn.textContent = `Resend OTP (${remaining}s)`;
    }
  }, 1000);
}

function initForgotPasswordFlow() {
  const forgotLink = document.getElementById("link-forgot-pass");
  const modal = document.getElementById("modal-forgot-password");
  const methodCards = document.querySelectorAll(".reset-method-card");
  const submitBtn = document.getElementById("btn-forgot-submit");
  const emailInput = document.getElementById("modal-forgot-email");
  const otpEmailInput = document.getElementById("modal-otp-email");

  const labelMap = {
    both: "Send OTP & Link",
    otp: "Send OTP Code",
    link: "Send Reset Link"
  };

  if (forgotLink && modal) {
    forgotLink.addEventListener("click", () => {
      window.closeAuthModals();
      setForgotStep("forgot-step-request");
      const loginEmail = (document.getElementById("login-email")?.value || "").trim();
      if (loginEmail && emailInput && !emailInput.value) {
        emailInput.value = loginEmail;
      }
      modal.classList.add("active");
    });
  }

  // Optional recovery method selector cards
  methodCards.forEach(card => {
    card.addEventListener("click", () => {
      methodCards.forEach(c => c.classList.remove("active"));
      card.classList.add("active");
      const radio = card.querySelector("input[type='radio']");
      if (radio) radio.checked = true;
      if (submitBtn && card.dataset.method) {
        submitBtn.textContent = labelMap[card.dataset.method] || "Continue";
      }
    });
  });

  // Jump straight to OTP step if user already has a code
  const haveOtpBtn = document.getElementById("btn-have-otp");
  if (haveOtpBtn) {
    haveOtpBtn.addEventListener("click", () => {
      const currentEmail = (emailInput?.value || lastForgotEmail || "").trim();
      if (otpEmailInput && currentEmail) otpEmailInput.value = currentEmail;
      setForgotStep("forgot-step-otp");
      const firstBox = document.querySelector("#otp-boxes .otp-digit-input");
      if (firstBox) firstBox.focus();
    });
  }

  const switchToOtpBtn = document.getElementById("btn-switch-to-otp");
  if (switchToOtpBtn) {
    switchToOtpBtn.addEventListener("click", () => {
      if (otpEmailInput && lastForgotEmail) otpEmailInput.value = lastForgotEmail;
      setForgotStep("forgot-step-otp");
      const firstBox = document.querySelector("#otp-boxes .otp-digit-input");
      if (firstBox) firstBox.focus();
    });
  }

  const backToMethodsBtn = document.getElementById("btn-back-to-methods");
  if (backToMethodsBtn) {
    backToMethodsBtn.addEventListener("click", () => setForgotStep("forgot-step-request"));
  }

  const linkBackBtn = document.getElementById("btn-link-back");
  if (linkBackBtn) {
    linkBackBtn.addEventListener("click", () => setForgotStep("forgot-step-request"));
  }

  // Request OTP / Link / Both
  const modalForgotForm = document.getElementById("form-modal-forgot");
  if (modalForgotForm) {
    modalForgotForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (emailInput?.value || "").trim();
      const method = document.querySelector("input[name='reset_method']:checked")?.value || "both";
      const origText = submitBtn.textContent;
      submitBtn.textContent = "Sending...";
      submitBtn.disabled = true;

      try {
        const res = await fetch(`${API_BASE}/auth/forgot-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, method })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Could not process reset request.");

        lastForgotEmail = email;
        showToast(data.message || "Reset instructions sent if email is registered.", "info");

        if (method === "link") {
          const msgEl = document.getElementById("forgot-link-message");
          if (msgEl) {
            msgEl.textContent = `${data.message} Click the one-time link in your email (or check the FastAPI server console if SMTP is not configured locally).`;
          }
          setForgotStep("forgot-step-link-sent");
        } else {
          if (otpEmailInput) otpEmailInput.value = email;
          const subtitleEl = document.getElementById("forgot-otp-subtitle");
          if (subtitleEl) {
            subtitleEl.textContent =
              method === "both"
                ? "We sent both a 6-digit OTP and a reset link if the account exists. Enter your OTP below or use the email link instead."
                : "If the account exists, we sent a 6-digit OTP code. Enter it below with your new password (check server console if SMTP isn't configured).";
          }
          clearOtpBoxes();
          setForgotStep("forgot-step-otp");
          startOtpResendCooldown(30);
          const firstBox = document.querySelector("#otp-boxes .otp-digit-input");
          if (firstBox) firstBox.focus();
        }
      } catch (err) {
        showToast(err.message || "Unable to send reset request.", "error");
      } finally {
        submitBtn.textContent = origText;
        submitBtn.disabled = false;
      }
    });
  }

  // Resend OTP button
  const resendBtn = document.getElementById("btn-resend-otp");
  if (resendBtn) {
    resendBtn.addEventListener("click", async () => {
      const email = (otpEmailInput?.value || lastForgotEmail || "").trim();
      if (!email) {
        showToast("Enter your email address first.", "warning");
        return;
      }
      resendBtn.disabled = true;
      try {
        const res = await fetch(`${API_BASE}/auth/forgot-password`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, method: "otp" })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Could not resend OTP.");
        lastForgotEmail = email;
        clearOtpBoxes();
        showToast(data.message || "A new OTP has been sent if the email is registered.", "info");
        startOtpResendCooldown(30);
      } catch (err) {
        showToast(err.message, "error");
        resendBtn.disabled = false;
      }
    });
  }

  // 6-digit OTP box navigation & paste handling
  const otpInputs = Array.from(document.querySelectorAll("#otp-boxes .otp-digit-input"));
  otpInputs.forEach((input, idx) => {
    input.addEventListener("input", () => {
      const digits = input.value.replace(/\D/g, "");
      input.value = digits.slice(-1);
      if (input.value && idx < otpInputs.length - 1) {
        otpInputs[idx + 1].focus();
      }
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && !input.value && idx > 0) {
        otpInputs[idx - 1].focus();
        otpInputs[idx - 1].value = "";
      } else if (e.key === "ArrowLeft" && idx > 0) {
        otpInputs[idx - 1].focus();
      } else if (e.key === "ArrowRight" && idx < otpInputs.length - 1) {
        otpInputs[idx + 1].focus();
      }
    });
    input.addEventListener("paste", (e) => {
      e.preventDefault();
      const pasted = (e.clipboardData || window.clipboardData).getData("text").replace(/\D/g, "").slice(0, 6);
      if (!pasted) return;
      pasted.split("").forEach((ch, i) => {
        if (otpInputs[i]) otpInputs[i].value = ch;
      });
      const focusIdx = Math.min(pasted.length, otpInputs.length - 1);
      otpInputs[focusIdx].focus();
    });
  });

  // Verify OTP + Update Password Submit
  const otpForm = document.getElementById("form-modal-reset-otp");
  if (otpForm) {
    otpForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (otpEmailInput?.value || "").trim();
      const otp = getOtpValue();
      const newPassword = document.getElementById("modal-otp-new-password").value;
      const confirmPassword = document.getElementById("modal-otp-confirm-password").value;

      if (!/^\d{6}$/.test(otp)) {
        showToast("Please enter the complete 6-digit OTP code.", "warning");
        return;
      }
      if (newPassword !== confirmPassword) {
        showToast("Passwords do not match.", "error");
        return;
      }

      const btn = document.getElementById("btn-otp-submit");
      const orig = btn.textContent;
      btn.textContent = "Verifying...";
      btn.disabled = true;

      try {
        const res = await fetch(`${API_BASE}/auth/reset-password-otp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, otp, new_password: newPassword })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "OTP verification failed.");
        otpForm.reset();
        clearOtpBoxes();
        window.closeAuthModals();
        showToast("Password updated using OTP. Sign in with your new password.", "success");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.textContent = orig;
        btn.disabled = false;
      }
    });
  }
}

// ============================================================================
// NAVIGATION (TABS)
// ============================================================================
function initNavigationEvents() {
  const navItems = document.querySelectorAll(".sidebar-nav .nav-item");
  navItems.forEach(item => {
    item.addEventListener("click", (e) => {
      e.preventDefault();
      navItems.forEach(i => i.classList.remove("active"));
      item.classList.add("active");
      const target = item.dataset.nav;
      switchTab(target);
    });
  });
}

function switchTab(tabId) {
  state.activeTab = tabId;
  const tabContents = document.querySelectorAll(".view-tab-content");
  tabContents.forEach(tab => tab.classList.remove("active"));
  const activeContent = document.getElementById(`tab-content-${tabId}`);
  if (activeContent) {
    activeContent.classList.add("active");
  }

  if (tabId === "history") renderHistoryTable();
  if (tabId === "analyst") loadAdvancedCenter();
}

// ============================================================================
// CHARTS (Chart.js)
// ============================================================================
function initOrUpdateCharts() {
  if (typeof Chart === "undefined") {
    console.warn("Chart.js not yet loaded. Will retry.");
    return;
  }

  // 1. Transaction Distribution Donut Chart (handles 0-prediction state safely)
  const donutCtx = document.getElementById("chart-distribution");
  if (donutCtx) {
    if (state.charts.distribution) state.charts.distribution.destroy();
    const hasData = state.stats.legitimate + state.stats.fraud > 0;
    state.charts.distribution = new Chart(donutCtx, {
      type: "doughnut",
      data: {
        labels: hasData ? ["Legitimate", "Fraud"] : ["No Data Yet"],
        datasets: [{
          data: hasData ? [state.stats.legitimate, state.stats.fraud] : [1],
          backgroundColor: hasData ? ["#0084ff", "#ff3b30"] : ["#e2e8f0"],
          borderWidth: 2,
          borderColor: "#ffffff",
          hoverOffset: hasData ? 6 : 0
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: "right",
            labels: {
              boxWidth: 12,
              font: { family: "Inter", size: 12, weight: 600 },
              color: "#334155",
              generateLabels: (chart) => {
                if (!hasData) {
                  return [{
                    text: "No predictions yet",
                    fillStyle: "#e2e8f0",
                    strokeStyle: "#ffffff",
                    lineWidth: 1,
                    index: 0
                  }];
                }
                const data = chart.data;
                return data.labels.map((label, i) => {
                  const val = data.datasets[0].data[i] || 0;
                  return {
                    text: `${label} (${val.toLocaleString()})`,
                    fillStyle: data.datasets[0].backgroundColor[i],
                    strokeStyle: "#ffffff",
                    lineWidth: 1,
                    index: i
                  };
                });
              }
            }
          },
          tooltip: {
            callbacks: {
              label: (context) => {
                if (!hasData) return " Score a transaction to see distribution";
                const val = context.raw || 0;
                const total = state.stats.total || (state.stats.legitimate + state.stats.fraud);
                const pct = total > 0 ? ((val / total) * 100).toFixed(2) : "0.00";
                return ` ${context.label}: ${val.toLocaleString()} (${pct}%)`;
              }
            }
          }
        },
        cutout: "60%"
      }
    });
  }

  // 2. Model Performance Bar Chart (Matching Image 1)
  const barCtx = document.getElementById("chart-performance");
  if (barCtx) {
    if (state.charts.performance) state.charts.performance.destroy();
    state.charts.performance = new Chart(barCtx, {
      type: "bar",
      data: {
        labels: ["Accuracy", "Precision", "Recall", "F1-Score"],
        datasets: [{
          data: [
            state.stats.accuracy, 
            state.stats.precision, 
            state.stats.recall, 
            state.stats.f1
          ],
          backgroundColor: ["#0084ff", "#00c853", "#ff9100", "#9c27b0"],
          borderRadius: 6,
          barPercentage: 0.65
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: (context) => ` Score: ${context.raw}`
            }
          }
        },
        scales: {
          y: {
            min: 0.0,
            max: 1.0,
            ticks: {
              stepSize: 0.2,
              color: "#64748b",
              font: { family: "Inter", size: 11 }
            },
            grid: { color: "#e2e8f0" }
          },
          x: {
            ticks: {
              color: "#334155",
              font: { family: "Inter", size: 12, weight: 600 }
            },
            grid: { display: false }
          }
        }
      }
    });
  }

  // 3. Fraud Trends Over Time Line Chart (populated from real history)
  const lineCtx = document.getElementById("chart-trends");
  if (lineCtx) {
    if (state.charts.trends) state.charts.trends.destroy();
    const recent = [...state.history].slice(0, 12).reverse();
    const trendLabels = recent.map(r => `#${r.id}`);
    const normalSeries = recent.map(r => r.decision === "FRAUD REVIEW" ? 0 : Number((Number(r.risk_score || 0) / 100).toFixed(3)));
    const fraudSeries = recent.map(r => r.decision === "FRAUD REVIEW" ? Number((Number(r.risk_score || 0) / 100).toFixed(3)) : 0);

    state.charts.trends = new Chart(lineCtx, {
      type: "line",
      data: {
        labels: trendLabels,
        datasets: [
          {
            label: "Normal",
            data: normalSeries,
            borderColor: "#0084ff",
            backgroundColor: "rgba(0, 132, 255, 0.08)",
            pointBackgroundColor: "#0084ff",
            pointRadius: 4,
            pointHoverRadius: 6,
            tension: 0.25,
            fill: false
          },
          {
            label: "Fraud",
            data: fraudSeries,
            borderColor: "#ff3b30",
            backgroundColor: "rgba(255, 59, 48, 0.08)",
            pointBackgroundColor: "#ff3b30",
            pointRadius: 4,
            pointHoverRadius: 6,
            tension: 0.25,
            fill: false
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: "top",
            labels: {
              boxWidth: 12,
              font: { family: "Inter", size: 12, weight: 600 },
              color: "#334155"
            }
          }
        },
        scales: {
          y: {
            min: 0.0,
            max: 1.0,
            ticks: {
              stepSize: 0.5,
              color: "#64748b",
              font: { family: "Inter", size: 11 }
            },
            grid: { color: "#e2e8f0" }
          },
          x: {
            ticks: {
              color: "#334155",
              font: { family: "Inter", size: 11 }
            },
            grid: { display: false }
          }
        }
      }
    });
  }
}

// ============================================================================
// BACKEND DATA LOADING
// ============================================================================
async function loadBackendData() {
  try {
    const headers = state.token ? { "Authorization": `Bearer ${state.token}` } : {};
    
    // 1. Fetch Metrics
    const metricsRes = await fetch(`${API_BASE}/metrics`, { headers });
    if (!metricsRes.ok) throw new Error(`Dashboard request failed (${metricsRes.status})`);
    const metrics = await metricsRes.json();
    state.stats.total = metrics.total_predictions || 0;
    state.stats.fraud = metrics.flagged || 0;
    state.stats.legitimate = metrics.legitimate || 0;
    state.stats.latency = metrics.total_predictions > 0
      ? `${Number(metrics.avg_latency_ms || 0).toFixed(1)}ms`
      : "—";

    if (metrics.model) {
      if (metrics.model.accuracy !== undefined) state.stats.accuracy = metrics.model.accuracy;
      if (metrics.model.precision !== undefined) state.stats.precision = metrics.model.precision;
      if (metrics.model.recall !== undefined) state.stats.recall = metrics.model.recall;
      if (metrics.model.f1 !== undefined) state.stats.f1 = metrics.model.f1;
      const metricIds = {
        accuracy: "kpi-model-accuracy", precision: "kpi-model-precision",
        recall: "kpi-model-recall", f1: "kpi-model-f1"
      };
      Object.entries(metricIds).forEach(([key,id]) => {
        const el=document.getElementById(id);
        if(el && metrics.model[key] !== undefined) el.textContent=Number(metrics.model[key]).toFixed(3);
      });
      const thresholdEl=document.getElementById("kpi-model-threshold");
      if(thresholdEl && metrics.model.threshold !== undefined) thresholdEl.textContent=Number(metrics.model.threshold).toFixed(3);
      const paramsEl=document.getElementById("kpi-model-params");
      if(paramsEl && metrics.model.best_params) {
        paramsEl.textContent=Object.entries(metrics.model.best_params).map(([k,v])=>`${k}=${v}`).join(", ");
      }
    }

    // 2. Fetch History (up to 100 recent records for table & trends chart)
    const historyRes = await fetch(`${API_BASE}/history?limit=100`, { headers });
    if (!historyRes.ok) throw new Error(`History request failed (${historyRes.status})`);
    state.history = await historyRes.json();

    updateDashboardKPIs();
    initOrUpdateCharts();
    renderHistoryTable();
  } catch (err) {
    console.error("Unable to load authenticated SentinelGuard data:", err.message);
    if (String(err.message).includes("401") || String(err.message).includes("403")) {
      clearAuth();
      showLoginView();
      showToast("Your session expired. Please sign in again.", "warning");
    }
  }
}

function updateDashboardKPIs() {
  const elTotal = document.getElementById("kpi-total-tx");
  const elFraud = document.getElementById("kpi-fraud-tx");
  const elLegit = document.getElementById("kpi-legit-tx");
  const elLatency = document.getElementById("kpi-latency");

  if (elTotal) elTotal.textContent = state.stats.total.toLocaleString();
  if (elFraud) {
    const pct = (state.stats.total ? (state.stats.fraud / state.stats.total) * 100 : 0).toFixed(2);
    elFraud.innerHTML = `${state.stats.fraud.toLocaleString()} <span style="font-size:14px;color:#ef4444;font-weight:600">(${pct}%)</span>`;
  }
  if (elLegit) {
    const pct = (state.stats.total ? (state.stats.legitimate / state.stats.total) * 100 : 0).toFixed(2);
    elLegit.textContent = `${pct}%`;
  }
  if (elLatency) elLatency.textContent = state.stats.latency;
}

// ============================================================================
// REAL-TIME TRANSACTION SCORING & PREDICTION
// ============================================================================
function initPredictionForms() {
  // 1. Dashboard Inline Prediction Form
  const dashForm = document.getElementById("dash-prediction-form");
  if (dashForm) {
    dashForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      await handlePredictionSubmission(dashForm);
    });
  }

  // 2. Standalone Lab Form
  const labForm = document.getElementById("lab-prediction-form");
  if (labForm) {
    labForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      await handlePredictionSubmission(labForm, true);
    });
  }

  // Presets in Standalone Lab
  document.querySelectorAll(".btn-preset").forEach(btn => {
    btn.addEventListener("click", () => {
      const preset = btn.dataset.preset;
      applyPreset(preset);
    });
  });
}

function applyPreset(presetType) {
  if (presetType === "high-risk") {
    setFormValues(1250.50, 14, "Online Shopping", 1, 1, 0.15, 8, 28);
  } else if (presetType === "normal-grocery") {
    setFormValues(45.20, 11, "Grocery", 0, 0, 0.98, 1, 42);
  } else if (presetType === "travel-surge") {
    setFormValues(2450.00, 23, "Travel", 1, 1, 0.45, 5, 34);
  }
}

function setFormValues(amount, hour, merchant, foreign, mismatch, trust, velocity, age) {
  const fields = {
    amount: ["dash-pred-amount", "lab-pred-amount"],
    hour: ["dash-pred-hour", "lab-pred-hour"],
    merchant: ["dash-pred-merchant", "lab-pred-merchant"],
    foreign: ["dash-pred-foreign", "lab-pred-foreign"],
    mismatch: ["dash-pred-mismatch", "lab-pred-mismatch"],
    trust: ["dash-pred-device", "lab-pred-device"],
    velocity: ["dash-pred-velocity", "lab-pred-velocity"],
    age: ["dash-pred-age", "lab-pred-age"]
  };

  fields.amount.forEach(id => { const el = document.getElementById(id); if (el) el.value = amount; });
  fields.hour.forEach(id => { const el = document.getElementById(id); if (el) el.value = hour; });
  fields.merchant.forEach(id => { const el = document.getElementById(id); if (el) el.value = merchant; });
  fields.foreign.forEach(id => { const el = document.getElementById(id); if (el) el.value = foreign ? "1" : "0"; });
  fields.mismatch.forEach(id => { const el = document.getElementById(id); if (el) el.value = mismatch ? "1" : "0"; });
  fields.trust.forEach(id => { const el = document.getElementById(id); if (el) el.value = trust; });
  fields.velocity.forEach(id => { const el = document.getElementById(id); if (el) el.value = velocity; });
  fields.age.forEach(id => { const el = document.getElementById(id); if (el) el.value = age; });
}

async function handlePredictionSubmission(form, isLab = false) {
  const btn = form.querySelector("button[type='submit']");
  const origBtnText = btn.innerHTML;
  btn.innerHTML = `<span class="spinner"></span> Scoring...`;
  btn.disabled = true;

  const prefix = isLab ? "lab-" : "dash-";
  const numVal = (id, fallback) => {
    const parsed = parseFloat(document.getElementById(id)?.value);
    return Number.isFinite(parsed) ? parsed : fallback;
  };
  const intVal = (id, fallback) => {
    const parsed = parseInt(document.getElementById(id)?.value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  };
  const deviceRaw = numVal(`${prefix}pred-device`, 0.5);
  const payload = {
    amount: numVal(`${prefix}pred-amount`, 0),
    transaction_hour: intVal(`${prefix}pred-hour`, 12),
    merchant_category: document.getElementById(`${prefix}pred-merchant`).value,
    foreign_transaction: intVal(`${prefix}pred-foreign`, 0),
    location_mismatch: intVal(`${prefix}pred-mismatch`, 0),
    device_trust_score: Math.min(Math.max(deviceRaw * 100, 0), 100),
    velocity_last_24h: intVal(`${prefix}pred-velocity`, 0),
    cardholder_age: intVal(`${prefix}pred-age`, 30)
  };

  try {
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;

    const res = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload)
    });

    if (res.status === 401 || res.status === 403) {
      clearAuth();
      showLoginView();
      showToast("Your session expired. Please sign in again.", "warning");
      return;
    }

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      const msg = Array.isArray(err.detail)
        ? err.detail.map(d => d.msg).join("; ")
        : (err.detail || `Prediction request failed (${res.status})`);
      showToast(msg, "error");
      return;
    }

    const result = await res.json();
    renderPredictionResult(result, isLab);
    showToast(`Transaction Scored: ${result.decision}`, result.decision === "FRAUD REVIEW" ? "error" : "success");

    // Add to history
    state.history.unshift({
      id: Date.now() % 100000,
      created_at: "Just now",
      amount: payload.amount,
      merchant_category: payload.merchant_category,
      risk_score: result.risk_score,
      decision: result.decision,
      latency_ms: result.latency_ms
    });

    // Update stats
    state.stats.total += 1;
    if (result.decision === "FRAUD REVIEW") state.stats.fraud += 1;
    else state.stats.legitimate += 1;
    state.stats.latency = `${Number(result.latency_ms || 0).toFixed(1)}ms`;

    updateDashboardKPIs();
    initOrUpdateCharts();
    renderHistoryTable();
  } catch (err) {
    // Only fall back to local simulation on genuine network failure (server unreachable)
    console.warn("Network error; using offline prediction fallback:", err.message);
    const simulatedRisk = calculateSimulatedRisk(payload);
    renderPredictionResult(simulatedRisk, isLab);
    showToast(`Offline Scored (API unreachable): ${simulatedRisk.decision}`, simulatedRisk.decision === "FRAUD REVIEW" ? "error" : "warning");
  } finally {
    btn.innerHTML = origBtnText;
    btn.disabled = false;
  }
}

function calculateSimulatedRisk(payload) {
  let score = 5.0;
  if (payload.amount > 1000) score += 40;
  if (payload.foreign_transaction === 1) score += 25;
  if (payload.location_mismatch === 1) score += 20;
  if (payload.device_trust_score < 40) score += 15;
  if (payload.velocity_last_24h > 4) score += 15;
  score = Math.min(Math.max(score, 0.5), 98.5);

  const decision = score > 50 ? "FRAUD REVIEW" : "LEGITIMATE";
  return {
    decision,
    risk_score: score,
    fraud_probability: score / 100,
    threshold: 0.01,
    latency_ms: 18.2,
    explanation: [
      { feature: "numeric__amount", impact: payload.amount > 1000 ? 4.5 : -2.1, direction: payload.amount > 1000 ? "increases risk" : "reduces risk" },
      { feature: "numeric__foreign_transaction", impact: payload.foreign_transaction ? 3.8 : -1.2, direction: payload.foreign_transaction ? "increases risk" : "reduces risk" },
      { feature: "numeric__location_mismatch", impact: payload.location_mismatch ? 3.2 : -1.5, direction: payload.location_mismatch ? "increases risk" : "reduces risk" },
      { feature: "numeric__device_trust_score", impact: payload.device_trust_score < 50 ? 2.8 : -3.4, direction: payload.device_trust_score < 50 ? "increases risk" : "reduces risk" }
    ]
  };
}

function renderPredictionResult(result, isLab = false) {
  const isFraud = result.decision === "FRAUD REVIEW";
  const resultCard = document.getElementById("prediction-result-card");
  if (!resultCard) return;

  const riskPct = typeof result.risk_score === "number" ? result.risk_score.toFixed(1) : result.risk_score;

  // Format top 3 factors cleanly (escaped for XSS safety)
  const factorsHtml = (result.explanation || []).slice(0, 3).map(exp => {
    const rawName = String(exp.feature || "").replace("numeric__", "").replace("cat__", "").replace(/_/g, " ");
    const cleanName = escapeHtml(rawName.charAt(0).toUpperCase() + rawName.slice(1));
    const isRiskUp = exp.direction === "increases risk" || Number(exp.impact) > 0;
    return `
      <li class="factor-item">
        <div class="factor-name">
          <span class="factor-dot" style="background:${isRiskUp ? '#ef4444' : '#10b981'}"></span>
          <span>${cleanName}</span>
        </div>
        <span class="factor-badge ${isRiskUp ? 'badge-risk-up' : 'badge-risk-down'}">
          ${isRiskUp ? '▲ Increases risk' : '▼ Low risk'}
        </span>
      </li>
    `;
  }).join("");

  resultCard.innerHTML = `
    <div class="prediction-result-banner ${isFraud ? 'banner-fraud' : 'banner-legit'}">
      <div class="banner-icon">
        ${isFraud 
          ? `<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`
          : `<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`
        }
      </div>
      <div class="banner-text">
        <h3>${isFraud ? 'Fraudulent Transaction Detected!' : 'Legitimate Transaction Approved'}</h3>
        <p>Risk Score: ${riskPct}%</p>
      </div>
    </div>
    <div class="top-factors-heading">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
      Top Factors (SHAP Analysis):
    </div>
    <ul class="factors-list">
      ${factorsHtml}
    </ul>
  `;

  // If in Lab tab, update detailed lab explanation container too
  const labExplanation = document.getElementById("lab-shap-details");
  if (labExplanation) {
    labExplanation.innerHTML = `
      <div class="stat-pill-row" style="display:flex;gap:12px;margin-bottom:16px;">
        <div style="background:#f1f5f9;padding:8px 14px;border-radius:8px;font-size:12px;font-weight:600">Decision: <b style="color:${isFraud ? '#ef4444' : '#10b981'}">${result.decision}</b></div>
        <div style="background:#f1f5f9;padding:8px 14px;border-radius:8px;font-size:12px;font-weight:600">Risk Score: <b>${riskPct}%</b></div>
        <div style="background:#f1f5f9;padding:8px 14px;border-radius:8px;font-size:12px;font-weight:600">Latency: <b>${result.latency_ms ? result.latency_ms.toFixed(1) : '18.4'} ms</b></div>
      </div>
      <table class="custom-table">
        <thead>
          <tr>
            <th>Feature</th>
            <th>SHAP Impact Value</th>
            <th>Risk Influence</th>
          </tr>
        </thead>
        <tbody>
          ${(result.explanation || []).map(exp => `
            <tr>
              <td><b>${escapeHtml(exp.feature)}</b></td>
              <td>${typeof exp.impact === "number" ? exp.impact.toFixed(4) : 'N/A'}</td>
              <td><span class="factor-badge ${Number(exp.impact) > 0 ? 'badge-risk-up' : 'badge-risk-down'}">${escapeHtml(exp.direction)}</span></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }
}

// ============================================================================
// TRANSACTION HISTORY TABLE & SEARCH
// ============================================================================
function initHistorySearch() {
  const input = document.getElementById("history-search");
  if (!input) return;
  input.addEventListener("input", () => {
    state.historyQuery = input.value.trim().toLowerCase();
    renderHistoryTable();
  });
}

function renderHistoryTable() {
  const tbody = document.getElementById("history-table-body");
  if (!tbody) return;

  const q = state.historyQuery || "";
  const rows = q
    ? state.history.filter(row =>
        String(row.id).toLowerCase().includes(q) ||
        String(row.merchant_category || "").toLowerCase().includes(q) ||
        String(row.decision || "").toLowerCase().includes(q) ||
        String(row.created_at || "").toLowerCase().includes(q) ||
        String(row.amount || "").toLowerCase().includes(q)
      )
    : state.history;

  if (!rows.length) {
    const emptyMsg = state.history.length
      ? "No matching transactions found for your search."
      : "No transaction predictions have been recorded for this account yet.";
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:24px;color:#64748b;">${emptyMsg}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(row => {
    const isFraud = row.decision === "FRAUD REVIEW";
    const risk = typeof row.risk_score === "number" ? row.risk_score.toFixed(1) : escapeHtml(row.risk_score);
    const amount = typeof row.amount === "number" ? `$${row.amount.toFixed(2)}` : `$${escapeHtml(row.amount)}`;
    const latency = typeof row.latency_ms === "number" ? `${row.latency_ms.toFixed(1)} ms` : `${escapeHtml(row.latency_ms)} ms`;

    return `
      <tr>
        <td><b>#${escapeHtml(row.id)}</b></td>
        <td>${escapeHtml(row.created_at || 'Recent')}</td>
        <td><b>${amount}</b></td>
        <td>${escapeHtml(row.merchant_category)}</td>
        <td>${risk}%</td>
        <td>
          <span class="status-pill ${isFraud ? 'status-pill-fraud' : 'status-pill-legit'}">
            ${isFraud ? '⚠️ FRAUD REVIEW' : '✓ LEGITIMATE'}
          </span>
        </td>
        <td>${latency}</td>
      </tr>
    `;
  }).join("");
}


// ============================================================================
// ADVANCED ANALYST CENTER
// ============================================================================
async function authenticatedFetch(path, options = {}) {
  if (!state.token) throw new Error("Please sign in again.");
  const headers = {...(options.headers || {}), "Authorization": `Bearer ${state.token}`};
  if (!(options.body instanceof FormData)) headers["Content-Type"] = headers["Content-Type"] || "application/json";
  const response = await fetch(`${API_BASE}${path}`, {...options, headers});
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || payload.message || `Request failed (${response.status})`);
  return payload;
}
function readJsonEditor(id) {
  try { return JSON.parse(document.getElementById(id).value); }
  catch (e) { throw new Error(`Invalid JSON in ${id}: ${e.message}`); }
}
function showAdvancedOutput(id, data) {
  const el=document.getElementById(id);
  if (el) el.textContent=JSON.stringify(data,null,2);
}
async function loadAdvancedCenter() {
  try {
    const status=await authenticatedFetch("/advanced/status");
    const set=(id,value)=>{const el=document.getElementById(id);if(el)el.textContent=value;};
    set("adv-status-if",status.isolation_forest?"Trained":"Needs training");
    set("adv-status-ae",status.autoencoder?"Trained":"Optional / not trained");
    set("adv-status-gnn",status.graph_gnn?.available?(status.graph_gnn.trained_model?"Trained":"Installed; model not trained"):"Optional dependency missing");
    set("adv-status-drift",status.evidently?"Installed":"Optional dependency missing");
    set("adv-status-river",status.river?"Installed":"Optional dependency missing");
    set("adv-status-vlm",status.bedrock_vlm_configured?"Configured":"AWS model ID missing");
    await refreshAnalystAlerts();
  } catch(err) { showToast(err.message,"error"); }
}
async function refreshAnalystAlerts() {
  try {
    const alerts=await authenticatedFetch("/alerts?limit=100");
    const root=document.getElementById("advanced-alert-list");
    if(!root)return;
    if(!alerts.length){root.textContent="No analyst alerts have been generated yet.";return;}
    root.innerHTML="";
    alerts.forEach(alert=>{
      const card=document.createElement("div"); card.className="advanced-alert-row";
      const info=document.createElement("div");
      const title=document.createElement("strong"); title.textContent=alert.title;
      const detail=document.createElement("p"); detail.textContent=`${alert.alert_type} • ${alert.severity} • ${alert.status} • ${alert.created_at}`;
      info.append(title,detail); card.append(info);
      if(alert.status==="open"){
        const btn=document.createElement("button");btn.className="btn-advanced btn-advanced-secondary";btn.textContent="Acknowledge";
        btn.addEventListener("click",async()=>{try{await authenticatedFetch(`/alerts/${alert.id}/acknowledge`,{method:"POST"});await refreshAnalystAlerts();}catch(e){showToast(e.message,"error");}});
        card.append(btn);
      }
      root.append(card);
    });
  } catch(err){showToast(err.message,"error");}
}
function initAnalystEvents() {
  const bindJson=(buttonId,path,inputId,outputId)=>{
    const button=document.getElementById(buttonId);if(!button)return;
    button.addEventListener("click",async()=>{
      button.disabled=true;
      try{const payload=readJsonEditor(inputId);const result=await authenticatedFetch(path,{method:"POST",body:JSON.stringify(payload)});showAdvancedOutput(outputId,result);await refreshAnalystAlerts();}
      catch(err){showAdvancedOutput(outputId,{error:err.message});}
      finally{button.disabled=false;}
    });
  };
  bindJson("btn-agent-analysis","/advanced/agents/analyze","advanced-tx-json","advanced-agent-output");
  bindJson("btn-anomaly-analysis","/advanced/anomaly","advanced-tx-json","advanced-agent-output");
  bindJson("btn-graph-analysis","/advanced/graph/analyze","advanced-graph-json","advanced-graph-output");
  bindJson("btn-drift-check","/advanced/drift/check","advanced-drift-json","advanced-drift-output");
  bindJson("btn-fedavg","/advanced/federated/aggregate","advanced-fed-json","advanced-fed-output");
  bindJson("btn-online-predict","/advanced/online/predict","advanced-online-json","advanced-online-output");
  const learn=document.getElementById("btn-online-learn");
  if(learn)learn.addEventListener("click",async()=>{
    try{
      const features=readJsonEditor("advanced-online-json");
      const label=Number(document.getElementById("advanced-online-label").value);
      const result=await authenticatedFetch("/advanced/online/feedback",{method:"POST",body:JSON.stringify({features,label})});
      showAdvancedOutput("advanced-online-output",result);
    }catch(e){showAdvancedOutput("advanced-online-output",{error:e.message});}
  });
  const cheque=document.getElementById("btn-cheque-analysis");
  if(cheque)cheque.addEventListener("click",async()=>{
    const file=document.getElementById("advanced-cheque-file").files[0];
    if(!file){showAdvancedOutput("advanced-cheque-output",{error:"Choose a cheque image first."});return;}
    const form=new FormData();form.append("image",file);
    try{const result=await authenticatedFetch("/advanced/cheque/analyze",{method:"POST",body:form});showAdvancedOutput("advanced-cheque-output",result);await refreshAnalystAlerts();}
    catch(e){showAdvancedOutput("advanced-cheque-output",{error:e.message});}
  });
  const refresh=document.getElementById("btn-refresh-alerts");
  if(refresh)refresh.addEventListener("click",refreshAnalystAlerts);
}

// ============================================================================
// TOAST NOTIFICATIONS
// ============================================================================
function showToast(message, type = "info") {
  let container = document.querySelector(".toast-container");
  if (!container) {
    container = document.createElement("div");
    container.className = "toast-container";
    document.body.appendChild(container);
  }

  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  const msgSpan = document.createElement("span");
  msgSpan.textContent = message;
  const closeBtn = document.createElement("button");
  closeBtn.style.cssText = "background:none;border:none;color:white;cursor:pointer;font-size:16px;margin-left:12px;";
  closeBtn.textContent = "\u00d7";
  closeBtn.addEventListener("click", () => toast.remove());
  toast.append(msgSpan, closeBtn);
  container.appendChild(toast);

  setTimeout(() => {
    toast.remove();
  }, 4000);
}
