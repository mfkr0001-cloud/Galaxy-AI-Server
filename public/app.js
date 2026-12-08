const $ = id => document.getElementById(id);

const state = {
  token: localStorage.getItem("galaxy.keys.token") || "",
  mode: "login",
  newKey: ""
};

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {})
  };

  if (state.token) {
    headers.Authorization = `Bearer ${state.token}`;
  }

  const response = await fetch(path, {
    ...options,
    headers
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      data.message || data.error || `HTTP ${response.status}`
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function showMessage(message, type = "error") {
  const element = $("authMessage");

  element.textContent = message;
  element.className = `message ${type}`;
}

function setAuthMode(mode) {
  state.mode = mode;

  const isLogin = mode === "login";

  $("loginTab").classList.toggle("active", isLogin);
  $("registerTab").classList.toggle("active", !isLogin);

  $("authTitle").textContent = isLogin
    ? "Добро пожаловать"
    : "Создать аккаунт";

  $("authSubtitle").textContent = isLogin
    ? "Войди в свой аккаунт Galaxy."
    : "Зарегистрируй свой Galaxy Account.";

  $("authSubmit").textContent = isLogin
    ? "Войти"
    : "Создать аккаунт";

  $("password").autocomplete = isLogin
    ? "current-password"
    : "new-password";

  showMessage("");
}

function showAuth() {
  $("authView").classList.remove("hidden");
  $("dashboardView").classList.add("hidden");
}

function showDashboard() {
  $("authView").classList.add("hidden");
  $("dashboardView").classList.remove("hidden");
}

function logout() {
  state.token = "";
  state.newKey = "";

  localStorage.removeItem("galaxy.keys.token");

  showAuth();
  setAuthMode("login");
}

async function handleAuth(event) {
  event.preventDefault();

  const email = $("email").value.trim();
  const password = $("password").value;
  const isLogin = state.mode === "login";

  $("authSubmit").disabled = true;
  $("authSubmit").textContent = "Подожди...";

  try {
    const result = await api(
      isLogin
        ? "/api/account/login"
        : "/api/account/register",
      {
        method: "POST",
        body: JSON.stringify({ email, password })
      }
    );

    state.token = result.token;

    localStorage.setItem(
      "galaxy.keys.token",
      state.token
    );

    $("password").value = "";

    await loadDashboard();
  } catch (error) {
    showMessage(error.message);
  } finally {
    $("authSubmit").disabled = false;
    $("authSubmit").textContent =
      state.mode === "login" ? "Войти" : "Создать аккаунт";
  }
}

async function loadDashboard() {
  try {
    const result = await api("/api/account/me");

    $("accountEmail").textContent = result.user.email;

    showDashboard();

    await Promise.all([
      loadKeys(),
      loadUsage()
    ]);
  } catch (error) {
    if (error.status === 401) {
      logout();
      return;
    }

    showAuth();
    showMessage(error.message);
  }
}

async function loadKeys() {
  const container = $("keysList");

  try {
    const result = await api("/api/account/keys");
    const keys = result.keys || [];

    if (!keys.length) {
      container.innerHTML = `
        <div class="empty-state">
          Пока нет API-ключей. Создай первый ключ.
        </div>
      `;
      return;
    }

    container.innerHTML = keys.map(key => {
      const created = new Date(key.createdAt).toLocaleDateString("ru-RU");

      return `
        <div class="key-row">
          <div class="key-main">
            <div class="key-icon">⌘</div>
            <div class="key-info">
              <strong>Galaxy API key #${escapeHTML(key.id)}</strong>
              <span>${escapeHTML(key.prefix)}••••••••</span>
              <small>Создан: ${escapeHTML(created)}</small>
            </div>
          </div>

          <div class="key-actions">
            <span class="key-status ${key.revoked ? "revoked" : "active"}">
              ${key.revoked ? "Отключён" : "Активен"}
            </span>

            ${
              key.revoked
                ? ""
                : `<button
                    class="revoke-button"
                    type="button"
                    data-revoke="${escapeHTML(key.id)}"
                  >Отключить</button>`
            }
          </div>
        </div>
      `;
    }).join("");

    container.querySelectorAll("[data-revoke]").forEach(button => {
      button.addEventListener("click", () => {
        revokeKey(button.dataset.revoke);
      });
    });
  } catch (error) {
    container.innerHTML = `
      <div class="empty-state error-text">
        ${escapeHTML(error.message)}
      </div>
    `;
  }
}

async function createKey() {
  const name = "Galaxy API key";

  $("createKeyButton").disabled = true;

  try {
    const result = await api("/api/account/keys", {
      method: "POST",
      body: JSON.stringify({ name })
    });

    state.newKey = result.key.key;

    $("newKeyValue").textContent = state.newKey;
    $("newKeyBox").classList.remove("hidden");

    await loadKeys();
  } catch (error) {
    alert(error.message);
  } finally {
    $("createKeyButton").disabled = false;
  }
}

async function revokeKey(id) {
  if (!confirm(
    "Отключить этот API-ключ? Приложения, использующие его, потеряют доступ."
  )) {
    return;
  }

  try {
    await api(`/api/account/keys/${encodeURIComponent(id)}`, {
      method: "DELETE"
    });

    await loadKeys();
  } catch (error) {
    alert(error.message);
  }
}

async function loadUsage() {
  try {
    const result = await api("/api/account/usage");
    const usage = result.usage || {};

    $("totalUsage").textContent = usage.total ?? 0;
    $("successUsage").textContent = usage.successful ?? 0;
    $("failedUsage").textContent = usage.failed ?? 0;
  } catch {
    $("totalUsage").textContent = "—";
    $("successUsage").textContent = "—";
    $("failedUsage").textContent = "—";
  }
}

async function copyNewKey() {
  if (!state.newKey) return;

  try {
    await navigator.clipboard.writeText(state.newKey);

    $("copyKeyButton").textContent = "Скопировано";

    setTimeout(() => {
      $("copyKeyButton").textContent = "Копировать";
    }, 1800);
  } catch {
    alert("Не удалось скопировать ключ. Выдели его и скопируй вручную.");
  }
}

$("loginTab").addEventListener("click", () => {
  setAuthMode("login");
});

$("registerTab").addEventListener("click", () => {
  setAuthMode("register");
});

$("authForm").addEventListener("submit", handleAuth);
$("logoutButton").addEventListener("click", logout);
$("createKeyButton").addEventListener("click", createKey);
$("copyKeyButton").addEventListener("click", copyNewKey);

if (state.token) {
  loadDashboard();
} else {
  showAuth();
}
