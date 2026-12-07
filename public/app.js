const $ = s => document.querySelector(s);

let mode = 'login';
let toastTimer;

function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.add('show');

  clearTimeout(toastTimer);

  toastTimer = setTimeout(
    () => el.classList.remove('show'),
    2600
  );
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {})
    },
    ...options
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.message || data.error || `Request failed (${response.status})`
    );
  }

  return data;
}

function showKey(key) {
  if (!key) return;

  $('#new-key-value').textContent = key;
  $('#modal').classList.remove('hidden');
}

function setMode(next) {
  mode = next;

  document.querySelectorAll('.tab').forEach(button => {
    button.classList.toggle(
      'active',
      button.dataset.tab === next
    );
  });

  $('#form-title').textContent =
    next === 'login'
      ? 'С возвращением'
      : 'Создать аккаунт';

  $('#form-subtitle').textContent =
    next === 'login'
      ? 'Войди в свой аккаунт Galaxy.'
      : 'После регистрации ты получишь личный API-ключ.';

  $('#submit-auth').innerHTML =
    next === 'login'
      ? 'Войти <span>→</span>'
      : 'Создать аккаунт <span>→</span>';

  $('#auth-form [name="password"]').autocomplete =
    next === 'login'
      ? 'current-password'
      : 'new-password';

  $('#auth-error').textContent = '';
}

async function loadDashboard() {
  const data = await api('/api/account');

  $('#account-email').textContent = data.user.email;

  $('#key-prefix').textContent = data.key
    ? `${data.key.key_prefix}••••••••AI`
    : 'Ключ не создан';

  $('#usage-day').textContent = data.usage.day;
  $('#usage-month').textContent = data.usage.month;

  $('#daily-limit').textContent =
    `из ${data.limits.daily} запросов в сутки`;

  $('#limit-day').textContent = data.limits.daily;
  $('#limit-minute').textContent = data.limits.perMinute;

  $('#auth-view').classList.add('hidden');
  $('#dashboard-view').classList.remove('hidden');
}

async function checkGoogleKey() {
  try {
    const data = await api('/api/auth/consume-google-key', { method: 'POST' });

    if (data.apiKey) {
      showKey(data.apiKey);
    }
  } catch (error) {
    console.error('[Galaxy Google key]', error);
  }
}

async function checkSession() {
  try {
    await loadDashboard();
    await checkGoogleKey();
  } catch {
    $('#auth-view').classList.remove('hidden');
    $('#dashboard-view').classList.add('hidden');
  }
}

document.querySelectorAll('.tab').forEach(button => {
  button.addEventListener('click', () => {
    setMode(button.dataset.tab);
  });
});

$('#auth-form').addEventListener('submit', async event => {
  event.preventDefault();

  const button = $('#submit-auth');
  const form = new FormData(event.currentTarget);

  button.disabled = true;
  $('#auth-error').textContent = '';

  try {
    const endpoint = mode === 'login'
      ? '/api/auth/login'
      : '/api/auth/register';

    const data = await api(endpoint, {
      method: 'POST',
      body: JSON.stringify({
        email: form.get('email'),
        password: form.get('password')
      })
    });

    if (data.apiKey) {
      showKey(data.apiKey);
    }

    await loadDashboard();
    event.currentTarget.reset();
  } catch (error) {
    $('#auth-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$('#logout').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', {
      method: 'POST',
      body: '{}'
    });
  } finally {
    $('#dashboard-view').classList.add('hidden');
    $('#auth-view').classList.remove('hidden');
    setMode('login');
  }
});

$('#rotate-key').addEventListener('click', async () => {
  if (!confirm(
    'Перевыпустить ключ? Старый ключ сразу перестанет работать.'
  )) {
    return;
  }

  const button = $('#rotate-key');
  button.disabled = true;

  try {
    const data = await api('/api/keys/rotate', {
      method: 'POST',
      body: '{}'
    });

    showKey(data.apiKey);
    await loadDashboard();
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
});

$('#copy-key').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(
      $('#new-key-value').textContent
    );

    toast('Ключ скопирован');
  } catch {
    toast('Не удалось скопировать — выдели ключ вручную');
  }
});

$('#close-modal').addEventListener('click', () => {
  $('#modal').classList.add('hidden');
});

// Handle Google OAuth cancellation.
const params = new URLSearchParams(location.search);

if (params.get('google') === 'cancelled') {
  toast('Вход через Google отменён');

  history.replaceState(
    {},
    '',
    location.pathname
  );
}

checkSession();
