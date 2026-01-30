// SimpleWebAuthn browser helpers (loaded via script tag as SimpleWebAuthnBrowser global)
const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;

// DOM elements
const authView = document.getElementById('auth-view');
const dashboardView = document.getElementById('dashboard-view');
const loginBtn = document.getElementById('login-btn');
const registerBtn = document.getElementById('register-btn');
const logoutBtn = document.getElementById('logout-btn');
const errorMsg = document.getElementById('error-msg');
const successMsg = document.getElementById('success-msg');
const userEmail = document.getElementById('user-email');

// Utility functions
function showError(message) {
  errorMsg.textContent = message;
  errorMsg.classList.remove('hidden');
  successMsg.classList.add('hidden');
}

function showSuccess(message) {
  successMsg.textContent = message;
  successMsg.classList.remove('hidden');
  errorMsg.classList.add('hidden');
}

function clearMessages() {
  errorMsg.classList.add('hidden');
  successMsg.classList.add('hidden');
}

function setLoading(button, loading) {
  button.classList.toggle('loading', loading);
  button.disabled = loading;
}

function showDashboard(displayName) {
  authView.classList.add('hidden');
  dashboardView.classList.remove('hidden');
  userEmail.textContent = displayName;
}

function showAuth() {
  dashboardView.classList.add('hidden');
  authView.classList.remove('hidden');
  clearMessages();
}

// Check if already logged in
async function checkAuth() {
  try {
    const res = await fetch('/api/me');
    const data = await res.json();
    if (data.loggedIn) {
      showDashboard(data.displayName);
    }
  } catch (e) {
    console.error('Auth check failed:', e);
  }
}

// Registration flow - no email needed
async function register() {
  clearMessages();
  setLoading(registerBtn, true);

  try {
    // 1. Get registration options from server
    const optionsRes = await fetch('/api/register/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });

    if (!optionsRes.ok) {
      const err = await optionsRes.json();
      throw new Error(err.error || 'Failed to start registration');
    }

    const options = await optionsRes.json();

    // 2. Create credential with browser/authenticator
    const credential = await startRegistration(options);

    // 3. Send credential to server for verification
    const verifyRes = await fetch('/api/register/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(credential),
    });

    if (!verifyRes.ok) {
      const err = await verifyRes.json();
      throw new Error(err.error || 'Failed to verify registration');
    }

    const result = await verifyRes.json();

    if (result.verified) {
      showSuccess('Account created!');
      setTimeout(() => showDashboard(result.displayName), 500);
    }
  } catch (error) {
    console.error('Registration error:', error);
    if (error.name === 'NotAllowedError') {
      showError('Registration cancelled or timed out');
    } else {
      showError(error.message || 'Registration failed');
    }
  } finally {
    setLoading(registerBtn, false);
  }
}

// Authentication flow - no email needed
async function login() {
  clearMessages();
  setLoading(loginBtn, true);

  try {
    // 1. Get authentication options from server
    const optionsRes = await fetch('/api/login/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });

    if (!optionsRes.ok) {
      const err = await optionsRes.json();
      throw new Error(err.error || 'Failed to start login');
    }

    const options = await optionsRes.json();

    // 2. Get credential from browser/authenticator
    const credential = await startAuthentication(options);

    // 3. Send credential to server for verification
    const verifyRes = await fetch('/api/login/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(credential),
    });

    if (!verifyRes.ok) {
      const err = await verifyRes.json();
      throw new Error(err.error || 'Failed to verify login');
    }

    const result = await verifyRes.json();

    if (result.verified) {
      showSuccess('Signed in!');
      setTimeout(() => showDashboard(result.displayName), 500);
    }
  } catch (error) {
    console.error('Login error:', error);
    if (error.name === 'NotAllowedError') {
      showError('Login cancelled or timed out');
    } else {
      showError(error.message || 'Login failed');
    }
  } finally {
    setLoading(loginBtn, false);
  }
}

// Logout
async function logout() {
  try {
    await fetch('/api/logout', { method: 'POST' });
    showAuth();
  } catch (error) {
    console.error('Logout error:', error);
  }
}

// Event listeners
loginBtn.addEventListener('click', login);
registerBtn.addEventListener('click', register);
logoutBtn.addEventListener('click', logout);

// Check auth on load
checkAuth();
