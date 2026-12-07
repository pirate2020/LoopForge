document.getElementById('loginTheme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('agentflow.theme.v3', next);
};

const $ = id => document.getElementById(id);
const t = window.lfT || ((zh) => zh);
let mode = 'login', signup = false, iamProvider = '', iamEnabled = false, otherLoginOpen = false;
let iamError = new URLSearchParams(location.search).get('iam_error') || '';

if (iamError) {
  const params = new URLSearchParams(location.search);
  params.delete('iam_error');
  const query = params.toString();
  try { history.replaceState({}, document.title, location.pathname + (query ? '?' + query : '') + location.hash); } catch {}
}

// The password endpoints answer a wrong password and the rate limit in English
// only; show them in the page language like every other message here.
const DISABLED_MESSAGE = () => t('账号已停用，请联系平台管理员', 'This account has been disabled. Contact a platform administrator.');
function authErrorMessage(status, payload, creating) {
  if (payload?.code === 'account_disabled') return DISABLED_MESSAGE();
  if (status === 429) return t('尝试次数过多，请一分钟后再试', 'Too many attempts. Try again in a minute.');
  if (!creating && status === 401) return t('用户名或密码错误', 'Invalid username or password');
  return payload?.error || t('操作失败', 'Request failed');
}

function iamErrorMessage(code) {
  switch (code) {
    case 'config': return t('IAM 登录尚未配置，请联系管理员', 'IAM sign-in is not configured. Contact an administrator.');
    case 'access_denied': return t('已取消 IAM 登录', 'IAM sign-in was cancelled.');
    case 'state': return t('登录请求已过期，请重试', 'The sign-in request expired. Try again.');
    case 'provider': return t('IAM 服务暂时不可用，请稍后重试', 'IAM is unavailable. Try again later.');
    case 'profile': return t('无法读取 IAM 账号信息，请联系管理员', 'Could not read your IAM profile. Contact an administrator.');
    case 'signup_disabled': return t('账号尚未开通，请联系管理员', 'Your account is not provisioned. Contact an administrator.');
    case 'login_conflict': return t('登录名刚被其他请求占用，请重试', 'The login name was just taken by another request. Try again.');
    case 'account_linked': return t('该账号已绑定其他 IAM 身份，请联系管理员', 'This account is already linked to a different IAM identity. Contact an administrator.');
    case 'link_disabled': return t('该账号尚未开通 IAM 登录，请联系管理员', 'IAM sign-in is not enabled for this account. Contact an administrator.');
    case 'account_missing': return t('账号状态异常，请联系管理员', 'Your account is unavailable. Contact an administrator.');
    case 'account_disabled': return DISABLED_MESSAGE();
    case 'provision_failed': return t('创建平台账号失败，请联系管理员', 'Could not create your platform account. Contact an administrator.');
    default: return t('IAM 登录失败，请重试', 'IAM sign-in failed. Try again.');
  }
}

function renderIAM() {
  if (!iamProvider) return;
  $('iamLogin').textContent = t(`使用 ${iamProvider} 登录`, `Continue with ${iamProvider}`);
}

function render() {
  const creating = mode !== 'login';
  // With IAM enabled the password form stays behind "其他登录方式" unless the
  // deployment is still bootstrapping its first account.
  const showPassword = mode === 'setup' || !iamEnabled || otherLoginOpen;
  $('loginSubtitle').textContent = mode === 'setup' ? t('创建管理员账号', 'Create the administrator account') : creating ? t('创建你的账号', 'Create your account') : t('登录你的交付工作台', 'Sign in to your delivery workspace');
  $('setupNotice').hidden = mode !== 'setup';
  $('confirmField').hidden = !creating;
  $('passwordRule').hidden = !creating;
  $('loginForm').elements.confirm.required = creating;
  $('loginForm').elements.password.autocomplete = creating ? 'new-password' : 'current-password';
  $('loginSubmit').textContent = mode === 'setup' ? t('创建并进入', 'Create and continue') : creating ? t('注册并进入', 'Sign up') : t('登录', 'Sign in');
  $('loginForm').hidden = !showPassword;
  // The sign-up switch is optional: IAM deployments remove it from the page so
  // only provisioned accounts can sign in, and every lookup here degrades to null.
  const signupSwitch = $('loginSwitch');
  if (signupSwitch) signupSwitch.hidden = mode === 'setup' || !signup || !showPassword;
  const switchText = $('switchText'), switchMode = $('switchMode');
  if (switchText) switchText.textContent = creating ? t('已有账号？', 'Already have an account?') : t('还没有账号？', 'No account yet?');
  if (switchMode) switchMode.textContent = creating ? t('登录', 'Sign in') : t('注册', 'Sign up');
  $('iamLogin').hidden = !iamEnabled;
  $('otherLoginToggle').hidden = mode === 'setup' || !iamEnabled;
  $('otherLoginToggle').setAttribute('aria-expanded', String(otherLoginOpen));
  $('otherLoginToggle').textContent = otherLoginOpen
    ? t('收起其他登录方式', 'Hide other sign-in options')
    : t('其他登录方式', 'Other sign-in options');
  $('loginContact').hidden = mode === 'setup' || signup;
  $('loginError').textContent = iamError ? iamErrorMessage(iamError) : '';
}

// Keep the sign-up state in the URL so a reload (switching 中 / EN reloads the
// page) or a shared link opens the same form.
function setMode(next) {
  mode = next;
  const hash = mode === 'register' ? '#register' : '';
  if (location.hash !== hash) history.replaceState(history.state, '', location.pathname + location.search + hash);
  render();
}
const switchModeButton = $('switchMode');
if (switchModeButton) switchModeButton.onclick = () => setMode(mode === 'login' ? 'register' : 'login');

$('iamLogin').onclick = () => {
  const target = new URLSearchParams(location.search).get('return_url');
  location.href = '/api/auth/iam/start' + (target ? '?return_url=' + encodeURIComponent(target) : '');
};

$('otherLoginToggle').onclick = () => {
  otherLoginOpen = !otherLoginOpen;
  render();
};

// Switching the language reloads the page; carry the form mode and the user
// name across that one reload. Passwords are never written to storage.
const DRAFT_KEY = 'loopforge.login.draft';
window.addEventListener('loopforge:lang-leave', () => {
  try { sessionStorage.setItem(DRAFT_KEY, JSON.stringify({mode, login: $('loginForm').elements.login.value})); } catch { /* Storage blocked: the form starts empty. */ }
});
let draft = null;
try { draft = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null'); sessionStorage.removeItem(DRAFT_KEY); } catch { draft = null; }
if (draft && typeof draft.login === 'string') $('loginForm').elements.login.value = draft.login.slice(0, 64);

Promise.all([
  fetch('/api/auth/setup')
    .then(response => response.ok ? response.json() : null)
    .catch(() => null),
  fetch('/api/auth/iam')
    .then(response => response.ok ? response.json() : null)
    .catch(() => null),
]).then(([state, iamState]) => {
  if (iamState && iamState.enabled) {
    iamEnabled = true;
    iamProvider = iamState.displayName || 'IAM';
  }
  if (!state) {
    $('loginContact').hidden = false;
    showDisabledNotice();
    render();
    return;
  }
  signup = !!state.signupEnabled;
  if (state.needsSetup) mode = 'setup';
  // Without the sign-up switch on the page (IAM deployments), only the login
  // form exists, so a #register deep link falls back to it.
  else if ((location.hash === '#register' || draft?.mode === 'register') && signup && $('switchMode')) mode = 'register';
  setMode(mode);
  showDisabledNotice();
  if (draft?.login && mode !== 'setup') $('loginForm').elements.password.focus();
});

// The workbench sends a 停用 account here with ?reason=disabled once its
// session is refused; say why instead of showing an empty form.
function showDisabledNotice() {
  if (mode === 'login' && new URLSearchParams(location.search).get('reason') === 'disabled') $('loginError').textContent = DISABLED_MESSAGE();
}

$('loginForm').onsubmit = async event => {
  event.preventDefault();
  const form = event.currentTarget, button = $('loginSubmit'), error = $('loginError');
  const creating = mode !== 'login';
  if (creating && form.elements.password.value !== form.elements.confirm.value) {
    error.textContent = t('两次输入的密码不一致', 'Passwords do not match');
    return;
  }
  button.disabled = true;
  error.textContent = '';
  try {
    const response = await fetch(creating ? '/api/auth/register' : '/api/auth/password', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({login: form.elements.login.value.trim(), password: form.elements.password.value}),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(authErrorMessage(response.status, payload, creating));
    location.replace('/');
  } catch (err) { error.textContent = err.message; button.disabled = false; }
};
