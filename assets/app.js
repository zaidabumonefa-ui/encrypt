'use strict';

/* =========================================================
   تشفير — أداة تشفير تعمل بالكامل في المتصفح
   AES-256-GCM + PBKDF2-SHA-256 (310,000 دورة)
   لا يتم إرسال أو تخزين أي بيانات.
   ========================================================= */

const TEXT_PREFIX = 'ENC1$';
const MAGIC = new Uint8Array([0x45, 0x4e, 0x43, 0x46, 0x31]); // "ENCF1"
const SALT_LEN = 16;
const IV_LEN = 12;
const ITERATIONS = 310000;
const MIN_PASSWORD = 8;

const enc = new TextEncoder();
const dec = new TextDecoder();

const $ = (sel) => document.querySelector(sel);

const els = {
  themeToggle: $('#themeToggle'),
  tabs: document.querySelectorAll('.tab'),
  modeBtns: document.querySelectorAll('.mode-btn'),
  password: $('#password'),
  togglePass: $('#togglePass'),
  genPass: $('#genPass'),
  strength: $('#strength'),
  strengthFill: $('#strengthFill'),
  strengthLabel: $('#strengthLabel'),
  passHint: $('#passHint'),
  panelText: $('#panel-text'),
  panelFile: $('#panel-file'),
  textLabel: $('#textLabel'),
  inputText: $('#inputText'),
  dropzone: $('#dropzone'),
  fileInput: $('#fileInput'),
  dropTitle: $('#dropTitle'),
  dropSub: $('#dropSub'),
  actionBtn: $('#actionBtn'),
  btnLabel: document.querySelector('#actionBtn .btn-label'),
  btnIcon: document.querySelector('#actionBtn .btn-icon'),
  result: $('#result'),
  resultTitle: $('#resultTitle'),
  resultMeta: $('#resultMeta'),
  outputText: $('#outputText'),
  fileResult: $('#fileResult'),
  fileResultName: $('#fileResultName'),
  fileResultSize: $('#fileResultSize'),
  copyBtn: $('#copyBtn'),
  downloadBtn: $('#downloadBtn'),
  toast: $('#toast'),
};

const state = {
  tab: 'text',
  mode: 'encrypt',
  file: null,
  resultBlob: null,
  resultName: '',
  resultText: '',
  lastCipher: '',
  lastPlaintext: '',
};

/* ---------------- أدوات مساعدة ---------------- */

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    binary += String.fromCharCode.apply(null, arr.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(str) {
  const binary = atob(str);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '—';
  const units = ['بايت', 'ك.ب', 'م.ب', 'ج.ب'];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  const rounded = unit === 0 ? value : Math.round(value * 10) / 10;
  return `${rounded} ${units[unit]}`;
}

let toastTimer = null;

function toast(message, type = 'info') {
  els.toast.textContent = message;
  els.toast.className = `toast is-visible is-${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.classList.remove('is-visible');
  }, 3200);
}

/* ---------------- التشفير ---------------- */

async function deriveKey(password, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/** يشفّر بايتات ويعيد [salt(16) || iv(12) || ciphertext] */
async function encryptBytes(data, password) {
  const salt = randomBytes(SALT_LEN);
  const iv = randomBytes(IV_LEN);
  const key = await deriveKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);

  const payload = new Uint8Array(SALT_LEN + IV_LEN + ciphertext.byteLength);
  payload.set(salt, 0);
  payload.set(iv, SALT_LEN);
  payload.set(new Uint8Array(ciphertext), SALT_LEN + IV_LEN);
  return payload;
}

async function decryptBytes(payload, password) {
  if (payload.length <= SALT_LEN + IV_LEN) {
    throw new Error('البيانات قصيرة جداً أو غير صالحة');
  }
  const salt = payload.subarray(0, SALT_LEN);
  const iv = payload.subarray(SALT_LEN, SALT_LEN + IV_LEN);
  const ciphertext = payload.subarray(SALT_LEN + IV_LEN);
  const key = await deriveKey(password, salt);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
}

function isCryptoError(err) {
  return err && (err.name === 'OperationError' || err.name === 'DataError');
}

/* ---------------- واجهة: أوضاع وتبويبات ---------------- */

function refreshLabels() {
  const encrypting = state.mode === 'encrypt';

  if (state.tab === 'text') {
    els.textLabel.textContent = encrypting ? 'النص المراد تشفيره' : 'النص المشفّر المراد فك تشفيره';
    els.inputText.placeholder = encrypting
      ? 'اكتب أو الصق النص هنا…'
      : `الصق النص المشفّر (${TEXT_PREFIX}…) — يمكن تركه داخل كلام إضافي`;
  }

  els.btnLabel.textContent = encrypting ? 'تشفير' : 'فك التشفير';
  els.btnIcon.textContent = encrypting ? '🔒' : '🔓';
  els.actionBtn.setAttribute('aria-label', els.btnLabel.textContent);

  if (state.tab === 'file') {
    updateDropzone(state.file);
  }
}

function switchTab(tab) {
  state.tab = tab;
  els.tabs.forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  els.panelText.hidden = tab !== 'text';
  els.panelFile.hidden = tab !== 'file';
  refreshLabels();
}

function switchMode(mode) {
  state.mode = mode;
  els.modeBtns.forEach((btn) => btn.classList.toggle('is-active', btn.dataset.mode === mode));
  refreshLabels();
  if (mode === 'decrypt') maybeAutoFillCipher();
}

/* ---------------- استخراج النص المشفّر ---------------- */

/**
 * يعيد النص المشفّر (ENC1$...) فقط من أي نص، مع تجاهل ما حوله من كلام.
 * يعيد null إذا لم يوجد نص مشفّر صالح.
 */
function extractCipher(text) {
  const index = text.indexOf(TEXT_PREFIX);
  if (index === -1) return null;

  const tail = text.slice(index + TEXT_PREFIX.length).replace(/\s+/g, '');
  const match = tail.match(/^[A-Za-z0-9+/=]+/);
  if (!match) return null;

  let body = match[0];
  if (body.length % 4 !== 0) body = body.slice(0, body.length - (body.length % 4));
  if (body.length < 40) return null;

  return TEXT_PREFIX + body;
}

/** يلصق آخر نص مشفّر في الحقل عند طلب فك التشفير، دون دهس نص كتبه المستخدم. */
function maybeAutoFillCipher() {
  if (state.tab !== 'text' || !state.lastCipher) return;

  const current = els.inputText.value.trim();
  if (current && current !== state.lastPlaintext.trim()) return;
  if (extractCipher(current)) return;

  els.inputText.value = state.lastCipher;
  els.inputText.classList.add('is-autofilled');
  toast('نُسخ النص المشفّر تلقائياً — اضغط «فك التشفير»', 'success');
}

/* ---------------- واجهة: الملفات ---------------- */

function updateDropzone(file) {
  const encrypting = state.mode === 'encrypt';
  if (file) {
    els.dropzone.classList.add('has-file');
    els.dropTitle.textContent = state.mode === 'encrypt' ? `الملف: ${file.name}` : `الملف المشفّر: ${file.name}`;
    els.dropSub.textContent = `${formatBytes(file.size)} — اضغط لتغيير الملف`;
  } else {
    els.dropzone.classList.remove('has-file');
    els.dropTitle.textContent = encrypting
      ? 'اسحب الملف هنا أو اضغط للاختيار'
      : 'اختر ملف التشفير (.enc) أو أفلته هنا';
    els.dropSub.textContent = 'أي نوع ملف، بأي حجم يدعمه متصفحك';
  }
}

function setFile(file) {
  state.file = file || null;
  updateDropzone(state.file);
}

/* ---------------- واجهة: النتيجة ---------------- */

function clearResult() {
  state.resultBlob = null;
  state.resultName = '';
  state.resultText = '';
  els.result.hidden = true;
  els.outputText.hidden = true;
  els.outputText.value = '';
  els.fileResult.hidden = true;
}

function showTextResult(text, meta) {
  state.resultBlob = null;
  state.resultName = '';
  state.resultText = text;
  els.result.hidden = false;
  els.outputText.hidden = false;
  els.outputText.value = text;
  els.fileResult.hidden = true;
  els.resultTitle.textContent = state.mode === 'encrypt' ? 'النص المشفّر' : 'النص الأصلي';
  els.resultMeta.textContent = meta || '';
  els.copyBtn.hidden = false;
  els.downloadBtn.hidden = false;
  els.result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function showFileResult(blob, name) {
  state.resultBlob = blob;
  state.resultName = name;
  state.resultText = '';
  els.result.hidden = false;
  els.outputText.hidden = true;
  els.outputText.value = '';
  els.fileResult.hidden = false;
  els.fileResultName.textContent = name;
  els.fileResultSize.textContent = formatBytes(blob.size);
  els.resultTitle.textContent = state.mode === 'encrypt' ? 'الملف المشفّر جاهز' : 'الملف الأصلي جاهز';
  els.resultMeta.textContent = 'اضغط «تنزيل» لحفظه';
  els.copyBtn.hidden = true;
  els.downloadBtn.hidden = false;
  els.result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ---------------- التنفيذ ---------------- */

function setBusy(busy) {
  els.actionBtn.disabled = busy;
  els.actionBtn.classList.toggle('is-busy', busy);
  if (busy) {
    els.btnIcon.textContent = '⏳';
    els.btnLabel.textContent = state.mode === 'encrypt' ? 'جارٍ التشفير…' : 'جارٍ فك التشفير…';
  } else {
    refreshLabels();
  }
}

function validatePassword() {
  const password = els.password.value;
  if (!password) {
    toast('أدخل كلمة المرور أولاً', 'error');
    els.password.focus();
    return null;
  }
  if (state.mode === 'encrypt' && password.length < MIN_PASSWORD) {
    toast(`كلمة المرور قصيرة جداً (${MIN_PASSWORD} أحرف على الأقل)`, 'error');
    els.password.focus();
    return null;
  }
  return password;
}

async function run() {
  if (!window.crypto || !crypto.subtle) {
    toast('متصفحك لا يدعم Web Crypto. استخدم متصفحاً حديثاً عبر HTTPS.', 'error');
    return;
  }

  const password = validatePassword();
  if (!password) return;

  setBusy(true);
  clearResult();

  try {
    if (state.tab === 'text') {
      await runText(password);
    } else {
      await runFile(password);
    }
  } catch (err) {
    console.error(err);
    if (isCryptoError(err)) {
      toast('فشل فك التشفير: كلمة المرور غير صحيحة أو البيانات تالفة', 'error');
    } else {
      toast(err && err.message ? err.message : 'حدث خطأ غير متوقع', 'error');
    }
  } finally {
    setBusy(false);
  }
}

async function runText(password) {
  const raw = els.inputText.value;

  if (state.mode === 'encrypt') {
    if (!raw.trim()) {
      toast('اكتب النص أولاً', 'error');
      return;
    }
    const payload = await encryptBytes(enc.encode(raw), password);
    const output = TEXT_PREFIX + bytesToBase64(payload);
    state.lastCipher = output;
    state.lastPlaintext = raw;
    showTextResult(output, `${raw.length} حرف ← ${output.length} حرف`);
    toast('تم التشفير بنجاح', 'success');
    return;
  }

  if (!raw.trim()) {
    toast('الصق النص المشفّر أولاً', 'error');
    return;
  }

  const cipher = extractCipher(raw);
  if (!cipher) {
    toast(
      raw.includes(TEXT_PREFIX)
        ? 'النص المشفّر غير مكتمل أو غير صالح'
        : `لم أجد نصاً مشفّراً — يجب أن يحتوي على ${TEXT_PREFIX}`,
      'error'
    );
    return;
  }

  let payload;
  try {
    payload = base64ToBytes(cipher.slice(TEXT_PREFIX.length));
  } catch {
    toast('النص المشفّر يحتوي رموزاً غير صالحة', 'error');
    return;
  }

  const plain = await decryptBytes(payload, password);
  const text = dec.decode(plain);
  const hadExtra = raw.replace(/\s+/g, '').length > cipher.length;
  showTextResult(text, `${text.length} حرف${hadExtra ? ' · تم تجاهل نص إضافي' : ''}`);
  toast('تم فك التشفير بنجاح', 'success');
}

async function runFile(password) {
  if (!state.file) {
    toast('اختر ملفاً أولاً', 'error');
    return;
  }

  const buffer = await state.file.arrayBuffer();

  if (state.mode === 'encrypt') {
    const payload = await encryptBytes(buffer, password);
    const blob = new Blob([MAGIC, payload], { type: 'application/octet-stream' });
    showFileResult(blob, `${state.file.name}.enc`);
    toast('تم تشفير الملف بنجاح', 'success');
    return;
  }

  const bytes = new Uint8Array(buffer);
  const looksEncrypted =
    bytes.length > MAGIC.length && MAGIC.every((byte, i) => bytes[i] === byte);

  if (!looksEncrypted) {
    toast('هذا ليس ملفاً مشفّراً بهذه الأداة (التوقيع مفقود)', 'error');
    return;
  }

  const plain = await decryptBytes(bytes.subarray(MAGIC.length), password);
  const originalName = state.file.name.toLowerCase().endsWith('.enc')
    ? state.file.name.slice(0, -4)
    : `${state.file.name}.decrypted`;

  const blob = new Blob([plain], { type: 'application/octet-stream' });
  showFileResult(blob, originalName);
  toast('تم فك تشفير الملف بنجاح', 'success');
}

/* ---------------- النسخ والتنزيل ---------------- */

async function copyResult() {
  if (!state.resultText) return;
  try {
    await navigator.clipboard.writeText(state.resultText);
    toast('تم نسخ الناتج', 'success');
  } catch {
    els.outputText.hidden = false;
    els.outputText.select();
    document.execCommand('copy');
    toast('تم نسخ الناتج', 'success');
  }
}

function downloadResult() {
  let blob = state.resultBlob;
  let name = state.resultName;

  if (!blob && state.resultText) {
    blob = new Blob([state.resultText], { type: 'text/plain;charset=utf-8' });
    name = state.mode === 'encrypt' ? 'encrypted-text.txt' : 'decrypted-text.txt';
  }
  if (!blob || !name) return;

  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  toast('بدأ التنزيل', 'success');
}

/* ---------------- كلمة المرور ---------------- */

const CHARSET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?';

function generatePassword(length = 20) {
  const max = 256 - (256 % CHARSET.length);
  let out = '';
  while (out.length < length) {
    const bytes = randomBytes(length * 2);
    for (const byte of bytes) {
      if (byte < max && out.length < length) out += CHARSET[byte % CHARSET.length];
    }
  }
  return out;
}

function scorePassword(password) {
  if (!password) return { bits: 0, label: '', color: 'transparent', percent: 0 };

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 33;
  if (pool === 0) pool = 1;

  const bits = Math.round(password.length * Math.log2(pool));
  let label, color, percent;
  if (bits < 45) {
    label = 'ضعيفة';
    color = 'var(--danger)';
    percent = 22;
  } else if (bits < 75) {
    label = 'مقبولة';
    color = 'var(--warn)';
    percent = 48;
  } else if (bits < 110) {
    label = 'قوية';
    color = 'var(--ok)';
    percent = 74;
  } else {
    label = 'قوية جداً';
    color = 'var(--accent)';
    percent = 100;
  }
  return { bits, label, color, percent };
}

function updateStrength() {
  const value = els.password.value;
  const score = scorePassword(value);
  els.strength.hidden = !value;
  els.strengthFill.style.width = `${score.percent}%`;
  els.strengthFill.style.background = score.color;
  els.strengthLabel.textContent = value ? `${score.label} · ${score.bits} بت` : '';
}

/* ---------------- المظهر ---------------- */

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  els.themeToggle.textContent = theme === 'light' ? '☀️' : '🌙';
  try {
    localStorage.setItem('encrypt-theme', theme);
  } catch {
    /* التخزين قد يكون معطلاً */
  }
}

function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem('encrypt-theme');
  } catch {
    /* تجاهل */
  }
  const preferred = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  applyTheme(saved || preferred);
}

/* ---------------- ربط الأحداث ---------------- */

els.tabs.forEach((btn) => {
  btn.addEventListener('click', () => {
    if (btn.dataset.tab === state.tab) return;
    clearResult();
    switchTab(btn.dataset.tab);
  });
});

els.modeBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    if (btn.dataset.mode === state.mode) return;
    clearResult();
    switchMode(btn.dataset.mode);
  });
});

els.password.addEventListener('input', updateStrength);
els.inputText.addEventListener('input', () => els.inputText.classList.remove('is-autofilled'));

els.togglePass.addEventListener('click', () => {
  const showing = els.password.type === 'text';
  els.password.type = showing ? 'password' : 'text';
  els.togglePass.textContent = showing ? 'إظهار' : 'إخفاء';
  els.togglePass.setAttribute('aria-label', showing ? 'إظهار كلمة المرور' : 'إخفاء كلمة المرور');
});

els.genPass.addEventListener('click', () => {
  els.password.type = 'text';
  els.togglePass.textContent = 'إخفاء';
  els.password.value = generatePassword(20);
  updateStrength();
  els.password.focus();
  els.password.select();
  toast('تم توليد كلمة مرور قوية — احفظها الآن', 'success');
});

els.dropzone.addEventListener('click', () => els.fileInput.click());
els.dropzone.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    els.fileInput.click();
  }
});

els.fileInput.addEventListener('change', () => {
  setFile(els.fileInput.files && els.fileInput.files[0]);
  clearResult();
});

['dragenter', 'dragover'].forEach((type) => {
  els.dropzone.addEventListener(type, (event) => {
    event.preventDefault();
    els.dropzone.classList.add('is-drag');
  });
});

['dragleave', 'dragend', 'drop'].forEach((type) => {
  els.dropzone.addEventListener(type, () => els.dropzone.classList.remove('is-drag'));
});

els.dropzone.addEventListener('drop', (event) => {
  event.preventDefault();
  const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
  if (file) {
    setFile(file);
    clearResult();
  }
});

els.actionBtn.addEventListener('click', run);
els.copyBtn.addEventListener('click', copyResult);
els.downloadBtn.addEventListener('click', downloadResult);

els.themeToggle.addEventListener('click', () => {
  applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
});

document.addEventListener('keydown', (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
    event.preventDefault();
    if (!els.actionBtn.disabled) run();
  }
});

/* ---------------- تشغيل ---------------- */

initTheme();
switchTab('text');
switchMode('encrypt');

if (!window.crypto || !crypto.subtle) {
  els.passHint.textContent = '⚠️ متصفحك لا يدعم Web Crypto — استخدم متصفحاً حديثاً عبر HTTPS.';
  els.actionBtn.disabled = true;
}
