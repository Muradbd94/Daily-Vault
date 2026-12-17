import { deriveKeyBytes, importVaultKey, newSalt, openVault, seal, validateEnvelope } from './vault.mjs';

const $ = id => document.getElementById(id);
const tabs = [...document.querySelectorAll('[data-type]')];
const storageKey = 'encryptedVault';
const sessionKey = 'vaultUnlock';
let envelope;
let pendingBackup;
let key;
let entries = [];
let type = 'note';
let editingId;
let busy = false;
let lockRevision = 0;

function status(message = '') {
  $('status').textContent = message;
}

async function readVault() {
  return (await chrome.storage.local.get(storageKey))[storageKey];
}

async function commit(next, previous) {
  await navigator.locks.request('daily-vault-write', async () => {
    const current = await readVault();
    if (!sameEnvelope(current, previous)) {
      throw new Error('The vault changed in another window. Lock and reopen it before saving.');
    }
    await chrome.storage.local.set({ [storageKey]: next });
  });
}

function sameEnvelope(first, second) {
  return first === second || Boolean(first && second &&
    ['version', 'salt', 'iv', 'ciphertext'].every(field => first[field] === second[field]));
}

async function run(operation) {
  if (busy) return;
  busy = true;
  $('gate').inert = true;
  $('workspace').inert = true;
  $('lock').disabled = true;
  status();
  try {
    await operation();
  } catch (error) {
    status(error.message || 'Something went wrong.');
  } finally {
    busy = false;
    $('gate').inert = false;
    $('workspace').inert = false;
    $('lock').disabled = false;
  }
}

function showGate() {
  const creating = !envelope && !pendingBackup;
  $('gate').hidden = false;
  $('workspace').hidden = true;
  $('lock').hidden = true;
  $('gate-title').textContent = creating ? 'Create your vault' : pendingBackup ? 'Unlock your backup' : 'Unlock your vault';
  $('gate-help').textContent = creating
    ? 'Choose a master password of 4 to 8 characters. You will need it to open your vault and backups.'
    : pendingBackup ? 'Enter the master password used to create this backup.' : 'Enter your master password to view notes and credentials.';
  $('confirm-row').hidden = !creating;
  $('confirm').required = creating;
  $('master').minLength = creating ? 4 : 0;
  if (creating) {
    $('master').maxLength = 8;
  } else {
    $('master').removeAttribute('maxlength');
  }
  $('master').autocomplete = creating ? 'new-password' : 'current-password';
  $('unlock').textContent = creating ? 'Create vault' : pendingBackup ? 'Restore vault' : 'Unlock';
  $('restore-row').hidden = Boolean(envelope);
}

function showWorkspace(candidate, unlocked) {
  key = candidate;
  entries = unlocked;
  $('gate').hidden = true;
  $('workspace').hidden = false;
  $('lock').hidden = false;
  browse();
}

function clearEditor() {
  $('editor').reset();
  $('secret').type = 'password';
  $('reveal').textContent = 'Show';
  $('reveal').setAttribute('aria-pressed', 'false');
  editingId = undefined;
}

function lock() {
  key = undefined;
  entries = [];
  $('change-password').reset();
  $('password-settings').open = false;
  clearEditor();
  $('entries').replaceChildren();
  $('search').value = '';
  showGate();
  status();
  $('master').focus();
}

function browse() {
  clearEditor();
  $('editor').hidden = true;
  $('browse').hidden = false;
  $('add').textContent = type === 'note' ? 'New note' : 'New credential';
  const term = $('search').value.trim().toLowerCase();
  const list = $('entries');
  list.replaceChildren();

  for (const entry of entries) {
    if (entry.type !== type) continue;
    const fields = type === 'note'
      ? [entry.title, entry.date, entry.body]
      : [entry.title, entry.website, entry.username];
    if (!fields.some(field => field.toLowerCase().includes(term))) continue;

    const row = document.createElement('li');
    const button = document.createElement('button');
    const title = document.createElement('strong');
    const detail = document.createElement('small');
    title.textContent = entry.title;
    detail.textContent = type === 'note' ? entry.date : entry.website;
    button.append(title, detail);
    button.addEventListener('click', () => edit(entry));
    row.append(button);
    list.append(row);
  }

  if (!list.childElementCount) {
    const empty = document.createElement('li');
    empty.className = 'empty';
    empty.textContent = term ? 'No matching entries.' : type === 'note' ? 'No notes yet.' : 'No credentials yet.';
    list.append(empty);
  }
}

function localDate() {
  const now = new Date();
  return [now.getFullYear(), now.getMonth() + 1, now.getDate()]
    .map(part => String(part).padStart(2, '0')).join('-');
}

function edit(entry) {
  clearEditor();
  status();
  editingId = entry?.id;
  $('editor-title').textContent = (entry ? 'Edit ' : 'New ') + type;
  $('date-row').hidden = type !== 'note';
  $('date').required = type === 'note';
  $('credential-fields').hidden = type !== 'credential';
  $('secret').required = type === 'credential';
  $('remove').hidden = !entry;
  for (const field of ['title', 'body', 'website', 'username', 'secret']) {
    $(field).value = entry?.[field] ?? '';
  }
  $('date').value = type === 'note' ? entry?.date ?? localDate() : '';
  $('browse').hidden = true;
  $('editor').hidden = false;
  $('title').focus();
}

async function saveEntries(nextEntries) {
  const next = await seal(nextEntries, key, envelope.salt);
  await commit(next, envelope);
  envelope = next;
  if (key) entries = nextEntries;
}

function validateNewPassword(password, confirmation) {
  if (password.length < 4 || password.length > 8 || password !== confirmation) {
    throw new Error('Use 4 to 8 characters and enter the same password twice.');
  }
}

async function prepareUnlock(password, salt) {
  const bytes = await deriveKeyBytes(password, salt);
  try {
    return { candidate: await importVaultKey(bytes), session: { salt, bytes: Array.from(bytes) } };
  } finally {
    bytes.fill(0);
  }
}

$('unlock-form').addEventListener('submit', event => {
  event.preventDefault();
  void run(async () => {
    const password = $('master').value;
    const confirmation = $('confirm').value;
    $('unlock-form').reset();
    const current = await readVault();
    if (!sameEnvelope(current, envelope)) {
      envelope = current;
      pendingBackup = undefined;
      showGate();
      throw new Error('The vault changed in another window. Try again.');
    }
    const source = envelope || pendingBackup;
    if (!source) validateNewPassword(password, confirmation);

    const salt = source ? validateEnvelope(source).salt : newSalt();
    const { candidate, session } = await prepareUnlock(password, salt);
    let unlocked = [];
    if (source) {
      try {
        unlocked = await openVault(source, candidate);
      } catch {
        throw new Error('The password is incorrect or the vault file is damaged.');
      }
    }
    if (!envelope) {
      const next = source || await seal(unlocked, candidate, salt);
      await commit(next, undefined);
      envelope = next;
      pendingBackup = undefined;
    }
    await chrome.storage.session.set({ [sessionKey]: session });
    showWorkspace(candidate, unlocked);
  });
});

$('change-password').addEventListener('submit', event => {
  event.preventDefault();
  void run(async () => {
    if (!key) return;
    const password = $('new-master').value;
    validateNewPassword(password, $('new-confirm').value);
    const previous = envelope;
    const currentEntries = entries;
    const revision = lockRevision;
    const salt = newSalt();
    const { candidate, session } = await prepareUnlock(password, salt);
    const next = await seal(currentEntries, candidate, salt);
    await commit(next, previous);
    envelope = next;
    $('change-password').reset();
    $('password-settings').open = false;
    try {
      if (revision === lockRevision) {
        await chrome.storage.session.set({ [sessionKey]: session });
        if (revision === lockRevision) key = candidate;
      }
    } catch {
      lock();
      throw new Error('Password changed. Unlock again with your new password.');
    }
    status('Master password changed.');
  });
});

$('restore').addEventListener('change', event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  void run(async () => {
    pendingBackup = undefined;
    $('unlock-form').reset();
    showGate();
    if (file.size > 10 * 1024 * 1024) throw new Error('The backup exceeds the vault storage limit.');
    try {
      pendingBackup = validateEnvelope(JSON.parse(await file.text()));
    } catch {
      throw new Error('Choose a valid Daily Vault backup.');
    }
    showGate();
  });
});

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    type = tab.dataset.type;
    for (const item of tabs) item.setAttribute('aria-pressed', String(item === tab));
    $('search').value = '';
    status();
    browse();
  });
}

$('search').addEventListener('input', browse);
$('add').addEventListener('click', () => edit());
$('cancel').addEventListener('click', () => { status(); browse(); });
$('lock').addEventListener('click', () => {
  void run(async () => {
    await chrome.storage.session.remove(sessionKey);
    lock();
  });
});
$('reveal').addEventListener('click', () => {
  const show = $('secret').type === 'password';
  $('secret').type = show ? 'text' : 'password';
  $('reveal').textContent = show ? 'Hide' : 'Show';
  $('reveal').setAttribute('aria-pressed', String(show));
});
$('copy').addEventListener('click', async () => {
  if (!$('secret').value) return;
  try {
    await navigator.clipboard.writeText($('secret').value);
    if (key) status('Copied. The credential remains on your clipboard until replaced.');
  } catch {
    if (key) status('Chrome could not access the clipboard.');
  }
});

$('editor').addEventListener('submit', event => {
  event.preventDefault();
  void run(async () => {
    const title = $('title').value.trim();
    if (!title) throw new Error('Enter a title.');
    const entry = {
      id: editingId || crypto.randomUUID(), type, title, body: $('body').value,
      date: $('date').value, website: $('website').value.trim(),
      username: $('username').value.trim(), secret: $('secret').value
    };
    const next = editingId ? entries.map(item => item.id === editingId ? entry : item) : [entry, ...entries];
    await saveEntries(next);
    browse();
    status('Saved.');
  });
});

$('remove').addEventListener('click', () => {
  if (!editingId || !window.confirm('Delete this entry?')) return;
  void run(async () => {
    await saveEntries(entries.filter(entry => entry.id !== editingId));
    browse();
    status('Deleted.');
  });
});

$('export').addEventListener('click', () => {
  void run(async () => {
    const current = await readVault();
    const data = new Blob([JSON.stringify(validateEnvelope(current))], { type: 'application/json' });
    const url = URL.createObjectURL(data);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'daily-vault-' + localDate() + '.json';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    status('Encrypted backup requested.');
  });
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && changes[sessionKey] && !changes[sessionKey].newValue) {
    lockRevision += 1;
    if (key) lock();
    return;
  }
  if (area !== 'local' || !changes[storageKey] || busy) return;
  const next = changes[storageKey].newValue;
  if (sameEnvelope(next, envelope)) return;
  envelope = next;
  pendingBackup = undefined;
  lock();
  status('The vault changed in another window.');
});

await run(async () => {
  const revision = lockRevision;
  envelope = await readVault();
  showGate();
  const session = (await chrome.storage.session.get(sessionKey))[sessionKey];
  if (!envelope || !session || session.salt !== envelope.salt) return;

  try {
    const candidate = await importVaultKey(Uint8Array.from(session.bytes));
    const unlocked = await openVault(envelope, candidate);
    if (revision === lockRevision) showWorkspace(candidate, unlocked);
  } catch {
    status('Enter your master password to unlock the vault again.');
  }
});
