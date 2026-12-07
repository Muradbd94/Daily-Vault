const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const iterations = 600_000;
const context = encoder.encode('Daily Vault v1');

function encode(bytes) {
  let value = '';
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value);
}

function decode(value) {
  return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

export function validateEnvelope(value) {
  if (value?.version !== 1 ||
      !['salt', 'iv', 'ciphertext'].every(field => typeof value[field] === 'string') ||
      decode(value.salt).length !== 16 || decode(value.iv).length !== 12 ||
      decode(value.ciphertext).length < 16) {
    throw new Error('Invalid vault file.');
  }
  const { version, salt, iv, ciphertext } = value;
  return { version, salt, iv, ciphertext };
}

export function newSalt() {
  return encode(crypto.getRandomValues(new Uint8Array(16)));
}

export async function deriveKeyBytes(password, salt) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: decode(salt), iterations, hash: 'SHA-256' }, material, 256
  ));
}

export function importVaultKey(bytes) {
  return crypto.subtle.importKey(
    'raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']
  );
}

export async function seal(entries, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: context }, key, encoder.encode(JSON.stringify(entries))
  );
  return { version: 1, salt, iv: encode(iv), ciphertext: encode(new Uint8Array(ciphertext)) };
}

export async function openVault(envelope, key) {
  const { iv, ciphertext } = validateEnvelope(envelope);
  const bytes = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: decode(iv), additionalData: context }, key, decode(ciphertext)
  );
  const entries = JSON.parse(decoder.decode(bytes));
  if (!Array.isArray(entries) || !entries.every(entry =>
    entry && ['note', 'credential'].includes(entry.type) &&
    ['id', 'title', 'body', 'date', 'website', 'username', 'secret'].every(field => typeof entry[field] === 'string')
  ) || new Set(entries.map(entry => entry.id)).size !== entries.length) {
    throw new Error('Invalid vault contents.');
  }
  return entries;
}
