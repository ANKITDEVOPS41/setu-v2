/** Local synthetic wallet storage. PBKDF2 is a WebCrypto-compatible fallback, not memory-hard. */
export const VAULT_ITERATIONS = 600_000;
export const VAULT_STORAGE_KEY = 'setu.synthetic.vault.v1';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const MAX_CIPHERTEXT = 1_048_576;

export interface VaultEnvelope {
  version: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: 600000;
  cipher: 'AES-256-GCM';
  salt: string;
  wrapIv: string;
  dataIv: string;
  wrappedKey: string;
  ciphertext: string;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
function encode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
function decode(value: unknown, expectedLength?: number): Uint8Array {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > MAX_CIPHERTEXT * 2) throw new Error('Invalid vault envelope');
  const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/'));
  const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
  if (encode(bytes) !== value || (expectedLength !== undefined && bytes.length !== expectedLength)) throw new Error('Invalid vault envelope');
  return bytes;
}

function validate(input: unknown): VaultEnvelope {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Invalid vault envelope');
  const value = input as Record<string, unknown>;
  const keys = ['version', 'kdf', 'iterations', 'cipher', 'salt', 'wrapIv', 'dataIv', 'wrappedKey', 'ciphertext'];
  if (Object.keys(value).length !== keys.length || keys.some(key => !(key in value)) || value.version !== 1 || value.kdf !== 'PBKDF2-SHA256' || value.iterations !== VAULT_ITERATIONS || value.cipher !== 'AES-256-GCM') throw new Error('Unsupported vault format');
  decode(value.salt, 16); decode(value.wrapIv, 12); decode(value.dataIv, 12); decode(value.wrappedKey, 48);
  const ciphertext = decode(value.ciphertext);
  if (ciphertext.length < 16 || ciphertext.length > MAX_CIPHERTEXT) throw new Error('Invalid vault envelope');
  return value as unknown as VaultEnvelope;
}

function aad(envelope: Pick<VaultEnvelope, 'version' | 'kdf' | 'iterations' | 'cipher' | 'salt' | 'wrapIv' | 'dataIv'>, purpose: 'wrap' | 'data'): Uint8Array {
  return encoder.encode(JSON.stringify(['SETU-VAULT', envelope.version, envelope.kdf, envelope.iterations, envelope.cipher, envelope.salt, envelope.wrapIv, envelope.dataIv, purpose]));
}

async function wrappingKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  if (typeof passphrase !== 'string' || passphrase.length < 8 || passphrase.length > 1024) throw new Error('Passphrase must contain 8 to 1024 characters');
  const material = await crypto.subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: VAULT_ITERATIONS }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Encrypts JSON-serializable synthetic wallet data; no key or plaintext is written to storage. */
export async function createEncryptedVault(passphrase: string, value: unknown): Promise<VaultEnvelope> {
  const serialized = JSON.stringify(value);
  if (serialized === undefined || encoder.encode(serialized).length > MAX_CIPHERTEXT - 16) throw new Error('Invalid or oversized vault data');
  const header = { version: 1 as const, kdf: 'PBKDF2-SHA256' as const, iterations: VAULT_ITERATIONS as 600000,
    cipher: 'AES-256-GCM' as const, salt: encode(random(16)), wrapIv: encode(random(12)), dataIv: encode(random(12)) };
  const wrap = await wrappingKey(passphrase, decode(header.salt));
  const rawDataKey = random(32);
  try {
    const key = await crypto.subtle.importKey('raw', rawDataKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const wrappedKey = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: decode(header.wrapIv), additionalData: aad(header, 'wrap') }, wrap, rawDataKey);
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: decode(header.dataIv), additionalData: aad(header, 'data') }, key, encoder.encode(serialized));
    return { ...header, wrappedKey: encode(new Uint8Array(wrappedKey)), ciphertext: encode(new Uint8Array(ciphertext)) };
  } finally { rawDataKey.fill(0); }
}

/** Wrong passphrase, modified metadata, wrapped key or ciphertext all fail closed. */
export async function unlockEncryptedVault<T = unknown>(passphrase: string, input: unknown): Promise<T> {
  const envelope = validate(input);
  try {
    const wrap = await wrappingKey(passphrase, decode(envelope.salt));
    const rawKey = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(envelope.wrapIv), additionalData: aad(envelope, 'wrap') }, wrap, decode(envelope.wrappedKey)));
    try {
      const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
      const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(envelope.dataIv), additionalData: aad(envelope, 'data') }, key, decode(envelope.ciphertext));
      return JSON.parse(decoder.decode(plaintext)) as T;
    } finally { rawKey.fill(0); }
  } catch { throw new Error('Unable to unlock vault: incorrect passphrase or damaged data'); }
}

export function saveEncryptedVault(storage: StorageLike, envelope: VaultEnvelope): void {
  storage.setItem(VAULT_STORAGE_KEY, JSON.stringify(validate(envelope)));
}
export function loadEncryptedVault(storage: StorageLike): VaultEnvelope | null {
  const serialized = storage.getItem(VAULT_STORAGE_KEY);
  if (serialized === null) return null;
  if (serialized.length > MAX_CIPHERTEXT * 2) throw new Error('Invalid vault envelope');
  return validate(JSON.parse(serialized));
}
export function deleteEncryptedVault(storage: StorageLike): void { storage.removeItem(VAULT_STORAGE_KEY); }

/** Explicitly non-persistent mode; its contents disappear when the instance is discarded. */
export class MemoryVault<T> {
  private value: T | null = null;
  readonly mode = 'in-memory-only' as const;
  save(value: T): void { this.value = value; }
  load(): T | null { return this.value; }
  clear(): void { this.value = null; }
}
