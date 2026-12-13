import { afterEach, describe, expect, it, vi } from 'vitest';
import { createEncryptedVault, deleteEncryptedVault, loadEncryptedVault, MemoryVault, saveEncryptedVault, unlockEncryptedVault, VAULT_ITERATIONS, type StorageLike } from './index';

function storage(): StorageLike & { entries: Map<string, string> } {
  const entries = new Map<string, string>();
  return { entries, getItem: key => entries.get(key) ?? null, setItem: (key, value) => { entries.set(key, value); }, removeItem: key => { entries.delete(key); } };
}
const data = { credential: 'private-synthetic-sd-jwt-disclosures', nested: { value: 'sensitive-fixture' } };
const passphrase = 'a-citizen-passphrase';

afterEach(() => vi.unstubAllGlobals());

describe('synthetic encrypted vault', () => {
  it('wraps a random data key and round-trips authenticated AES-GCM ciphertext', async () => {
    const one = await createEncryptedVault(passphrase, data);
    const two = await createEncryptedVault(passphrase, data);
    expect(one.iterations).toBe(VAULT_ITERATIONS);
    expect(one.salt).not.toBe(two.salt);
    expect(one.wrapIv).not.toBe(two.wrapIv);
    expect(one.dataIv).not.toBe(two.dataIv);
    expect(one.ciphertext).not.toBe(two.ciphertext);
    expect(await unlockEncryptedVault(passphrase, one)).toEqual(data);
  });

  it('fails closed for wrong passphrases, ciphertext changes and metadata modification', async () => {
    const envelope = await createEncryptedVault(passphrase, data);
    await expect(unlockEncryptedVault('wrong-passphrase', envelope)).rejects.toThrow('Unable to unlock vault');
    const changed = `${envelope.ciphertext[0] === 'A' ? 'B' : 'A'}${envelope.ciphertext.slice(1)}`;
    await expect(unlockEncryptedVault(passphrase, { ...envelope, ciphertext: changed })).rejects.toThrow('Unable to unlock vault');
    const changedWrappedKey = `${envelope.wrappedKey[0] === 'A' ? 'B' : 'A'}${envelope.wrappedKey.slice(1)}`;
    await expect(unlockEncryptedVault(passphrase, { ...envelope, wrappedKey: changedWrappedKey })).rejects.toThrow('Unable to unlock vault');
    const changedIv = `${envelope.dataIv[0] === 'A' ? 'B' : 'A'}${envelope.dataIv.slice(1)}`;
    await expect(unlockEncryptedVault(passphrase, { ...envelope, dataIv: changedIv })).rejects.toThrow('Unable to unlock vault');
    await expect(unlockEncryptedVault(passphrase, { ...envelope, iterations: 1 })).rejects.toThrow('Unsupported vault format');
  });

  it('persists only ciphertext in localStorage and never writes indexedDB', async () => {
    const local = storage();
    const indexedOpen = vi.fn(() => { throw new Error('Unexpected IndexedDB access'); });
    vi.stubGlobal('localStorage', local);
    vi.stubGlobal('indexedDB', { open: indexedOpen });
    const envelope = await createEncryptedVault(passphrase, data);
    saveEncryptedVault(localStorage, envelope);
    const stored = [...local.entries.values()].join('');
    expect(stored).not.toContain(data.credential);
    expect(stored).not.toContain(data.nested.value);
    expect(stored).not.toContain(passphrase);
    expect(indexedOpen).not.toHaveBeenCalled();
    expect(await unlockEncryptedVault(passphrase, loadEncryptedVault(localStorage))).toEqual(data);
    deleteEncryptedVault(localStorage);
    expect(loadEncryptedVault(localStorage)).toBeNull();
  });

  it('supports explicitly non-persistent memory-only storage', () => {
    const vault = new MemoryVault<typeof data>();
    vault.save(data);
    expect(vault.mode).toBe('in-memory-only');
    expect(vault.load()).toEqual(data);
    vault.clear();
    expect(vault.load()).toBeNull();
  });
});
