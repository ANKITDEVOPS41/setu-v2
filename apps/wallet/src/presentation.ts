import { base64url, exportJWK, generateKeyPair, SignJWT } from 'jose';

export type WalletIntent = {
  requestId: string;
  verifierId: string;
  purpose: string;
  claims: string[];
  audience: string;
  nonce: string;
  expiresAt: string;
};

// A holder key and its credential live only for the duration of this browser action.
export async function makeHolderKey() {
  const pair = await generateKeyPair('EdDSA', { extractable: false });
  return { privateKey: pair.privateKey, publicJwk: await exportJWK(pair.publicKey) };
}

export async function makePresentation(credential: string, intent: WalletIntent, holderPrivateKey: CryptoKey): Promise<string> {
  const parts = credential.split('~');
  const issuerJwt = parts.shift();
  if (!issuerJwt || parts.at(-1) !== '') throw new Error('Malformed synthetic credential');
  const disclosures = parts.filter(Boolean);
  const requested = new Set(intent.claims);
  const selected: string[] = [];
  const found = new Set<string>();
  for (const encoded of disclosures) {
    let disclosure: unknown;
    try { disclosure = JSON.parse(new TextDecoder().decode(base64url.decode(encoded))); }
    catch { throw new Error('Malformed credential disclosure'); }
    if (!Array.isArray(disclosure) || disclosure.length !== 3 || typeof disclosure[1] !== 'string') throw new Error('Unexpected credential disclosure');
    if (requested.has(disclosure[1])) {
      if (found.has(disclosure[1])) throw new Error('Duplicate credential disclosure');
      found.add(disclosure[1]);
      selected.push(encoded);
    }
  }
  if (found.size !== requested.size) throw new Error('The credential does not contain every requested claim');
  const prefix = `${issuerJwt}~${selected.join('~')}~`;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(prefix));
  const kb = await new SignJWT({ nonce: intent.nonce, sd_hash: base64url.encode(new Uint8Array(digest)) })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'kb+jwt' })
    .setAudience(intent.audience)
    .setIssuedAt()
    .sign(holderPrivateKey);
  return prefix + kb;
}
