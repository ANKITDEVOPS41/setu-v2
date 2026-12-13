import { base64url, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK } from 'jose';
import { makePresentation, type WalletIntent } from '../presentation';

export const OFFLINE_CLAIMS = ['state', 'verified_resident_status'] as const;
export const OFFLINE_PURPOSE = 'offline_eligibility';
const MAX_QR_BYTES = 2800;
const SNAPSHOT_MAX_AGE = 60 * 60 * 1000;
const ISSUER = 'https://setu.local/synthetic-issuer';
const VERIFIER_ID = 'offline-demo';
const VERIFIER_AUDIENCE = 'https://offline.demo.setu.local';

export type RegistrySnapshot = { version: 1; cachedAt: string; validUntil: string; verifiers: { id: string; audience: string; kid: string; publicJwk: JWK; claims: string[]; purpose: string }[] };
export type IssuerSnapshot = { version: 1; cachedAt: string; validUntil: string; jwks: { keys: JWK[] } };
export type OfflineChallenge = { verifierId: string; audience: string; nonce: string; purpose: string; claims: string[]; issuedAt: number; expiresAt: number };
export interface ReplayStore { consume(key: string): Promise<boolean> }

const validTime = (value: unknown) => typeof value === 'string' && Number.isFinite(Date.parse(value));
function checkSnapshot(value: { version: number; cachedAt: string; validUntil: string }, now: number) {
  if (!value || value.version !== 1 || !validTime(value.cachedAt) || !validTime(value.validUntil)) throw new Error('INVALID_TRUST_SNAPSHOT');
  const cached = Date.parse(value.cachedAt), until = Date.parse(value.validUntil);
  if (cached > now + 30000 || now - cached > SNAPSHOT_MAX_AGE || until <= now || until <= cached) throw new Error('STALE_TRUST_SNAPSHOT');
}
function checkedPayload(value: string) {
  if (typeof value !== 'string' || !value || new TextEncoder().encode(value).length > MAX_QR_BYTES) throw new Error('INVALID_QR_PAYLOAD');
  return value.trim();
}
function edPublic(jwk: JWK): JWK {
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) || jwk.d || jwk.k) throw new Error('INVALID_PUBLIC_KEY');
  return { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
}
const sha256 = async (text: string) => base64url.encode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));
const equalClaims = (a: string[], b: string[]) => a.length === b.length && new Set(a).size === a.length && [...a].sort().every((v, i) => v === [...b].sort()[i]);

/** A verifier's freshly created device key is explicitly provisioned to the wallet out-of-band. */
export async function createVerifierDevice(now = Date.now()) {
  const pair = await generateKeyPair('EdDSA', { extractable: false });
  const publicJwk = edPublic(await exportJWK(pair.publicKey));
  const kid = `offline-${(await sha256(publicJwk.x!)).slice(0, 16)}`;
  const snapshot: RegistrySnapshot = { version: 1, cachedAt: new Date(now).toISOString(), validUntil: new Date(now + SNAPSHOT_MAX_AGE).toISOString(), verifiers: [{ id: 'offline-demo', audience: 'https://offline.demo.setu.local', kid, publicJwk, claims: [...OFFLINE_CLAIMS], purpose: OFFLINE_PURPOSE }] };
  return { privateKey: pair.privateKey, snapshot };
}

export async function makeOfflineChallenge(privateKey: CryptoKey, snapshot: RegistrySnapshot, now = Date.now()) {
  checkSnapshot(snapshot, now);
  if (!Array.isArray(snapshot.verifiers) || snapshot.verifiers.length !== 1) throw new Error('INVALID_TRUST_SNAPSHOT');
  const verifier = snapshot.verifiers[0];
  const nonce = base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
  const issuedAt = Math.floor(now / 1000);
  const jwt = await new SignJWT({ verifierId: verifier.id, purpose: verifier.purpose, claims: verifier.claims })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'setu-offline-challenge+jwt', kid: verifier.kid })
    .setAudience(verifier.audience).setJti(nonce).setIssuedAt(issuedAt).setExpirationTime(issuedAt + 120).sign(privateKey);
  return checkedPayload(jwt);
}

/** RegistrySnapshot is pinned by the wallet before scanning; it is never read from the QR. */
export async function verifyOfflineChallenge(qr: string, snapshot: RegistrySnapshot, now = Date.now()): Promise<OfflineChallenge> {
  checkedPayload(qr); checkSnapshot(snapshot, now);
  if (!Array.isArray(snapshot.verifiers) || snapshot.verifiers.length > 20) throw new Error('INVALID_TRUST_SNAPSHOT');
  const header = decodeProtectedHeader(qr);
  if (header.alg !== 'EdDSA' || header.typ !== 'setu-offline-challenge+jwt' || typeof header.kid !== 'string') throw new Error('INVALID_CHALLENGE');
  const matches = snapshot.verifiers.filter(v => v.kid === header.kid);
  if (matches.length !== 1) throw new Error('UNTRUSTED_VERIFIER');
  const verifier = matches[0];
  const { payload } = await jwtVerify(qr, await importJWK(edPublic(verifier.publicJwk), 'EdDSA'), { algorithms: ['EdDSA'], audience: verifier.audience, currentDate: new Date(now), requiredClaims: ['iat', 'exp', 'jti', 'aud'] });
  if (verifier.id !== VERIFIER_ID || verifier.audience !== VERIFIER_AUDIENCE || payload.verifierId !== verifier.id || payload.purpose !== verifier.purpose || !Array.isArray(payload.claims) || !payload.claims.every(x => typeof x === 'string') ||
      !equalClaims(payload.claims as string[], verifier.claims) || verifier.purpose !== OFFLINE_PURPOSE || !equalClaims(verifier.claims, [...OFFLINE_CLAIMS]) ||
      typeof payload.jti !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(payload.jti) || typeof payload.iat !== 'number' || typeof payload.exp !== 'number' ||
      payload.iat > Math.floor(now / 1000) + 30 || payload.exp - payload.iat > 120 || payload.exp <= payload.iat) throw new Error('INVALID_CHALLENGE');
  return { verifierId: verifier.id, audience: verifier.audience, nonce: payload.jti, purpose: verifier.purpose, claims: [...verifier.claims], issuedAt: payload.iat, expiresAt: payload.exp };
}

/** Call only after the wallet displays the verified challenge and the citizen explicitly approves. */
export async function makeOfflineResponse(credential: string, holderKey: CryptoKey, challenge: OfflineChallenge) {
  if (challenge.verifierId !== VERIFIER_ID || challenge.audience !== VERIFIER_AUDIENCE || challenge.expiresAt <= Math.floor(Date.now() / 1000) || challenge.purpose !== OFFLINE_PURPOSE || !equalClaims(challenge.claims, [...OFFLINE_CLAIMS])) throw new Error('INVALID_CHALLENGE');
  const intent: WalletIntent = { requestId: 'offline', verifierId: challenge.verifierId, purpose: challenge.purpose, claims: challenge.claims, audience: challenge.audience, nonce: challenge.nonce, expiresAt: new Date(challenge.expiresAt * 1000).toISOString() };
  return checkedPayload(await makePresentation(credential, intent, holderKey));
}

/** Independent offline verification requires separately pinned issuer keys and the verifier's own pending challenge. */
export async function verifyOfflineResponse(response: string, challenge: OfflineChallenge, issuer: IssuerSnapshot, replay: ReplayStore, now = Date.now()) {
  checkedPayload(response); checkSnapshot(issuer, now);
  if (challenge.verifierId !== VERIFIER_ID || challenge.audience !== VERIFIER_AUDIENCE || challenge.expiresAt <= Math.floor(now / 1000) || challenge.issuedAt > Math.floor(now / 1000) + 30 || challenge.purpose !== OFFLINE_PURPOSE || !equalClaims(challenge.claims, [...OFFLINE_CLAIMS])) throw new Error('INVALID_CHALLENGE');
  const parts = response.split('~');
  if (parts.length < 3 || !parts[0] || !parts.at(-1) || parts.slice(1, -1).some(x => !x)) throw new Error('INVALID_DISCLOSURE');
  const header = decodeProtectedHeader(parts[0]);
  if (header.alg !== 'EdDSA' || typeof header.kid !== 'string' || !issuer.jwks || !Array.isArray(issuer.jwks.keys) || issuer.jwks.keys.length > 20) throw new Error('UNTRUSTED_ISSUER');
  const keys = issuer.jwks.keys.filter(k => k.kid === header.kid);
  if (keys.length !== 1) throw new Error('UNTRUSTED_ISSUER');
  const { payload } = await jwtVerify(parts[0], await importJWK(edPublic(keys[0]), 'EdDSA'), { algorithms: ['EdDSA'], issuer: ISSUER, currentDate: new Date(now), requiredClaims: ['iss', 'iat', 'exp', 'cnf'] });
  if (Object.keys(payload).some(key => !['iss', 'iat', 'exp', 'cnf', '_sd', '_sd_alg'].includes(key)) || typeof payload.iat !== 'number' || payload.iat > Math.floor(now / 1000) + 30 || payload._sd_alg !== 'sha-256' || !Array.isArray(payload._sd) || new Set(payload._sd).size !== payload._sd.length || !payload.cnf || typeof payload.cnf !== 'object' || !('jwk' in payload.cnf)) throw new Error('INVALID_DISCLOSURE');
  const holder = edPublic(payload.cnf.jwk as JWK);
  const binding = parts.at(-1)!;
  const kb = await jwtVerify(binding, await importJWK(holder, 'EdDSA'), { algorithms: ['EdDSA'], audience: challenge.audience, currentDate: new Date(now), requiredClaims: ['iat', 'aud', 'nonce', 'sd_hash'], maxTokenAge: '5m' });
  const prefix = `${parts.slice(0, -1).join('~')}~`;
  if (kb.protectedHeader.typ !== 'kb+jwt' || kb.payload.nonce !== challenge.nonce || kb.payload.sd_hash !== await sha256(prefix) || typeof kb.payload.iat !== 'number' || kb.payload.iat > Math.floor(now / 1000) + 30) throw new Error('INVALID_HOLDER_BINDING');
  const names: string[] = [];
  for (const disclosure of parts.slice(1, -1)) {
    if (!/^[A-Za-z0-9_-]+$/.test(disclosure) || !payload._sd.includes(await sha256(disclosure))) throw new Error('INVALID_DISCLOSURE');
    const decodedBytes = base64url.decode(disclosure);
    if (base64url.encode(decodedBytes) !== disclosure) throw new Error('INVALID_DISCLOSURE');
    const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decodedBytes));
    if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[0] !== 'string' || typeof decoded[1] !== 'string') throw new Error('INVALID_DISCLOSURE');
    names.push(decoded[1]);
  }
  if (!equalClaims(names, challenge.claims)) throw new Error('INVALID_DISCLOSURE');
  if (!await replay.consume(`${challenge.verifierId}:${challenge.nonce}`)) throw new Error('NONCE_ALREADY_USED');
  return { signature: 'Cryptographic Signature Valid', revocation: 'Live Revocation Status Deferred (Offline)', cachedAt: issuer.cachedAt, disclosedClaims: names.sort() };
}

/** IndexedDB's unique key constraint makes same-origin, same-device replay consumption atomic. */
export function indexedDbReplayStore(): ReplayStore {
  return { async consume(key) {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('setu-offline-replay-v1', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('nonces');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('REPLAY_STORE_UNAVAILABLE'));
    });
    try {
      return await new Promise<boolean>((resolve, reject) => {
        const tx = db.transaction('nonces', 'readwrite');
        tx.objectStore('nonces').add(Date.now(), key);
        tx.oncomplete = () => resolve(true);
        tx.onabort = () => tx.error?.name === 'ConstraintError' ? resolve(false) : reject(new Error('REPLAY_STORE_UNAVAILABLE'));
        tx.onerror = () => { /* abort determines whether this was a duplicate */ };
      });
    } finally { db.close(); }
  } };
}
