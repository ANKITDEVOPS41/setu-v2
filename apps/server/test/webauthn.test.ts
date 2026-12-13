import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import type { DisclosureIntent } from '@setu/contracts';
import { Repository } from '../src/storage/repository.js';
import { makeIntentHash } from '../src/policy/canonical-intent.js';
import { WebAuthnService } from '../src/security/webauthn.js';

const b64 = (data: Uint8Array) => Buffer.from(data).toString('base64url');
const sha = (data: string | Uint8Array) => createHash('sha256').update(data).digest();
const origin = 'http://localhost:5173';
const rpId = 'localhost';
let db: Repository;
let service: WebAuthnService;
let intent: DisclosureIntent;
let intentHash: string;
let sessionId: string;
let holder: ReturnType<typeof generateKeyPairSync>;

beforeEach(() => {
  db = new Repository(':memory:');
  service = new WebAuthnService(db.db, { rpId, origin });
  sessionId = randomBytes(32).toString('base64url');
  holder = generateKeyPairSync('ed25519');
  const now = Date.now();
  intent = { version: '1', requestId: randomUUID(), holderId: randomUUID(), verifierId: 'insurer-demo', purpose: 'insurance_discovery', claims: ['age_over_18', 'state'], scenarioId: 'bfsi-insurance', audience: 'https://insurer.demo.setu.local', issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 300000).toISOString(), nonce: randomBytes(32).toString('base64url') };
  intentHash = makeIntentHash(intent);
  db.createIntent(intent, intentHash);
});
afterEach(() => db.close());

function holderPublic() { return holder.publicKey.export({ format: 'jwk' }) as Record<string, unknown>; }
function clientData(type: string, challenge: string, value = origin) {
  return Buffer.from(JSON.stringify({ type, challenge, origin: value, crossOrigin: false }));
}
function authData(rp: string, flags: number, counter: number) {
  const count = Buffer.alloc(4); count.writeUInt32BE(counter);
  return Buffer.concat([sha(rp), Buffer.from([flags]), count]);
}

/** Real signed software authenticator fixture using the WebAuthn wire formats and a P-256 key. */
async function register() {
  const { options, challengeId } = await service.registrationOptions(sessionId);
  const authenticator = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = authenticator.publicKey.export({ format: 'jwk' });
  const id = randomBytes(32);
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
    [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')],
  ]) as never);
  const credentialLength = Buffer.alloc(2); credentialLength.writeUInt16BE(id.length);
  const data = Buffer.concat([authData(rpId, 0x45, 0), Buffer.alloc(16), credentialLength, id, cose]);
  const attestation = isoCBOR.encode(new Map<string, string | Map<unknown, unknown> | Uint8Array>([['fmt', 'none'], ['attStmt', new Map()], ['authData', data]]) as never);
  const response: RegistrationResponseJSON = { id: b64(id), rawId: b64(id), type: 'public-key', clientExtensionResults: {},
    response: { clientDataJSON: b64(clientData('webauthn.create', options.challenge)), attestationObject: b64(attestation), transports: ['internal'] } };
  expect(await service.finishRegistration(sessionId, challengeId, response)).toEqual({ verified: true });
  return { id: b64(id), privateKey: authenticator.privateKey };
}

function assertion(id: string, privateKey: KeyObject, challenge: string, opts: { origin?: string; rpId?: string; uv?: boolean; counter?: number } = {}): AuthenticationResponseJSON {
  const client = clientData('webauthn.get', challenge, opts.origin);
  const auth = authData(opts.rpId ?? rpId, opts.uv === false ? 0x01 : 0x05, opts.counter ?? 1);
  const signature = sign('sha256', Buffer.concat([auth, sha(client)]), privateKey);
  return { id, rawId: id, type: 'public-key', clientExtensionResults: {}, response: { clientDataJSON: b64(client), authenticatorData: b64(auth), signature: b64(signature) } };
}

describe('WebAuthn intent-bound approval', () => {
  it('registers a credential, verifies real user-verified assertion, and rejects replay', async () => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    expect(challenge.options.userVerification).toBe('required');
    const response = assertion(key.id, key.privateKey, challenge.options.challenge);
    const approved = await service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response);
    expect(approved.receipt.assurance).toBe('WEBAUTHN_USER_VERIFIED');
    expect(service.checkApproval(sessionId, approved.approvalToken, intent, intentHash, holderPublic())).toEqual(approved.receipt);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response)).rejects.toThrow();
    expect(() => service.checkApproval(sessionId, approved.approvalToken, intent, intentHash, generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }))).toThrow();
  });

  it.each([
    ['wrong origin', { origin: 'https://evil.example' }],
    ['wrong RP ID hash', { rpId: 'wrong.example' }],
    ['missing user verification', { uv: false }],
  ])('rejects a real signed assertion with %s', async (_name, variant) => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    const response = assertion(key.id, key.privateKey, challenge.options.challenge, variant);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response)).rejects.toThrow();
  });

  it('rejects wrong challenge and post-challenge mutation', async () => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    const wrong = assertion(key.id, key.privateKey, randomBytes(32).toString('base64url'));
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, wrong)).rejects.toThrow();
    const valid = assertion(key.id, key.privateKey, challenge.options.challenge);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, { ...intent, purpose: 'loan_precheck' }, intentHash, valid)).rejects.toThrow('INTENT_HASH_MISMATCH');
  });

  it('rejects a forged assertion signed by a different P-256 private key', async () => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    const attacker = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const response = assertion(key.id, attacker.privateKey, challenge.options.challenge);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response)).rejects.toThrow();
  });

  it('rechecks intent consumption before releasing an otherwise valid approval', async () => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    const response = assertion(key.id, key.privateKey, challenge.options.challenge);
    db.db.prepare('UPDATE intents SET used_at = ? WHERE request_id = ?').run(Date.now(), intent.requestId);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response)).rejects.toThrow('NONCE_ALREADY_USED');
  });

  it('rejects expired challenges even if the assertion is valid', async () => {
    const key = await register();
    const challenge = await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    const response = assertion(key.id, key.privateKey, challenge.options.challenge);
    db.db.prepare('UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?').run(Date.now() - 1, challenge.challengeId);
    await expect(service.finishAuthentication(sessionId, challenge.challengeId, intent, intentHash, response)).rejects.toThrow('CHALLENGE_EXPIRED');
  });

  it('labels a genuine Ed25519 software signature as lower assurance and prevents replay', () => {
    expect(() => service.softwareOptions(sessionId, intent, intentHash, holderPublic(), false)).toThrow('FALLBACK_REQUIRES_UNAVAILABLE_SIGNAL');
    const challenge = service.softwareOptions(sessionId, intent, intentHash, holderPublic(), true);
    const signature = sign(null, Buffer.from(challenge.challenge, 'utf8'), holder.privateKey).toString('base64url');
    const approved = service.finishSoftware(sessionId, challenge.challengeId, intent, intentHash, signature);
    expect(approved.receipt.assurance).toBe('SOFTWARE_KEY_SANDBOX');
    expect(service.checkApproval(sessionId, approved.approvalToken, intent, intentHash, holderPublic())).toEqual(approved.receipt);
    expect(() => service.finishSoftware(sessionId, challenge.challengeId, intent, intentHash, signature)).toThrow();
  });

  it('never permits software fallback after an assertion prompt is started', async () => {
    await register();
    await service.authenticationOptions(sessionId, intent, intentHash, holderPublic());
    expect(() => service.softwareOptions(sessionId, intent, intentHash, holderPublic(), true)).toThrow('FALLBACK_AFTER_WEBAUTHN_FORBIDDEN');
  });

  it('never permits software fallback after an unfinished registration prompt', async () => {
    await service.registrationOptions(sessionId);
    expect(() => service.softwareOptions(sessionId, intent, intentHash, holderPublic(), true)).toThrow('FALLBACK_AFTER_WEBAUTHN_FORBIDDEN');
  });
});
