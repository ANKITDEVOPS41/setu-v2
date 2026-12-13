import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import canonicalize from 'canonicalize';
import type { DisclosureIntent } from '@setu/contracts';
import { createApp } from '../src/app.js';
import { makeIntentHash } from '../src/policy/canonical-intent.js';

type Server = ReturnType<typeof createApp>;
type Prepared = { intent: DisclosureIntent; intentHash: string; presentation: string; sessionId: string; approvalToken: string; holderPublicJwk: { kty: string; crv: string; x: string } };
let server: Server;

beforeEach(() => { server = createApp({ databasePath: ':memory:' }); });
afterEach(async () => { await server.app.close(); });

async function request(scenarioId: string, verifierId: string, claims?: string[]) {
  const response = await server.app.inject({ method: 'POST', url: '/api/demo/request', payload: { scenarioId, verifierId, ...(claims ? { claims } : {}) } });
  expect(response.statusCode).toBe(200);
  return response.json();
}

async function prepare(scenarioId: string, verifierId: string): Promise<Prepared> {
  const created = await request(scenarioId, verifierId);
  expect(created.ok).toBe(true);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const holderPublicJwk = publicKey.export({ format: 'jwk' });
  const holderPrivateJwk = privateKey.export({ format: 'jwk' });
  const sessionId = randomBytes(32).toString('base64url');
  const options = await server.app.inject({ method: 'POST', url: '/api/webauthn/software/options', payload: {
    intent: created.intent, intentHash: created.intentHash, holderPublicJwk, sessionId, webauthnUnavailable: true,
  } });
  expect(options.json().ok).toBe(true);
  const { challengeId, challenge } = options.json();
  const signature = sign(null, Buffer.from(challenge), privateKey).toString('base64url');
  const approval = await server.app.inject({ method: 'POST', url: '/api/webauthn/software/verify', payload: {
    intent: created.intent, intentHash: created.intentHash, sessionId, challengeId, signature,
  } });
  expect(approval.json()).toMatchObject({ ok: true, receipt: { assurance: 'SOFTWARE_KEY_SANDBOX' } });
  const approvalToken = approval.json().approvalToken;
  const issued = await server.app.inject({ method: 'POST', url: '/api/demo/issue', payload: {
    intent: created.intent, intentHash: created.intentHash, holderPublicJwk, sessionId, approvalToken,
  } });
  expect(issued.json().ok).toBe(true);
  // Simulate a local holder: the private key never enters an API request.
  const { presentation } = await server.adapter.createPresentation({
    credential: issued.json().credential, holderPrivateJwk, intent: created.intent,
  });
  return { intent: created.intent, intentHash: created.intentHash, presentation, holderPublicJwk: holderPublicJwk as Prepared['holderPublicJwk'], sessionId, approvalToken };
}

async function submit(prepared: Prepared) {
  const response = await server.app.inject({ method: 'POST', url: '/api/demo/verify', payload: prepared });
  expect(response.statusCode).toBe(200);
  return response.json();
}

describe('synthetic sandbox API end-to-end', () => {
  it.each([
    ['bfsi-insurance', 'insurer-demo', ['age_over_18', 'state']],
    ['rental-gig', 'housing-demo', ['state', 'verified_resident_status']],
  ])('issues, selectively presents and verifies %s', async (scenarioId, verifierId, claims) => {
    const prepared = await prepare(scenarioId as string, verifierId as string);
    const result = await submit(prepared);
    expect(result.ok).toBe(true);
    expect(result.code).toBe('VERIFIED');
    expect(result.receipt.assurance).toBe('SOFTWARE_KEY_SANDBOX');
    expect(result.disclosedClaims).toEqual(claims);
    expect(result.minimization.withheldCount).toBe(4);
    expect(result.minimization.withheldPercent).toBeCloseTo(200 / 3);
  });

  it('denies a registered broker harvesting out-of-scope claims and an unknown verifier', async () => {
    const broker = await request('bfsi-insurance', 'broker-demo', ['full_name', 'address', 'dob']);
    expect(broker).toMatchObject({ ok: false, code: 'CLAIM_OUT_OF_SCOPE' });
    const unknown = await request('bfsi-insurance', 'unknown-verifier');
    expect(unknown).toMatchObject({ ok: false, code: 'VERIFIER_NOT_TRUSTED' });
  });

  it('rejects issuance and verification without the bound approval token', async () => {
    const prepared = await prepare('bfsi-insurance', 'insurer-demo');
    const { approvalToken: _omitted, ...unapproved } = prepared;
    const issue = await server.app.inject({ method: 'POST', url: '/api/demo/issue', payload: {
      intent: prepared.intent, intentHash: prepared.intentHash, holderPublicJwk: prepared.holderPublicJwk, sessionId: prepared.sessionId,
    } });
    expect(issue.json().ok).toBe(false);
    expect((await server.app.inject({ method: 'POST', url: '/api/demo/verify', payload: unapproved })).json().ok).toBe(false);
    expect(await submit(prepared)).toMatchObject({ ok: true, code: 'VERIFIED' });
  });

  it('rejects an altered intent before issuing or verifying and still allows the original', async () => {
    const prepared = await prepare('bfsi-insurance', 'insurer-demo');
    const altered = { ...prepared, intent: { ...prepared.intent, purpose: 'loan_precheck' as const } };
    expect(await submit(altered)).toMatchObject({ ok: false, code: 'INTENT_HASH_MISMATCH' });
    expect(await submit(prepared)).toMatchObject({ ok: true, code: 'VERIFIED' });
  });

  it('rejects an expired original intent', async () => {
    const prepared = await prepare('bfsi-insurance', 'insurer-demo');
    const oldIntent = { ...prepared.intent, issuedAt: '2020-01-01T00:00:00.000Z', expiresAt: '2020-01-01T00:05:00.000Z' };
    const intentHash = makeIntentHash(oldIntent);
    // Persist a consistent, already-expired fixture to exercise expiry, not tamper detection.
    server.store.db.prepare('UPDATE intents SET intent_hash = ?, expires_at = ? WHERE request_id = ?')
      .run(intentHash, Date.parse(oldIntent.expiresAt), oldIntent.requestId);
    expect(await submit({ ...prepared, intent: oldIntent, intentHash })).toMatchObject({ ok: false, code: 'INTENT_EXPIRED' });
  });

  it('consumes the verifier nonce exactly once', async () => {
    const prepared = await prepare('rental-gig', 'housing-demo');
    expect(await submit(prepared)).toMatchObject({ ok: true, code: 'VERIFIED' });
    expect(await submit(prepared)).toMatchObject({ ok: false, code: 'NONCE_ALREADY_USED' });
  });

  it('links every audit event, signs checkpoints and excludes claim values and presentations', async () => {
    const prepared = await prepare('bfsi-insurance', 'insurer-demo');
    expect((await submit(prepared)).ok).toBe(true);
    const response = await server.app.inject({ method: 'GET', url: '/api/audit' });
    const { events } = response.json();
    expect(events).toHaveLength(2);
    const publicKey = createPublicKey({ key: server.store.auditPublicJwk as import('node:crypto').JsonWebKey, format: 'jwk' });
    let previousHash = Buffer.alloc(32).toString('base64url');
    for (const [index, entry] of events.entries()) {
      const { hash, ...core } = entry.event;
      expect(core.sequence).toBe(index + 1);
      expect(core.previousHash).toBe(previousHash);
      expect(hash).toBe(createHash('sha256').update(`SETU-AUDIT-v1\0${canonicalize(core)}`).digest('base64url'));
      const { signature, ...checkpointCore } = entry.checkpoint;
      expect(checkpointCore.hash).toBe(hash);
      expect(verify(null, Buffer.from(`SETU-CHECKPOINT-v1\0${canonicalize(checkpointCore)}`), publicKey, Buffer.from(signature, 'base64url'))).toBe(true);
      previousHash = hash;
    }
    const auditText = JSON.stringify(events);
    expect(auditText).not.toContain('Odisha');
    expect(auditText).not.toContain(prepared.presentation);
  });
});
