import Fastify from 'fastify';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import canonicalize from 'canonicalize';
import { z } from 'zod';
import { ClaimSchema, IntentSchema, type DisclosureIntent } from '@setu/contracts';
import { SyntheticSDJWTAdapter } from './identity/synthetic-sdjwt.js';
import { evaluatePolicy, computeMinimization } from './policy/evaluate.js';
import { makeIntentHash } from './policy/canonical-intent.js';
import { SCENARIOS, VERIFIERS } from './policy/scenarios.js';
import { Repository } from './storage/repository.js';
import { WebAuthnService } from './security/webauthn.js';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';

const hash = (value: string) => createHash('sha256').update(value).digest('base64url');
const publicHolder = z.object({ kty: z.literal('OKP'), crv: z.literal('Ed25519'), x: z.string().regex(/^[A-Za-z0-9_-]{43}$/) }).strict();
const holderHash = (jwk: z.infer<typeof publicHolder>) => hash(canonicalize(jwk)!);
const requestSchema = z.object({ scenarioId: z.string().max(128), verifierId: z.string().max(128), claims: z.array(ClaimSchema).min(1).max(6).optional() }).strict();
const submitBase = { intent: IntentSchema, intentHash: z.string().regex(/^[A-Za-z0-9_-]{43}$/) };
const sessionIdSchema = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const challengeIdSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const approvalFields = { sessionId: sessionIdSchema, approvalToken: challengeIdSchema, holderPublicJwk: publicHolder };
const issueSchema = z.object({ ...submitBase, ...approvalFields }).strict();
const verifySchema = z.object({ ...submitBase, ...approvalFields, presentation: z.string().min(1).max(32768) }).strict();
const registrationOptionsSchema = z.object({ sessionId: sessionIdSchema }).strict();
const registrationVerifySchema = z.object({ sessionId: sessionIdSchema, challengeId: challengeIdSchema, response: z.unknown() }).strict();
const authenticationOptionsSchema = z.object({ sessionId: sessionIdSchema, ...submitBase, holderPublicJwk: publicHolder }).strict();
const authenticationVerifySchema = z.object({ sessionId: sessionIdSchema, challengeId: challengeIdSchema, ...submitBase, response: z.unknown() }).strict();
const softwareOptionsSchema = z.object({ sessionId: sessionIdSchema, ...submitBase, holderPublicJwk: publicHolder, webauthnUnavailable: z.literal(true) }).strict();
const softwareVerifySchema = z.object({ sessionId: sessionIdSchema, challengeId: challengeIdSchema, ...submitBase, signature: z.string().max(128) }).strict();

export function createApp(options: { databasePath?: string; adapter?: SyntheticSDJWTAdapter; rpId?: string; origin?: string } = {}) {
  const app = Fastify({ logger: false, bodyLimit: 65536 });
  const store = new Repository(options.databasePath ?? ':memory:');
  const adapter = options.adapter ?? new SyntheticSDJWTAdapter();
  const webauthn = new WebAuthnService(store.db, { rpId: options.rpId ?? 'localhost', origin: options.origin ?? 'http://localhost:5173' });
  app.addHook('onClose', async () => { store.close(); });

  function checkIntent(intent: DisclosureIntent, intentHash: string): string | null {
    const row = store.getIntent(intent.requestId);
    if (!row || row.intent_hash !== intentHash || makeIntentHash(intent) !== intentHash) return 'INTENT_HASH_MISMATCH';
    if (row.used_at !== null) return 'NONCE_ALREADY_USED';
    return evaluatePolicy(intent).allowed ? null : evaluatePolicy(intent).code;
  }

  app.get('/health/ready', async () => ({ status: 'ready', mode: 'synthetic-sandbox' }));
  app.get('/api/scenarios', async () => ({ scenarios: SCENARIOS }));
  app.get('/api/verifiers', async () => ({ verifiers: VERIFIERS }));
  app.get('/api/issuer/jwks', async () => adapter.getIssuerKeys());
  app.get('/api/audit', async () => ({ events: store.listAudit() }));

  const ceremony = async (fn: () => unknown | Promise<unknown>) => {
    try { return { ok: true, ...await fn() as object }; }
    catch (error) {
      const message = error instanceof Error ? error.message : '';
      return { ok: false, code: /^[A-Z_]{1,64}$/.test(message) ? message : 'CEREMONY_FAILED' };
    }
  };
  app.post('/api/webauthn/register/options', async request => {
    const data = registrationOptionsSchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.registrationOptions(data.data.sessionId)) : { ok: false, code: 'INVALID_REQUEST' };
  });
  app.post('/api/webauthn/register/verify', async request => {
    const data = registrationVerifySchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.finishRegistration(data.data.sessionId, data.data.challengeId, data.data.response as RegistrationResponseJSON)) : { ok: false, code: 'INVALID_REQUEST' };
  });
  app.post('/api/webauthn/auth/options', async request => {
    const data = authenticationOptionsSchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.authenticationOptions(data.data.sessionId, data.data.intent, data.data.intentHash, data.data.holderPublicJwk)) : { ok: false, code: 'INVALID_REQUEST' };
  });
  app.post('/api/webauthn/auth/verify', async request => {
    const data = authenticationVerifySchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.finishAuthentication(data.data.sessionId, data.data.challengeId, data.data.intent, data.data.intentHash, data.data.response as AuthenticationResponseJSON)) : { ok: false, code: 'INVALID_REQUEST' };
  });
  app.post('/api/webauthn/software/options', async request => {
    const data = softwareOptionsSchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.softwareOptions(data.data.sessionId, data.data.intent, data.data.intentHash, data.data.holderPublicJwk, data.data.webauthnUnavailable)) : { ok: false, code: 'INVALID_REQUEST' };
  });
  app.post('/api/webauthn/software/verify', async request => {
    const data = softwareVerifySchema.safeParse(request.body);
    return data.success ? ceremony(() => webauthn.finishSoftware(data.data.sessionId, data.data.challengeId, data.data.intent, data.data.intentHash, data.data.signature)) : { ok: false, code: 'INVALID_REQUEST' };
  });

  app.post('/api/demo/request', async request => {
    const input = requestSchema.safeParse(request.body);
    if (!input.success) return { ok: false, code: 'INVALID_INTENT' };
    const requestId = randomUUID();
    const scenario = SCENARIOS.find(s => s.id === input.data.scenarioId);
    const verifier = VERIFIERS.find(v => v.id === input.data.verifierId);
    if (!scenario || !verifier) {
      store.recordDenial(requestId, 'VERIFIER_NOT_TRUSTED');
      return { ok: false, code: 'VERIFIER_NOT_TRUSTED' };
    }
    const now = Date.now();
    const parsed = IntentSchema.safeParse({ version: '1', requestId, holderId: `holder-${randomUUID()}`, verifierId: verifier.id,
      purpose: scenario.purpose, claims: [...(input.data.claims ?? scenario.requiredClaims)].sort(), scenarioId: scenario.id,
      audience: verifier.audience, issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 300000).toISOString(),
      nonce: randomBytes(32).toString('base64url') });
    if (!parsed.success) return { ok: false, code: 'INVALID_INTENT' };
    const decision = evaluatePolicy(parsed.data, now);
    if (!decision.allowed) {
      store.recordDenial(requestId, decision.code);
      return { ok: false, code: decision.code };
    }
    const intentHash = makeIntentHash(parsed.data);
    store.createIntent(parsed.data, intentHash);
    return { ok: true, code: 'ALLOWED', intent: parsed.data, intentHash, minimization: computeMinimization(parsed.data.claims) };
  });

  app.post('/api/demo/issue', async request => {
    const data = issueSchema.safeParse(request.body);
    if (!data.success) return { ok: false, code: 'INVALID_INTENT' };
    const { intent, intentHash, holderPublicJwk, sessionId, approvalToken } = data.data;
    const reason = checkIntent(intent, intentHash);
    if (reason) return { ok: false, code: reason };
    try {
      const receipt = webauthn.checkApproval(sessionId, approvalToken, intent, intentHash, holderPublicJwk);
      const result = await adapter.issue({ holderPublicJwk });
      if (!store.bindHolder(intent.requestId, holderHash(holderPublicJwk))) return { ok: false, code: 'HOLDER_BINDING_CONFLICT' };
      return { ok: true, code: 'ISSUED', credential: result.credential, receipt };
    } catch { return { ok: false, code: 'INVALID_APPROVAL_OR_HOLDER' }; }
  });

  app.post('/api/demo/verify', async request => {
    const data = verifySchema.safeParse(request.body);
    if (!data.success) { store.recordRejection(randomUUID(), 'INVALID_INTENT'); return { ok: false, code: 'INVALID_INTENT' }; }
    const { intent, intentHash, presentation, sessionId, approvalToken, holderPublicJwk } = data.data;
    const reject = (code: string) => {
      store.recordRejection(store.getIntent(intent.requestId) ? intent.requestId : randomUUID(), code);
      return { ok: false, code };
    };
    const reason = checkIntent(intent, intentHash);
    if (reason) return reject(reason);
    try { webauthn.checkApproval(sessionId, approvalToken, intent, intentHash, holderPublicJwk); }
    catch { return reject('INVALID_APPROVAL'); }
    const result = await adapter.verifyPresentation({ presentation, intent });
    if (result.status !== 'VALID') return reject('INVALID_DISCLOSURE');
    try {
      const issuerPayload = decodeJwt(presentation.split('~')[0]);
      const cnf = issuerPayload.cnf as { jwk?: unknown } | undefined;
      const jwk = publicHolder.parse(cnf?.jwk);
      if (holderHash(holderPublicJwk) !== holderHash(jwk) || store.getIntent(intent.requestId)?.holder_hash !== holderHash(jwk)) return reject('HOLDER_BINDING_MISMATCH');
    } catch { return reject('INVALID_DISCLOSURE'); }
    let receipt;
    try { receipt = webauthn.checkApproval(sessionId, approvalToken, intent, intentHash, holderPublicJwk); }
    catch { return reject('INVALID_APPROVAL'); }
    const consumed = store.consume(intent, intentHash);
    if (!consumed.ok) return reject(consumed.code);
    return { ...consumed, disclosedClaims: result.disclosedClaims, minimization: computeMinimization(intent.claims), receipt };
  });

  return { app, store, adapter, webauthn };
}
