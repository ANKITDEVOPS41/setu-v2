import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import canonicalize from 'canonicalize';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { IntentSchema, type DisclosureIntent } from '@setu/contracts';
import type { ApprovalReceipt } from '../../../../packages/contracts/src/webauthn.js';
import { makeIntentHash } from '../policy/canonical-intent.js';
import { evaluatePolicy } from '../policy/evaluate.js';

type HolderJwk = { kty: 'OKP'; crv: 'Ed25519'; x: string };
type ChallengeRow = {
  id: string; kind: 'registration' | 'authentication' | 'software'; session_hash: string;
  challenge: string; intent_hash: string | null; request_id: string | null; holder_hash: string | null;
  holder_jwk: string | null; origin: string; rp_id: string; expires_at: number; used_at: number | null;
};
type CredentialRow = { credential_id: string; session_hash: string; public_key: Uint8Array; counter: number; transports: string };

const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
const token = () => randomBytes(32).toString('base64url');
const sessionHash = (session: string) => {
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(session)) throw new Error('INVALID_SESSION');
  return digest(`SETU-SESSION-v1\0${session}`);
};
function cleanHolder(value: Record<string, unknown>): HolderJwk {
  if (value.kty !== 'OKP' || value.crv !== 'Ed25519' || typeof value.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value.x) || 'd' in value || 'k' in value) throw new Error('INVALID_HOLDER_KEY');
  const key = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: value.x };
  createPublicKey({ key, format: 'jwk' });
  return key;
}
function keyHash(key: HolderJwk): string { return digest(canonicalize(key)!); }

/** Milestone B local-demo RP. Session IDs are bearer values, not a substitute for account authentication. */
export class WebAuthnService {
  constructor(private readonly db: DatabaseSync, readonly config: { rpId: string; origin: string; ttlMs?: number }) {
    const url = new URL(config.origin);
    if (url.origin !== config.origin || url.hostname !== config.rpId || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) throw new Error('INVALID_WEBAUTHN_ORIGIN');
    db.exec(`
      CREATE TABLE IF NOT EXISTS webauthn_credentials (
        credential_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, public_key BLOB NOT NULL,
        counter INTEGER NOT NULL, transports TEXT NOT NULL, metadata TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, session_hash TEXT NOT NULL, challenge TEXT NOT NULL UNIQUE,
        intent_hash TEXT, request_id TEXT, holder_hash TEXT, holder_jwk TEXT, origin TEXT NOT NULL, rp_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL, used_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS webauthn_approvals (
        token_hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL, intent_hash TEXT NOT NULL, request_id TEXT NOT NULL,
        holder_hash TEXT NOT NULL, assurance TEXT NOT NULL, approved_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
      );
    `);
  }

  private transaction<T>(callback: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try { const result = callback(); this.db.exec('COMMIT'); return result; }
    catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  private ensureIntent(intentInput: DisclosureIntent, intentHash: string): DisclosureIntent {
    const intent = IntentSchema.parse(intentInput);
    const stored = this.db.prepare('SELECT intent_hash,expires_at,used_at FROM intents WHERE request_id = ?').get(intent.requestId) as { intent_hash: string; expires_at: number; used_at: number | null } | undefined;
    if (!stored || stored.intent_hash !== intentHash || makeIntentHash(intent) !== intentHash) throw new Error('INTENT_HASH_MISMATCH');
    if (stored.used_at !== null) throw new Error('NONCE_ALREADY_USED');
    if (stored.expires_at <= Date.now()) throw new Error('INTENT_EXPIRED');
    const policy = evaluatePolicy(intent);
    if (!policy.allowed) throw new Error(policy.code);
    return intent;
  }

  private challenge(session: string, kind: ChallengeRow['kind'], intent?: DisclosureIntent, intentHash?: string, holder?: HolderJwk) {
    const session_hash = sessionHash(session);
    const id = token();
    const nonce = randomBytes(32).toString('base64url');
    const context = { version: '1', nonce, kind, sessionHash: session_hash, intentHash: intentHash ?? '', requestId: intent?.requestId ?? '', holderHash: holder ? keyHash(holder) : '', origin: this.config.origin, rpId: this.config.rpId };
    const bytes = createHash('sha256').update(`SETU-WEBAUTHN-CHALLENGE-v1\0${canonicalize(context)!}`).digest();
    const expires_at = Math.min(Date.now() + (this.config.ttlMs ?? 120000), intent ? Date.parse(intent.expiresAt) : Number.MAX_SAFE_INTEGER);
    return { id, kind, session_hash, bytes, challenge: bytes.toString('base64url'), intent_hash: intentHash ?? null, request_id: intent?.requestId ?? null, holder_hash: holder ? keyHash(holder) : null, holder_jwk: holder ? JSON.stringify(holder) : null, expires_at };
  }

  private insertChallenge(value: ReturnType<WebAuthnService['challenge']>) {
    this.db.prepare('INSERT INTO webauthn_challenges(id,kind,session_hash,challenge,intent_hash,request_id,holder_hash,holder_jwk,origin,rp_id,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
      .run(value.id, value.kind, value.session_hash, value.challenge, value.intent_hash, value.request_id, value.holder_hash, value.holder_jwk, this.config.origin, this.config.rpId, value.expires_at);
  }

  private getChallenge(id: string, session: string, kind: ChallengeRow['kind'], intent?: DisclosureIntent, intentHash?: string): ChallengeRow {
    if (!/^[A-Za-z0-9_-]{43}$/.test(id)) throw new Error('INVALID_CHALLENGE');
    const row = this.db.prepare('SELECT * FROM webauthn_challenges WHERE id = ?').get(id) as ChallengeRow | undefined;
    if (!row || row.kind !== kind || row.session_hash !== sessionHash(session) || row.origin !== this.config.origin || row.rp_id !== this.config.rpId || row.used_at !== null) throw new Error('INVALID_CHALLENGE');
    if (row.expires_at <= Date.now()) throw new Error('CHALLENGE_EXPIRED');
    if (intent && (row.intent_hash !== intentHash || row.request_id !== intent.requestId)) throw new Error('INTENT_HASH_MISMATCH');
    return row;
  }

  private consumeChallenge(id: string) {
    const now = Date.now();
    if (!this.db.prepare('UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ? RETURNING id').get(now, id, now)) throw new Error('INVALID_CHALLENGE');
  }

  async registrationOptions(sessionId: string) {
    const challenge = this.challenge(sessionId, 'registration');
    const session = sessionHash(sessionId);
    const credentials = this.db.prepare('SELECT credential_id,transports FROM webauthn_credentials WHERE session_hash = ?').all(session) as { credential_id: string; transports: string }[];
    const options = await generateRegistrationOptions({ rpName: 'SETU synthetic sandbox', rpID: this.config.rpId, userName: `sandbox-${session.slice(0, 16)}`, userID: createHash('sha256').update(session).digest(),
      challenge: challenge.bytes, attestationType: 'none', timeout: this.config.ttlMs ?? 120000,
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      excludeCredentials: credentials.map(c => ({ id: c.credential_id, transports: JSON.parse(c.transports) })) });
    if (options.challenge !== challenge.challenge) throw new Error('CHALLENGE_ENCODING');
    this.insertChallenge(challenge);
    return { challengeId: challenge.id, options };
  }

  async finishRegistration(sessionId: string, challengeId: string, response: RegistrationResponseJSON) {
    const row = this.getChallenge(challengeId, sessionId, 'registration');
    const result = await verifyRegistrationResponse({ response, expectedChallenge: row.challenge, expectedOrigin: row.origin, expectedRPID: row.rp_id, requireUserPresence: true, requireUserVerification: true });
    if (!result.verified || !result.registrationInfo.userVerified) throw new Error('REGISTRATION_FAILED');
    this.transaction(() => {
      this.getChallenge(challengeId, sessionId, 'registration');
      this.consumeChallenge(challengeId);
      const info = result.registrationInfo!;
      this.db.prepare('INSERT INTO webauthn_credentials(credential_id,session_hash,public_key,counter,transports,metadata) VALUES(?,?,?,?,?,?)')
        .run(info.credential.id, sessionHash(sessionId), info.credential.publicKey, info.credential.counter,
          JSON.stringify(info.credential.transports ?? []), JSON.stringify({ deviceType: info.credentialDeviceType, backedUp: info.credentialBackedUp, aaguid: info.aaguid }));
    });
    return { verified: true as const };
  }

  async authenticationOptions(sessionId: string, intentInput: DisclosureIntent, intentHash: string, holderPublicJwk: Record<string, unknown>) {
    const intent = this.ensureIntent(intentInput, intentHash);
    const holder = cleanHolder(holderPublicJwk);
    const challenge = this.challenge(sessionId, 'authentication', intent, intentHash, holder);
    const credentials = this.db.prepare('SELECT credential_id,transports FROM webauthn_credentials WHERE session_hash = ?').all(sessionHash(sessionId)) as { credential_id: string; transports: string }[];
    if (!credentials.length) throw new Error('NO_REGISTERED_CREDENTIAL');
    const options = await generateAuthenticationOptions({ rpID: this.config.rpId, challenge: challenge.bytes, timeout: this.config.ttlMs ?? 120000, userVerification: 'required', allowCredentials: credentials.map(c => ({ id: c.credential_id, transports: JSON.parse(c.transports) })) });
    if (options.challenge !== challenge.challenge) throw new Error('CHALLENGE_ENCODING');
    this.transaction(() => { this.ensureIntent(intent, intentHash); this.insertChallenge(challenge); });
    return { challengeId: challenge.id, options };
  }

  private createApproval(row: ChallengeRow, intent: DisclosureIntent, intentHash: string, assurance: ApprovalReceipt['assurance']) {
    const secret = token();
    const now = Date.now();
    const expires = Math.min(row.expires_at, Date.parse(intent.expiresAt));
    this.db.prepare('INSERT INTO webauthn_approvals(token_hash,session_hash,intent_hash,request_id,holder_hash,assurance,approved_at,expires_at) VALUES(?,?,?,?,?,?,?,?)')
      .run(digest(secret), row.session_hash, intentHash, intent.requestId, row.holder_hash!, assurance, now, expires);
    const receipt: ApprovalReceipt = { version: '1', requestId: intent.requestId, intentHash, assurance, approvedAt: new Date(now).toISOString(), expiresAt: new Date(expires).toISOString() };
    return { approvalToken: secret, receipt };
  }

  async finishAuthentication(sessionId: string, challengeId: string, intentInput: DisclosureIntent, intentHash: string, response: AuthenticationResponseJSON) {
    const intent = this.ensureIntent(intentInput, intentHash);
    const row = this.getChallenge(challengeId, sessionId, 'authentication', intent, intentHash);
    const credential = this.db.prepare('SELECT * FROM webauthn_credentials WHERE credential_id = ? AND session_hash = ?').get(response.id, sessionHash(sessionId)) as CredentialRow | undefined;
    if (!credential) throw new Error('UNKNOWN_CREDENTIAL');
    const result = await verifyAuthenticationResponse({ response, expectedChallenge: row.challenge, expectedOrigin: row.origin, expectedRPID: row.rp_id, requireUserVerification: true,
      credential: { id: credential.credential_id, publicKey: credential.public_key, counter: credential.counter, transports: JSON.parse(credential.transports) } });
    if (!result.verified || !result.authenticationInfo.userVerified) throw new Error('ASSERTION_FAILED');
    return this.transaction(() => {
      this.ensureIntent(intent, intentHash);
      this.getChallenge(challengeId, sessionId, 'authentication', intent, intentHash);
      this.consumeChallenge(challengeId);
      const changed = this.db.prepare('UPDATE webauthn_credentials SET counter = ? WHERE credential_id = ? AND session_hash = ? AND counter = ? RETURNING credential_id')
        .get(result.authenticationInfo.newCounter, credential.credential_id, sessionHash(sessionId), credential.counter);
      if (!changed) throw new Error('COUNTER_CHANGED');
      return this.createApproval(row, intent, intentHash, 'WEBAUTHN_USER_VERIFIED');
    });
  }

  softwareOptions(sessionId: string, intentInput: DisclosureIntent, intentHash: string, holderPublicJwk: Record<string, unknown>, webauthnUnavailable: boolean) {
    if (webauthnUnavailable !== true) throw new Error('FALLBACK_REQUIRES_UNAVAILABLE_SIGNAL');
    const intent = this.ensureIntent(intentInput, intentHash);
    const challenge = this.challenge(sessionId, 'software', intent, intentHash, cleanHolder(holderPublicJwk));
    this.transaction(() => {
      this.ensureIntent(intent, intentHash);
      if (this.db.prepare("SELECT id FROM webauthn_challenges WHERE session_hash = ? AND ((kind = 'authentication' AND intent_hash = ?) OR (kind = 'registration' AND used_at IS NULL)) LIMIT 1").get(sessionHash(sessionId), intentHash)) throw new Error('FALLBACK_AFTER_WEBAUTHN_FORBIDDEN');
      this.insertChallenge(challenge);
    });
    return { challengeId: challenge.id, challenge: challenge.challenge };
  }

  finishSoftware(sessionId: string, challengeId: string, intentInput: DisclosureIntent, intentHash: string, signature: string) {
    const intent = this.ensureIntent(intentInput, intentHash);
    const row = this.getChallenge(challengeId, sessionId, 'software', intent, intentHash);
    if (!/^[A-Za-z0-9_-]{86}$/.test(signature) || !row.holder_jwk || !verify(null, Buffer.from(row.challenge, 'utf8'), createPublicKey({ key: JSON.parse(row.holder_jwk), format: 'jwk' }), Buffer.from(signature, 'base64url'))) throw new Error('INVALID_SOFTWARE_SIGNATURE');
    return this.transaction(() => {
      this.ensureIntent(intent, intentHash);
      this.getChallenge(challengeId, sessionId, 'software', intent, intentHash);
      if (this.db.prepare("SELECT id FROM webauthn_challenges WHERE session_hash = ? AND ((kind = 'authentication' AND intent_hash = ?) OR (kind = 'registration' AND used_at IS NULL)) LIMIT 1").get(sessionHash(sessionId), intentHash)) throw new Error('FALLBACK_AFTER_WEBAUTHN_FORBIDDEN');
      this.consumeChallenge(challengeId);
      return this.createApproval(row, intent, intentHash, 'SOFTWARE_KEY_SANDBOX');
    });
  }

  checkApproval(sessionId: string, approvalToken: string, intentInput: DisclosureIntent, intentHash: string, holderPublicJwk: Record<string, unknown>): ApprovalReceipt {
    const intent = this.ensureIntent(intentInput, intentHash);
    if (!/^[A-Za-z0-9_-]{43}$/.test(approvalToken)) throw new Error('INVALID_APPROVAL');
    const row = this.db.prepare('SELECT * FROM webauthn_approvals WHERE token_hash = ? AND session_hash = ? AND intent_hash = ? AND request_id = ? AND holder_hash = ? AND expires_at > ?')
      .get(digest(approvalToken), sessionHash(sessionId), intentHash, intent.requestId, keyHash(cleanHolder(holderPublicJwk)), Date.now()) as { assurance: ApprovalReceipt['assurance']; approved_at: number; expires_at: number } | undefined;
    if (!row) throw new Error('INVALID_APPROVAL');
    return { version: '1', requestId: intent.requestId, intentHash, assurance: row.assurance, approvedAt: new Date(row.approved_at).toISOString(), expiresAt: new Date(row.expires_at).toISOString() };
  }
}
