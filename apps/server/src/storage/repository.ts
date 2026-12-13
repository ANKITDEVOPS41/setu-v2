import { DatabaseSync } from 'node:sqlite';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import canonicalize from 'canonicalize';
import { AuditEventSchema, AuditCheckpointSchema, type AuditEvent, type AuditCheckpoint, type DisclosureIntent } from '@setu/contracts';

const ZERO_HASH = Buffer.alloc(32).toString('base64url');
const digest = (value: string) => createHash('sha256').update(value).digest('base64url');
const serialize = (value: unknown) => {
  const result = canonicalize(value);
  if (result === undefined) throw new Error('Cannot canonicalize audit data');
  return result;
};

/** Single-host sandbox store. Each operation uses actual SQLite transactional constraints. */
export class Repository {
  readonly db: DatabaseSync;
  private readonly auditPrivateKey: KeyObject;
  readonly auditPublicJwk: JsonWebKey;
  readonly auditKeyId: string;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS intents (
        request_id TEXT PRIMARY KEY, intent_hash TEXT NOT NULL, nonce_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL, used_at INTEGER, holder_hash TEXT
      );
      CREATE TABLE IF NOT EXISTS audit_events (
        sequence INTEGER PRIMARY KEY, event_json TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE,
        checkpoint_json TEXT NOT NULL
      );
    `);
    const keys = generateKeyPairSync('ed25519');
    this.auditPrivateKey = keys.privateKey;
    this.auditPublicJwk = keys.publicKey.export({ format: 'jwk' });
    this.auditKeyId = digest(serialize(this.auditPublicJwk));
  }

  close() { this.db.close(); }

  private append(event: AuditEvent['event'], requestId: string, reasonCode: string): { event: AuditEvent; checkpoint: AuditCheckpoint; publicJwk: JsonWebKey } {
    const previous = this.db.prepare('SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1').get() as { sequence: number; event_hash: string } | undefined;
    const core = { version: '1' as const, sequence: (previous?.sequence ?? 0) + 1, timestamp: new Date().toISOString(), event, requestId, reasonCode, previousHash: previous?.event_hash ?? ZERO_HASH };
    const hash = digest(`SETU-AUDIT-v1\0${serialize(core)}`);
    const item = AuditEventSchema.parse({ ...core, hash });
    const checkpointCore = { version: '1' as const, sequence: item.sequence, hash, keyId: this.auditKeyId };
    const signature = sign(null, Buffer.from(`SETU-CHECKPOINT-v1\0${serialize(checkpointCore)}`), this.auditPrivateKey).toString('base64url');
    const checkpoint = AuditCheckpointSchema.parse({ ...checkpointCore, signature });
    this.db.prepare('INSERT INTO audit_events(sequence,event_json,event_hash,checkpoint_json) VALUES(?,?,?,?)')
      .run(item.sequence, JSON.stringify(item), hash, JSON.stringify({ checkpoint, publicJwk: this.auditPublicJwk }));
    return { event: item, checkpoint, publicJwk: this.auditPublicJwk };
  }

  private transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); this.db.exec('COMMIT'); return result; }
    catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  createIntent(intent: DisclosureIntent, intentHash: string) {
    return this.transaction(() => {
      this.db.prepare('INSERT INTO intents(request_id,intent_hash,nonce_hash,expires_at) VALUES(?,?,?,?)')
        .run(intent.requestId, intentHash, digest(intent.nonce), Date.parse(intent.expiresAt));
      return this.append('INTENT_CREATED', intent.requestId, 'ALLOWED');
    });
  }

  getIntent(requestId: string) {
    return this.db.prepare('SELECT intent_hash,nonce_hash,expires_at,used_at,holder_hash FROM intents WHERE request_id = ?').get(requestId) as
      { intent_hash: string; nonce_hash: string; expires_at: number; used_at: number | null; holder_hash: string | null } | undefined;
  }

  bindHolder(requestId: string, holderHash: string, now = Date.now()): boolean {
    return !!this.db.prepare('UPDATE intents SET holder_hash = ? WHERE request_id = ? AND used_at IS NULL AND expires_at > ? AND (holder_hash IS NULL OR holder_hash = ?) RETURNING request_id')
      .get(holderHash, requestId, now, holderHash);
  }

  recordDenial(requestId: string, reasonCode: string) {
    return this.transaction(() => this.append('POLICY_DENIED', requestId, reasonCode));
  }

  recordRejection(requestId: string, reasonCode: string) {
    return this.transaction(() => this.append('PRESENTATION_REJECTED', requestId, reasonCode));
  }

  consume(intent: DisclosureIntent, intentHash: string, now = Date.now()): { ok: boolean; code: string; audit?: ReturnType<Repository['append']> } {
    return this.transaction(() => {
      const row = this.getIntent(intent.requestId);
      if (!row || row.intent_hash !== intentHash || row.nonce_hash !== digest(intent.nonce)) return { ok: false, code: 'INTENT_HASH_MISMATCH' };
      const updated = this.db.prepare('UPDATE intents SET used_at = ? WHERE request_id = ? AND nonce_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING request_id')
        .get(now, intent.requestId, digest(intent.nonce), now);
      if (!updated) return { ok: false, code: row.used_at !== null ? 'NONCE_ALREADY_USED' : 'INTENT_EXPIRED' };
      return { ok: true, code: 'VERIFIED', audit: this.append('PRESENTATION_ACCEPTED', intent.requestId, 'VERIFIED') };
    });
  }

  listAudit() {
    return (this.db.prepare('SELECT event_json,checkpoint_json FROM audit_events ORDER BY sequence').all() as { event_json: string; checkpoint_json: string }[])
      .map(row => ({ event: JSON.parse(row.event_json), ...JSON.parse(row.checkpoint_json) }));
  }
}
