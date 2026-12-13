import { describe, expect, it } from 'vitest';
import { fork, type ChildProcess } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Repository } from '../src/storage/repository.js';
import { makeIntentHash } from '../src/policy/canonical-intent.js';
import type { DisclosureIntent } from '@setu/contracts';

function nextMessage(child: ChildProcess): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('message', message => resolve(message as Record<string, unknown>));
    child.once('exit', code => { if (code) reject(new Error(`worker exited ${code}`)); });
  });
}

describe('SQLite atomic nonce consumption', () => {
  it('allows exactly one of eight simultaneously released processes to consume the same nonce', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'setu-replay-'));
    const path = join(directory, 'test.sqlite');
    const children: ChildProcess[] = [];
    const now = Date.now();
    const intent: DisclosureIntent = { version: '1', requestId: randomUUID(), holderId: randomUUID(), verifierId: 'insurer-demo', purpose: 'insurance_discovery', claims: ['age_over_18', 'state'], scenarioId: 'bfsi-insurance', audience: 'https://insurer.demo.setu.local', issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 60000).toISOString(), nonce: randomBytes(32).toString('base64url') };
    const intentHash = makeIntentHash(intent);
    try {
      const seed = new Repository(path);
      seed.createIntent(intent, intentHash);
      seed.close();
      const worker = fileURLToPath(new URL('./replay-worker.ts', import.meta.url));
      for (let i = 0; i < 8; i++) {
        children.push(fork(worker, [], { execArgv: ['--import', 'tsx'], env: { ...process.env, REPLAY_DB: path }, stdio: ['ignore', 'ignore', 'pipe', 'ipc'] }));
      }
      await Promise.all(children.map(nextMessage));
      const outputs = children.map(nextMessage);
      for (const child of children) child.send({ intent, intentHash });
      const results = await Promise.all(outputs);
      expect(results.filter(result => result.ok === true)).toHaveLength(1);
      expect(results.filter(result => result.code === 'NONCE_ALREADY_USED')).toHaveLength(7);
      const verify = new Repository(path);
      expect(verify.listAudit().filter(item => item.event.event === 'PRESENTATION_ACCEPTED')).toHaveLength(1);
      verify.close();
    } finally {
      for (const child of children) if (!child.killed && child.exitCode === null) child.kill();
      rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }, 30000);
});
