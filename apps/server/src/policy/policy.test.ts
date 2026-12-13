import { describe, expect, it } from 'vitest';
import { IntentSchema, PrivacyMinimizationMetricsSchema, type DisclosureIntent } from '@setu/contracts';
import { makeIntentHash } from './canonical-intent.js';
import { computeMinimization, evaluatePolicy } from './evaluate.js';

const intent: DisclosureIntent = {
  version: '1', requestId: 'req-1', holderId: 'holder-1', verifierId: 'insurer-demo',
  purpose: 'insurance_discovery', claims: ['age_over_18', 'state'], scenarioId: 'bfsi-insurance',
  audience: 'https://insurer.demo.setu.local', issuedAt: '2026-01-01T00:00:00.000Z',
  expiresAt: '2026-01-01T00:05:00.000Z', nonce: '1234567890123456789012',
};
const now = Date.parse('2026-01-01T00:01:00.000Z');

describe('intent and policy boundaries', () => {
  it('allows the registered financial request', () => {
    expect(evaluatePolicy(intent, now)).toEqual({ allowed: true, code: 'ALLOWED' });
  });

  it('blocks a broker attempting to collect out-of-scope claims', () => {
    expect(evaluatePolicy({ ...intent, verifierId: 'broker-demo', audience: 'https://broker.demo.setu.local', claims: ['address', 'dob', 'full_name'] }, now)).toEqual({ allowed: false, code: 'CLAIM_OUT_OF_SCOPE' });
  });

  it('blocks an unregistered verifier and expires old intents', () => {
    expect(evaluatePolicy({ ...intent, verifierId: 'not-trusted' }, now).code).toBe('VERIFIER_NOT_TRUSTED');
    expect(evaluatePolicy(intent, Date.parse(intent.expiresAt)).code).toBe('INTENT_EXPIRED');
  });

  it('requires sorted unique known claims and rejects unknown input fields', () => {
    expect(IntentSchema.safeParse({ ...intent, claims: ['state', 'age_over_18'] }).success).toBe(false);
    expect(IntentSchema.safeParse({ ...intent, claims: ['state', 'state'] }).success).toBe(false);
    expect(IntentSchema.safeParse({ ...intent, claims: ['phone'] }).success).toBe(false);
    expect(IntentSchema.safeParse({ ...intent, surprise: true }).success).toBe(false);
  });

  it('hashes the whole canonical intent and does not depend on object property order', () => {
    const reordered = Object.fromEntries(Object.entries(intent).reverse()) as DisclosureIntent;
    expect(makeIntentHash(reordered)).toBe(makeIntentHash(intent));
    expect(makeIntentHash({ ...intent, requestId: 'req-2' })).not.toBe(makeIntentHash(intent));
  });

  it('derives minimization only from the explicitly stated illustrative baseline', () => {
    const metric = computeMinimization(['age_over_18', 'state']);
    expect(metric.withheldCount).toBe(4);
    expect(metric.withheldPercent).toBeCloseTo(66.6667);
    expect(PrivacyMinimizationMetricsSchema.safeParse({ ...metric, withheldCount: 6 }).success).toBe(false);
    expect(() => computeMinimization(['state', 'state'])).toThrow();
  });
});
