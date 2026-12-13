import { describe, expect, it } from 'vitest';
import { decodeJwt } from 'jose';
import { SyntheticSDJWTAdapter } from '../../server/src/identity/synthetic-sdjwt';
import { makeHolderKey, makePresentation, type WalletIntent } from './presentation';

describe('browser holder presentation', () => {
  it('creates a selected, key-bound presentation accepted by the synthetic verifier', async () => {
    const now = Date.now();
    const intent = {
      version: '1', requestId: 'req-browser', holderId: 'browser-holder', verifierId: 'insurer-demo',
      scenarioId: 'bfsi-insurance', purpose: 'insurance_discovery', claims: ['age_over_18', 'state'],
      audience: 'https://insurer.demo.setu.local', nonce: 'MDEyMzQ1Njc4OWFiY2RlZg',
      issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 60000).toISOString(),
    } as const;
    const adapter = new SyntheticSDJWTAdapter();
    const holder = await makeHolderKey();
    expect(holder.privateKey.extractable).toBe(false);
    expect(holder.publicJwk).not.toHaveProperty('d');
    const { credential } = await adapter.issue({ holderPublicJwk: holder.publicJwk });
    const presentation = await makePresentation(credential, intent as unknown as WalletIntent, holder.privateKey);
    expect(presentation.split('~')).toHaveLength(4);
    expect(decodeJwt(presentation.split('~').at(-1)!).aud).toBe(intent.audience);
    const result = await adapter.verifyPresentation({ presentation, intent: { ...intent, claims: [...intent.claims] } });
    expect(result).toMatchObject({ status: 'VALID', disclosedClaims: ['age_over_18', 'state'] });
  });
});
