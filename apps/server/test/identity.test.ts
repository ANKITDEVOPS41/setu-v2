import { createHash, generateKeyPairSync } from 'node:crypto';
import { importJWK, SignJWT, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';
import type { DisclosureIntent } from '@setu/contracts';
import { OpenID4VPAdapter, SyntheticSDJWTAdapter, UIDAIAadhaarVCAdapter } from '../src/identity/index.js';

function holderKeys() {
  const pair = generateKeyPairSync('ed25519');
  return { publicJwk: pair.publicKey.export({ format: 'jwk' }), privateJwk: pair.privateKey.export({ format: 'jwk' }) };
}

function intent(claims: DisclosureIntent['claims'] = ['age_over_18', 'state']): DisclosureIntent {
  return {
    version: '1', requestId: 'request-one', holderId: 'holder-one', verifierId: 'insurer-demo',
    purpose: 'insurance_discovery', claims, scenarioId: 'bfsi-insurance', audience: 'https://insurer.example',
    issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(),
    nonce: 'O2c4ZOWid7Px0xYzPMjR63qjlfdA',
  };
}

async function setup(claims?: DisclosureIntent['claims']) {
  const adapter = new SyntheticSDJWTAdapter();
  const holder = holderKeys();
  const request = intent(claims);
  const { credential } = await adapter.issue({ holderPublicJwk: holder.publicJwk });
  const { presentation } = await adapter.createPresentation({ credential, holderPrivateJwk: holder.privateJwk, intent: request });
  return { adapter, holder, request, credential, presentation };
}

describe('synthetic SD-JWT and holder binding', () => {
  it('issues and verifies financial and rental selective disclosures', async () => {
    for (const names of [['age_over_18', 'state'], ['state', 'verified_resident_status']] as DisclosureIntent['claims'][]) {
      const { adapter, request, presentation } = await setup(names);
      const result = await adapter.verifyPresentation({ presentation, intent: request });
      expect(result).toEqual({ status: 'VALID', reasonCodes: [], disclosedClaims: names });
      const decodedDisclosures = presentation.split('~').slice(1, -1).map((d) => JSON.parse(Buffer.from(d, 'base64url').toString('utf8'))[1]);
      expect(decodedDisclosures.sort()).toEqual(names);
    }
  });

  it('rejects a credential from another untrusted issuer', async () => {
    const { request, presentation } = await setup();
    const otherIssuer = new SyntheticSDJWTAdapter();
    expect((await otherIssuer.verifyPresentation({ presentation, intent: request })).status).toBe('INVALID');
  });

  it('rejects a forged issuer signature', async () => {
    const { adapter, request, presentation } = await setup();
    const parts = presentation.split('~');
    const jwt = parts[0].split('.');
    jwt[2] = `${jwt[2][0] === 'A' ? 'B' : 'A'}${jwt[2].slice(1)}`;
    parts[0] = jwt.join('.');
    expect(await adapter.verifyPresentation({ presentation: parts.join('~'), intent: request })).toMatchObject({ status: 'INVALID', reasonCodes: ['INVALID_DISCLOSURE'] });
  });

  it('rejects a modified disclosure even when the holder recomputes and signs sd_hash', async () => {
    const { adapter, holder, request, presentation } = await setup();
    const parts = presentation.split('~');
    const disclosure = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    disclosure[2] = 'tampered';
    parts[1] = Buffer.from(JSON.stringify(disclosure)).toString('base64url');
    const unsigned = `${parts.slice(0, -1).join('~')}~`;
    const sd_hash = createHash('sha256').update(unsigned).digest('base64url');
    parts[parts.length - 1] = await new SignJWT({ iat: Math.floor(Date.now() / 1000), aud: request.audience, nonce: request.nonce, sd_hash })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'kb+jwt' }).sign(await importJWK(holder.privateJwk as JWK, 'EdDSA'));
    expect(await adapter.verifyPresentation({ presentation: parts.join('~'), intent: request })).toMatchObject({ status: 'INVALID', reasonCodes: ['INVALID_DISCLOSURE'] });
  });

  it('rejects wrong audience, wrong nonce, missing binding and expanded claim requests', async () => {
    const { adapter, request, presentation } = await setup();
    const inputs = [
      { presentation, intent: { ...request, audience: 'https://other.example' } },
      { presentation, intent: { ...request, nonce: 'a-different-valid-nonce-value' } },
      { presentation: `${presentation.split('~').slice(0, -1).join('~')}~`, intent: request },
      { presentation, intent: { ...request, claims: ['age_over_18', 'full_name', 'state'] as DisclosureIntent['claims'] } },
    ];
    for (const input of inputs) expect((await adapter.verifyPresentation(input)).status).toBe('INVALID');
  });

  it('rejects wrong binding typ, old iat, altered sd_hash and a different holder key', async () => {
    const { adapter, holder, request, presentation } = await setup();
    const parts = presentation.split('~');
    const unsigned = `${parts.slice(0, -1).join('~')}~`;
    const sd_hash = createHash('sha256').update(unsigned).digest('base64url');
    const variants = [
      { typ: 'JWT', iat: Math.floor(Date.now() / 1000), hash: sd_hash, key: holder.privateJwk },
      { typ: 'kb+jwt', iat: Math.floor(Date.now() / 1000) - 301, hash: sd_hash, key: holder.privateJwk },
      { typ: 'kb+jwt', iat: Math.floor(Date.now() / 1000), hash: 'not-the-digest', key: holder.privateJwk },
      { typ: 'kb+jwt', iat: Math.floor(Date.now() / 1000), hash: sd_hash, key: holderKeys().privateJwk },
    ];
    for (const variant of variants) {
      const binding = await new SignJWT({ iat: variant.iat, aud: request.audience, nonce: request.nonce, sd_hash: variant.hash })
        .setProtectedHeader({ alg: 'EdDSA', typ: variant.typ }).sign(await importJWK(variant.key as JWK, 'EdDSA'));
      expect((await adapter.verifyPresentation({ presentation: unsigned + binding, intent: request })).status).toBe('INVALID');
    }
  });

  it('refuses private holder material in the issuer request', async () => {
    const adapter = new SyntheticSDJWTAdapter();
    await expect(adapter.issue({ holderPublicJwk: holderKeys().privateJwk })).rejects.toThrow('Invalid Ed25519 public JWK');
  });

  it('fails closed for disabled UIDAI and OpenID4VP adapters', async () => {
    for (const adapter of [new UIDAIAadhaarVCAdapter(), new OpenID4VPAdapter()]) {
      expect(adapter.availability).toBe('disabled');
      expect(await adapter.getCapabilities()).toEqual({ issue: false, present: false, verify: false, offline: false });
      await expect(adapter.issue()).rejects.toThrow('NOT_IMPLEMENTED');
      await expect(adapter.createPresentation()).rejects.toThrow('NOT_IMPLEMENTED');
      await expect(adapter.verifyPresentation()).rejects.toThrow('NOT_IMPLEMENTED');
      await expect(adapter.getIssuerKeys()).rejects.toThrow('NOT_IMPLEMENTED');
    }
  });
});
