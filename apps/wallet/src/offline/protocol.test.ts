import { describe, expect, it } from 'vitest';
import QRCode from 'qrcode';
import jsQR from 'jsqr';
import { SyntheticSDJWTAdapter } from '../../../server/src/identity/synthetic-sdjwt';
import { makeHolderKey } from '../presentation';
import { createVerifierDevice, makeOfflineChallenge, makeOfflineResponse, verifyOfflineChallenge, verifyOfflineResponse, type ReplayStore } from './protocol';

async function fixture() {
  const device = await createVerifierDevice();
  const challengeText = await makeOfflineChallenge(device.privateKey, device.snapshot);
  const challenge = await verifyOfflineChallenge(challengeText, device.snapshot);
  const holder = await makeHolderKey();
  const issuer = new SyntheticSDJWTAdapter();
  const { credential } = await issuer.issue({ holderPublicJwk: holder.publicJwk });
  const issued = await issuer.getIssuerKeys();
  const snapshot = { version: 1 as const, cachedAt: new Date().toISOString(), validUntil: issued.validUntil, jwks: issued.jwks };
  const response = await makeOfflineResponse(credential, holder.privateKey, challenge);
  const consumed = new Set<string>();
  const replay: ReplayStore = { async consume(key) { if (consumed.has(key)) return false; consumed.add(key); return true; } };
  return { device, challengeText, challenge, snapshot, response, replay };
}

describe('offline signed QR challenge and selective disclosure', () => {
  it('validates a holder-bound presentation and reports revocation as deferred, then rejects local replay', async () => {
    const f = await fixture();
    await expect(verifyOfflineResponse(f.response, { ...f.challenge, verifierId: 'wrong-verifier' }, f.snapshot, f.replay)).rejects.toThrow('INVALID_CHALLENGE');
    expect(await verifyOfflineResponse(f.response, f.challenge, f.snapshot, f.replay)).toMatchObject({ signature: 'Cryptographic Signature Valid', revocation: 'Live Revocation Status Deferred (Offline)', disclosedClaims: ['state', 'verified_resident_status'] });
    await expect(verifyOfflineResponse(f.response, f.challenge, f.snapshot, f.replay)).rejects.toThrow('NONCE_ALREADY_USED');
  });

  it('rejects untrusted or stale verifier keys, altered challenges and expiration', async () => {
    const f = await fixture();
    await expect(verifyOfflineChallenge(f.challengeText, { ...f.device.snapshot, verifiers: [] })).rejects.toThrow('UNTRUSTED_VERIFIER');
    await expect(verifyOfflineChallenge(f.challengeText, { ...f.device.snapshot, cachedAt: new Date(Date.now() - 2 * 3600000).toISOString() })).rejects.toThrow('STALE_TRUST_SNAPSHOT');
    const pieces = f.challengeText.split('.'); pieces[2] = `${pieces[2][0] === 'A' ? 'B' : 'A'}${pieces[2].slice(1)}`;
    await expect(verifyOfflineChallenge(pieces.join('.'), f.device.snapshot)).rejects.toThrow();
    await expect(verifyOfflineChallenge(f.challengeText, f.device.snapshot, Date.now() + 121000)).rejects.toThrow();
  });

  it('rejects wrong verifier audience, nonce, and expired pending challenge', async () => {
    const f = await fixture();
    await expect(verifyOfflineResponse(f.response, { ...f.challenge, audience: 'https://wrong.example' }, f.snapshot, f.replay)).rejects.toThrow();
    await expect(verifyOfflineResponse(f.response, { ...f.challenge, nonce: 'A'.repeat(43) }, f.snapshot, f.replay)).rejects.toThrow();
    await expect(verifyOfflineResponse(f.response, { ...f.challenge, expiresAt: Math.floor(Date.now() / 1000) - 1 }, f.snapshot, f.replay)).rejects.toThrow('INVALID_CHALLENGE');
  });

  it('rejects unknown or stale issuer keys, modified disclosures and oversized payloads', async () => {
    const f = await fixture();
    await expect(verifyOfflineResponse(f.response, f.challenge, { ...f.snapshot, jwks: { keys: [] } }, f.replay)).rejects.toThrow('UNTRUSTED_ISSUER');
    await expect(verifyOfflineResponse(f.response, f.challenge, { ...f.snapshot, cachedAt: new Date(Date.now() - 2 * 3600000).toISOString() }, f.replay)).rejects.toThrow('STALE_TRUST_SNAPSHOT');
    const pieces = f.response.split('~'); pieces[1] = `${pieces[1][0] === 'A' ? 'B' : 'A'}${pieces[1].slice(1)}`;
    await expect(verifyOfflineResponse(pieces.join('~'), f.challenge, f.snapshot, f.replay)).rejects.toThrow();
    await expect(verifyOfflineResponse('A'.repeat(3000), f.challenge, f.snapshot, f.replay)).rejects.toThrow('INVALID_QR_PAYLOAD');
  });

  it('encodes and decodes both signed challenge and presentation with pure-JS QR libraries', async () => {
    const f = await fixture();
    for (const input of [f.challengeText, f.response]) {
    const qr = QRCode.create(input, { errorCorrectionLevel: 'L' });
    const scale = 4, margin = 4, size = (qr.modules.size + margin * 2) * scale;
    const pixels = new Uint8ClampedArray(size * size * 4).fill(255);
    for (let y = 0; y < qr.modules.size; y++) for (let x = 0; x < qr.modules.size; x++) {
      if (!qr.modules.get(y, x)) continue;
      for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
        const offset = (((y + margin) * scale + dy) * size + (x + margin) * scale + dx) * 4;
        pixels[offset] = pixels[offset + 1] = pixels[offset + 2] = 0;
      }
    }
    expect(jsQR(pixels, size, size)?.data).toBe(input);
    }
  });
});
