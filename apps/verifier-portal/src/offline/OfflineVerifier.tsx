import { useState } from 'react';
import { createVerifierDevice, indexedDbReplayStore, makeOfflineChallenge, verifyOfflineChallenge, verifyOfflineResponse, type IssuerSnapshot, type OfflineChallenge, type RegistrySnapshot } from '../../../wallet/src/offline/protocol';
import { decodeQrFile, renderQr } from '../../../wallet/src/offline/qr';
import type { JWK } from 'jose';

const ISSUER_KEY = 'setu-offline-issuer-snapshot-v1';

export function OfflineVerifier({ currentIssuer }: { currentIssuer: { jwks: { keys: JWK[] }; validUntil?: string } | null }) {
  const [device, setDevice] = useState<{ privateKey: CryptoKey; snapshot: RegistrySnapshot } | null>(null);
  const [issuer, setIssuer] = useState<IssuerSnapshot | null>(() => {
    try { const value = localStorage.getItem(ISSUER_KEY); return value ? JSON.parse(value) : null; } catch { return null; }
  });
  const [challenge, setChallenge] = useState<OfflineChallenge | null>(null);
  const [challengeText, setChallengeText] = useState('');
  const [challengeQr, setChallengeQr] = useState('');
  const [response, setResponse] = useState('');
  const [status, setStatus] = useState<{ signature: string; revocation: string; cachedAt: string; disclosedClaims: string[] } | null>(null);
  const [error, setError] = useState('');

  async function setup() {
    setError(''); setChallenge(null); setChallengeQr(''); setStatus(null);
    try { setDevice(await createVerifierDevice()); }
    catch (e) { setError(e instanceof Error ? e.message : 'DEVICE_KEY_UNAVAILABLE'); }
  }
  function pinIssuer() {
    if (!currentIssuer?.validUntil || !currentIssuer.jwks?.keys?.length) { setError('ISSUER_KEY_UNAVAILABLE'); return; }
    const snapshot: IssuerSnapshot = { version: 1, cachedAt: new Date().toISOString(), validUntil: currentIssuer.validUntil, jwks: currentIssuer.jwks };
    localStorage.setItem(ISSUER_KEY, JSON.stringify(snapshot)); setIssuer(snapshot); setError('');
  }
  async function makeChallenge() {
    if (!device) return;
    try {
      setError(''); setStatus(null);
      const token = await makeOfflineChallenge(device.privateKey, device.snapshot);
      const checked = await verifyOfflineChallenge(token, device.snapshot);
      setChallenge(checked); setChallengeText(token); setChallengeQr(await renderQr(token));
    } catch (e) { setError(e instanceof Error ? e.message : 'CHALLENGE_FAILED'); }
  }
  async function verify() {
    if (!issuer || !challenge) return;
    setError(''); setStatus(null);
    try { setStatus(await verifyOfflineResponse(response, challenge, issuer, indexedDbReplayStore())); }
    catch (e) { setError(e instanceof Error ? e.message : 'OFFLINE_VERIFICATION_FAILED'); }
  }

  return <section aria-labelledby="offline-verifier-heading" className="info-card">
    <h2 id="offline-verifier-heading">Offline verifier QR</h2>
    <p>Before disconnecting, create a verifier device and separately provision its registry snapshot to the wallet; pin the synthetic issuer keys from a trusted connection. A scanned QR never supplies its own trust anchor.</p>
    <button type="button" onClick={() => void setup()}>Create temporary verifier device</button>{' '}
    <button type="button" onClick={pinIssuer} disabled={!currentIssuer}>Pin current synthetic issuer keys</button>
    {issuer && <p>Issuer keys cached: {issuer.cachedAt}; valid until: {issuer.validUntil}.</p>}
    {device && <><label>Share this verifier registry snapshot through a separate trusted channel <textarea rows={4} readOnly value={JSON.stringify(device.snapshot)} /></label><p>The verifier device key is temporary; a reload requires re-provisioning.</p><button type="button" onClick={() => void makeChallenge()}>Generate two-minute challenge</button></>}
    {challengeQr && <><img src={challengeQr} alt="Signed verifier challenge QR" width={300} height={300} /><label>Or copy the signed challenge <textarea readOnly rows={4} value={challengeText} /></label><p>Challenge expires: {new Date(challenge!.expiresAt * 1000).toLocaleTimeString()}.</p></>}
    <label>Paste the wallet presentation <textarea rows={4} value={response} onChange={e => { setResponse(e.target.value); setStatus(null); }} /></label>
    <label>Or decode a presentation QR image <input type="file" accept="image/*" capture="environment" onChange={e => { const file = e.target.files?.[0]; if (file) void decodeQrFile(file).then(value => { setResponse(value); setStatus(null); }).catch(err => setError(err.message)); }} /></label>
    <button type="button" disabled={!issuer || !challenge} onClick={() => void verify()}>Verify offline</button>
    {status && <div role="status"><p><strong>{status.signature}</strong></p><p><strong>{status.revocation}</strong></p><p>Issuer key cached at {status.cachedAt}; disclosed claims: {status.disclosedClaims.join(', ')}.</p></div>}
    <p>Local challenge consumption is recorded only on this device. Disconnected devices cannot enforce global single-use or check live revocation. The verifier's clock and cached key freshness are trust assumptions.</p>
    {error && <p role="alert">Offline verifier: {error}</p>}
  </section>;
}
