import { useState } from 'react';
import { makeOfflineResponse, verifyOfflineChallenge, type OfflineChallenge, type RegistrySnapshot } from './protocol';
import { decodeQrFile, renderQr } from './qr';
import { catalogs, formatConsent, speechLanguage, type Language } from '../i18n';

const REGISTRY_KEY = 'setu-offline-registry-snapshot-v1';

export function OfflineWallet({ credential, holderKey, language }: { credential: string | null; holderKey: CryptoKey | null; language: Language }) {
  const [registryText, setRegistryText] = useState(() => localStorage.getItem(REGISTRY_KEY) ?? '');
  const [challengeText, setChallengeText] = useState('');
  const [challenge, setChallenge] = useState<OfflineChallenge | null>(null);
  const [qr, setQr] = useState('');
  const [response, setResponse] = useState('');
  const [error, setError] = useState('');
  const catalog = catalogs[language];
  const consent = challenge && formatConsent(language, { requester: challenge.verifierId, purpose: challenge.purpose, shared: challenge.claims, hidden: ['age_over_18', 'full_name', 'address', 'dob'] });

  function readConsent() {
    if (!consent || !('speechSynthesis' in window)) { setError(catalog.voiceUnavailable); return; }
    const voice = speechSynthesis.getVoices().find(value => value.lang.toLowerCase().startsWith(speechLanguage[language].split('-')[0]));
    if (!voice) { setError(catalog.voiceUnavailable); return; }
    const utterance = new SpeechSynthesisUtterance(consent.speech);
    utterance.lang = speechLanguage[language]; utterance.voice = voice;
    utterance.onerror = () => setError(catalog.voiceError);
    speechSynthesis.cancel(); speechSynthesis.speak(utterance);
  }

  async function validate() {
    setError(''); setQr(''); setResponse(''); setChallenge(null);
    try {
      if (registryText.length > 20000) throw new Error('INVALID_TRUST_SNAPSHOT');
      const snapshot = JSON.parse(registryText) as RegistrySnapshot;
      const checked = await verifyOfflineChallenge(challengeText, snapshot);
      // Public trust metadata only, provisioned explicitly by this user; never derive it from the scanned QR.
      localStorage.setItem(REGISTRY_KEY, registryText);
      setChallenge(checked);
    } catch (e) { setError(e instanceof Error ? e.message : 'INVALID_CHALLENGE'); }
  }
  async function approve() {
    if (!challenge || !credential || !holderKey) return;
    setError('');
    try {
      const result = await makeOfflineResponse(credential, holderKey, challenge);
      setQr(await renderQr(result)); setResponse(result);
    } catch (e) { setError(e instanceof Error ? e.message : 'CANNOT_CREATE_RESPONSE'); }
  }
  return <section aria-labelledby="offline-wallet-heading" className="request-panel">
    <h2 id="offline-wallet-heading">Offline QR wallet</h2>
    <p>First obtain a synthetic credential while online. The holder key must remain available in this wallet. QR contents can be seen by nearby scanners.</p>
    <p>Provision the verifier's trusted registry snapshot through a separate trusted channel. Never trust a key included in a QR itself. Cached snapshots expire after one hour.</p>
    <label>Trusted verifier registry snapshot <textarea rows={4} value={registryText} onChange={e => { setRegistryText(e.target.value); setChallenge(null); }} /></label>
    <label>Verifier challenge payload <textarea rows={4} value={challengeText} onChange={e => { setChallengeText(e.target.value); setChallenge(null); }} /></label>
    <label>Or decode a challenge QR image <input type="file" accept="image/*" capture="environment" onChange={e => { const file = e.target.files?.[0]; if (file) void decodeQrFile(file).then(value => { setChallengeText(value); setChallenge(null); }).catch(err => setError(err.message)); }} /></label>
    <button type="button" onClick={() => void validate()}>Verify signed challenge</button>
    {challenge && consent && <div><p>{catalog.requester}: <strong>{consent.requester}</strong>; {catalog.purpose}: <strong>{consent.purpose}</strong>; {catalog.shared}: <strong>{consent.shared}</strong>; {catalog.hidden}: <strong>{consent.hidden}</strong>. Expires: {new Date(challenge.expiresAt * 1000).toLocaleTimeString()}.</p>
      <button type="button" onClick={readConsent}>{catalog.readAloud}</button>
      <p>Other credential claims stay hidden. This offline button is a separate manual approval; it is not a passkey or biometric verification.</p>
      <button type="button" disabled={!credential || !holderKey} onClick={() => void approve()}>Approve offline disclosure</button>
      {(!credential || !holderKey) && <p>Obtain and retain a synthetic credential first.</p>}</div>}
    {qr && <div><img src={qr} alt="Offline synthetic presentation QR" width={300} height={300} /><label>Or copy the response payload <textarea readOnly rows={4} value={response} /></label></div>}
    {error && <p role="alert">Offline wallet: {error}</p>}
  </section>;
}
