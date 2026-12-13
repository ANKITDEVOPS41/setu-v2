import { useEffect, useState } from 'react';
import { startAuthentication, startRegistration, browserSupportsWebAuthn } from '@simplewebauthn/browser';
import { base64url } from 'jose';
import { makeHolderKey, makePresentation, type WalletIntent } from './presentation';
import { catalogs, formatConsent, speechLanguage, type Language } from './i18n';
import { createEncryptedVault, unlockEncryptedVault, saveEncryptedVault, loadEncryptedVault, MemoryVault } from './vault';
import { OfflineWallet } from './offline/OfflineWallet';

type Scenario = { id: string; title: string; purpose: string; requiredClaims: string[]; trustedVerifierIds: string[]; description?: string };
type Verifier = { id: string; name?: string; displayName?: string; audience?: string };
type RequestResult = { ok: boolean; code: string; intent?: WalletIntent; intentHash?: string };
type VerificationResult = { ok: boolean; code: string; receipt?: { assurance: string }; disclosedClaims?: string[] | Record<string, unknown>; minimization?: { withheldCount: number; withheldPercent: number; baselineClaimSet: string[]; baselineDescription: string }; audit?: { event?: { sequence?: number; hash?: string } } };
type RegistrationOptions = Parameters<typeof startRegistration>[0]['optionsJSON'];
type AuthenticationOptions = Parameters<typeof startAuthentication>[0]['optionsJSON'];
type Approval = { ok: boolean; code?: string; approvalToken?: string; receipt?: { assurance?: string } };

const label = (text: string) => text.replaceAll('_', ' ');
const port = () => `${window.location.protocol}//${window.location.hostname}:5174`;

async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => null);
  if (!payload || typeof payload !== 'object') throw new Error(`Server returned ${response.status}`);
  return payload as T;
}

export default function App() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [verifiers, setVerifiers] = useState<Verifier[]>([]);
  const [scenarioId, setScenarioId] = useState('');
  const [pending, setPending] = useState<RequestResult | null>(null);
  const [attempt, setAttempt] = useState<{ verifierId: string; purpose: string; claims: string[] } | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [language, setLanguage] = useState<Language>('en');
  const [passkeyReady, setPasskeyReady] = useState(() => localStorage.getItem('setu-sandbox-passkey') === 'registered');
  const [vaultMode, setVaultMode] = useState<'memory' | 'encrypted'>('memory');
  const [passphrase, setPassphrase] = useState('');
  const [savedCredential, setSavedCredential] = useState<string | null>(null);
  const [savedHolder, setSavedHolder] = useState<CryptoKey | null>(null);
  const [sessionId] = useState(() => {
    const existing = localStorage.getItem('setu-sandbox-session');
    if (existing) return existing;
    const value = crypto.randomUUID();
    localStorage.setItem('setu-sandbox-session', value);
    return value;
  });
  const [memoryVault] = useState(() => new MemoryVault());
  const c = catalogs[language];
  const scenario = scenarios.find((item) => item.id === scenarioId);

  async function registerPasskey() {
    setBusy(true); setNotice('');
    try {
      if (!browserSupportsWebAuthn()) throw new Error('WebAuthn is unavailable on this browser or origin.');
      const options = await api<{ ok: boolean; challengeId: string; options: RegistrationOptions; code?: string }>('/api/webauthn/register/options', { sessionId });
      if (!options.ok) throw new Error(options.code || 'Registration options unavailable');
      const response = await startRegistration({ optionsJSON: options.options });
      const verified = await api<{ ok: boolean; code?: string }>('/api/webauthn/register/verify', { sessionId, challengeId: options.challengeId, response });
      if (!verified.ok) throw new Error(verified.code || 'Passkey registration failed');
      localStorage.setItem('setu-sandbox-passkey', 'registered'); setPasskeyReady(true); setNotice('Passkey registered for this local sandbox.');
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Passkey registration failed.'); }
    finally { setBusy(false); }
  }

  function readConsent(text: string) {
    if (!('speechSynthesis' in window)) { setNotice(c.voiceUnavailable); return; }
    const voice = speechSynthesis.getVoices().find(v => v.lang.toLowerCase().startsWith(speechLanguage[language].split('-')[0]));
    if (!voice) { setNotice(c.voiceUnavailable); return; }
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = speechLanguage[language]; utterance.voice = voice;
    utterance.onerror = () => setNotice(c.voiceError);
    speechSynthesis.cancel(); speechSynthesis.speak(utterance);
  }

  useEffect(() => {
    Promise.all([api<{ scenarios: Scenario[] }>('/api/scenarios'), api<{ verifiers: Verifier[] }>('/api/verifiers')])
      .then(([s, v]) => { setScenarios(s.scenarios); setVerifiers(v.verifiers); setScenarioId(s.scenarios[0]?.id ?? ''); })
      .catch(() => setNotice('Cannot reach the local SETU server. Start it and refresh this page.'));
  }, []);

  async function request(broker = false) {
    if (!scenario) return;
    setAttempt({ verifierId: broker ? 'broker-demo' : scenario.trustedVerifierIds[0], purpose: scenario.purpose, claims: broker ? ['full_name', 'address', 'dob'] : scenario.requiredClaims });
    setBusy(true); setResult(null); setPending(null); setNotice('');
    try {
      const data = await api<RequestResult>('/api/demo/request', {
        scenarioId: scenario.id,
        verifierId: broker ? 'broker-demo' : scenario.trustedVerifierIds[0],
        claims: broker ? ['full_name', 'address', 'dob'] : scenario.requiredClaims,
      });
      if (!data.ok || !data.intent || !data.intentHash) setResult({ ok: false, code: data.code || 'REQUEST_REJECTED' });
      else setPending(data);
    } catch { setNotice('The request could not reach the local server.'); }
    finally { setBusy(false); }
  }

  async function approve() {
    if (!pending?.intent || !pending.intentHash) return;
    setBusy(true); setNotice('');
    try {
      if (vaultMode === 'encrypted' && passphrase.length < 8) throw new Error('Enter a vault passphrase of at least 8 characters before approving.');
      const { privateKey, publicJwk } = await makeHolderKey();
      let approval: Approval;
      if (browserSupportsWebAuthn()) {
        if (!passkeyReady) throw new Error('Register your device passkey before approving. A failed passkey does not fall back to a software key.');
        const options = await api<{ ok: boolean; challengeId: string; options: AuthenticationOptions; code?: string }>('/api/webauthn/auth/options', { sessionId, intent: pending.intent, intentHash: pending.intentHash, holderPublicJwk: publicJwk });
        if (!options.ok) throw new Error(options.code || 'Passkey challenge unavailable');
        const response = await startAuthentication({ optionsJSON: options.options });
        approval = await api<Approval>('/api/webauthn/auth/verify', { sessionId, challengeId: options.challengeId, intent: pending.intent, intentHash: pending.intentHash, response });
      } else {
        const options = await api<{ ok: boolean; challengeId: string; challenge: string; code?: string }>('/api/webauthn/software/options', { sessionId, intent: pending.intent, intentHash: pending.intentHash, holderPublicJwk: publicJwk, webauthnUnavailable: true });
        if (!options.ok) throw new Error(options.code || 'Software challenge unavailable');
        const signature = base64url.encode(new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(options.challenge))));
        approval = await api<Approval>('/api/webauthn/software/verify', { sessionId, challengeId: options.challengeId, intent: pending.intent, intentHash: pending.intentHash, signature });
      }
      if (!approval.ok || !approval.approvalToken) throw new Error(approval.code || 'Approval failed');
      const issued = await api<{ ok: boolean; code?: string; credential?: string }>('/api/demo/issue', {
        intent: pending.intent, intentHash: pending.intentHash, holderPublicJwk: publicJwk, sessionId, approvalToken: approval.approvalToken,
      });
      if (!issued.ok || !issued.credential) { setResult({ ok: false, code: issued.code || 'ISSUANCE_FAILED' }); setPending(null); return; }
      if (vaultMode === 'encrypted') {
        if (!passphrase) throw new Error('Enter a vault passphrase before approving.');
        const envelope = await createEncryptedVault(passphrase, { credential: issued.credential });
        saveEncryptedVault(localStorage, envelope); setPassphrase('');
      } else memoryVault.save({ credential: issued.credential });
      setSavedCredential(issued.credential); setSavedHolder(privateKey);
      const presentation = await makePresentation(issued.credential, pending.intent, privateKey);
      const verified = await api<VerificationResult>('/api/demo/verify', { intent: pending.intent, intentHash: pending.intentHash, presentation, sessionId, approvalToken: approval.approvalToken, holderPublicJwk: publicJwk });
      setResult(verified); setPending(null);
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Unable to complete this synthetic presentation.'); }
    finally { setBusy(false); }
  }

  const recipient = pending?.intent?.verifierId || attempt?.verifierId;
  const recipientName = verifiers.find((v) => v.id === recipient);
  const claimNames = result?.disclosedClaims ? (Array.isArray(result.disclosedClaims) ? result.disclosedClaims : Object.keys(result.disclosedClaims)) : [];
  const allClaims = ['age_over_18', 'state', 'verified_resident_status', 'full_name', 'address', 'dob'];
  const shownClaims = pending?.intent?.claims || attempt?.claims || [];
  const consent = formatConsent(language, { requester: recipientName?.name || recipient || '', purpose: pending?.intent?.purpose || attempt?.purpose || '', shared: result && !result.ok ? [] : shownClaims, hidden: allClaims.filter(name => result && !result.ok ? true : !shownClaims.includes(name)), denial: result && !result.ok ? result.code : undefined });

  return <div className="shell">
    <div className="sandbox">Synthetic Sandbox Credentials <span>— NO REAL AADHAAR DATA USED</span></div>
    <header className="topbar"><a className="brand" href="/"><span className="brand-mark">S</span><span>setu<small>TRUST SANDBOX</small></span></a><div className="top-right"><span className="status-dot" /> LOCAL DEMO <a href={port()}>Verifier inspector <span aria-hidden="true">↗</span></a></div></header>
    <main>
      <div className="intro"><div><p className="eyebrow">MILESTONE B / CITIZEN WALLET</p><h1>Proof, on your terms<span>.</span></h1><p className="lede">Explore how an identity request can share only what a service needs. Every credential and institution in this demo is fictional.</p></div><div className="intro-index"><span>01 / 03</span><strong>Citizen<br />control</strong><span className="rule" /></div></div>
      <section className="request-panel" aria-label="Wallet settings">
        <label>Language / भाषा / ଭାଷା <select value={language} onChange={event => setLanguage(event.target.value as Language)}><option value="en">English</option><option value="hi">हिन्दी</option><option value="or">ଓଡ଼ିଆ</option></select></label>
        <p>{c.passkeyExplanation}</p>
        {browserSupportsWebAuthn() ? <button type="button" className="text-button" disabled={busy} onClick={registerPasskey}>{passkeyReady ? 'Register another device passkey' : 'Register device passkey'}</button> : <p>{c.softwareFallback}</p>}
        <label>Credential storage <select value={vaultMode} onChange={event => setVaultMode(event.target.value as 'memory' | 'encrypted')}><option value="memory">In-memory only (cleared on reload)</option><option value="encrypted">Encrypted local vault</option></select></label>
        {vaultMode === 'encrypted' && <><label>Vault passphrase (at least 8 characters) <input type="password" value={passphrase} onChange={event => setPassphrase(event.target.value)} autoComplete="off" /></label><button type="button" className="text-button" onClick={async () => { try { const envelope = loadEncryptedVault(localStorage); if (!envelope) throw new Error('No encrypted vault found.'); const opened = await unlockEncryptedVault<{credential: string}>(passphrase, envelope); setSavedCredential(opened.credential); setPassphrase(''); setNotice('Vault unlocked. The original session-only holder key is needed to present this credential.'); } catch (error) { setNotice(error instanceof Error ? error.message : 'Vault could not be unlocked.'); } }}>Unlock saved credential</button><p>The credential is encrypted locally. Its non-extractable holder key remains in this session; after reload you must issue a new credential. A passkey does not unlock this vault.</p></>}
      </section>
      <div className="layout">
        <section className="journey" aria-labelledby="journey-heading"><div className="section-title"><div><p className="eyebrow">01 / CHOOSE A JOURNEY</p><h2 id="journey-heading">What would you like to do?</h2></div><span className="section-count">{String(scenarios.length).padStart(2, '0')} OPTIONS</span></div>
          <div className="scenario-list">{scenarios.map((item, index) => <button key={item.id} type="button" className={`scenario ${scenarioId === item.id ? 'selected' : ''}`} onClick={() => { setScenarioId(item.id); setPending(null); setResult(null); setNotice(''); }} aria-pressed={scenarioId === item.id} disabled={busy}><span className="scenario-number">0{index + 1}</span><span><strong>{item.title}</strong><small>{item.id === 'offline-eligibility' ? 'Online setup and offline challenge response' : item.description || `A limited proof for ${label(item.purpose)}`}</small></span><span className="scenario-arrow" aria-hidden="true">↗</span></button>)}</div>
          {scenario && <div className="request-panel"><div className="panel-top"><span className="mini-label">REQUESTED FOR THIS JOURNEY</span><span className="pill">MINIMUM SCOPE</span></div><div className="claim-list">{scenario.requiredClaims.map((claim) => <span className="claim" key={claim}><span aria-hidden="true">✓</span> {label(claim)}</span>)}</div><p>Only the attributes listed above are requested. The issuer attests these synthetic claims; this is not a real eligibility decision.</p><button className="primary" disabled={busy} onClick={() => request(false)}>Review request <span aria-hidden="true">→</span></button>{scenario.id === 'bfsi-insurance' && <button className="text-button" disabled={busy} onClick={() => request(true)}>Try the predatory broker request <span aria-hidden="true">↗</span></button>}</div>}
        </section>
        <aside className="wallet" aria-labelledby="wallet-heading"><div className="wallet-top"><div><p className="eyebrow">02 / YOUR APPROVAL</p><h2 id="wallet-heading">Citizen wallet</h2></div><span className="wallet-mark" aria-hidden="true">✳</span></div><div className="wallet-body" aria-live="polite">
          {pending?.intent ? <><div className="state-label"><span className="pending-dot" /> REVIEW REQUEST</div><h3>Before you share</h3><div className="detail"><span>{c.requester}</span><strong>{consent.requester}</strong></div><div className="detail"><span>{c.purpose}</span><strong>{consent.purpose}</strong></div><div className="detail"><span>{c.shared}</span><strong>{consent.shared}</strong></div><div className="detail"><span>{c.hidden}</span><strong>{consent.hidden}</strong></div><div className="detail"><span>EXPIRES</span><strong>{new Date(pending.intent.expiresAt).toLocaleTimeString()}</strong></div><button type="button" className="text-button" onClick={() => readConsent(consent.speech)}>{c.readAloud}</button><p className="privacy-note">Your temporary holder key stays in this browser.</p><button className="approve" disabled={busy} onClick={approve}>{busy ? 'Verifying…' : c.approve} <span aria-hidden="true">→</span></button><button className="cancel" disabled={busy} onClick={() => { setPending(null); setNotice('Request dismissed. Nothing was shared.'); }}>{c.deny}</button></> : result ? <><div className={`state-label ${result.ok ? '' : 'denied'}`}><span className="pending-dot" /> {result.ok ? 'PRESENTATION VERIFIED' : 'REQUEST BLOCKED'}</div><h3>{result.ok ? 'A smaller share.' : c.denied}</h3><p>{result.ok ? 'The synthetic verifier accepted the holder-bound presentation.' : consent.denial}</p>{!result.ok && <button type="button" className="text-button" onClick={() => readConsent(consent.speech)}>{c.readAloud}</button>}<div className="detail"><span>RESULT CODE</span><strong className="code">{result.code}</strong></div>{result.receipt && <div className="detail"><span>APPROVAL ASSURANCE</span><strong>{result.receipt.assurance === 'SOFTWARE_KEY_SANDBOX' ? 'Software key sandbox — lower assurance' : 'Device user verification (WebAuthn)'}</strong></div>}{claimNames.length > 0 && <div className="detail"><span>DISCLOSED CLAIMS</span><strong>{claimNames.map(label).join(', ')}</strong></div>}{result.minimization && <div className="detail"><span>ILLUSTRATIVE MINIMIZATION</span><strong>{result.minimization.withheldCount} of {result.minimization.baselineClaimSet.length} baseline fields withheld ({result.minimization.withheldPercent.toFixed(1)}%)</strong><small>{result.minimization.baselineDescription}</small></div>}{result.audit?.event?.sequence && <div className="detail"><span>AUDIT SEQUENCE</span><strong>#{result.audit.event.sequence}</strong></div>}<button className="cancel" onClick={() => setResult(null)}>Start another request</button></> : <><div className="empty-symbol" aria-hidden="true">✳</div><h3>Your choice comes first.</h3><p>Choose a journey, then review who is asking and which claims they need. Nothing is presented until you approve.</p><div className="waiting"><span /> WAITING FOR A REQUEST</div></>}
          {notice && <p className="notice" role="status">{notice}</p>}
        </div><div className="wallet-foot"><span>◈</span> SYNTHETIC CREDENTIAL · LOCAL DEMO</div></aside>
      </div>
      <OfflineWallet credential={savedCredential} holderKey={savedHolder} language={language} />
      <div className="bottom-note"><span>DESIGNED FOR MINIMUM DISCLOSURE</span><p>Device passkey verification is not UIDAI biometric authentication. Synthetic demo only; no real Aadhaar data or real identity verification.</p></div>
    </main><footer><span>SETU / TRUST SANDBOX</span><span>Built to make consent visible.</span></footer>
  </div>;
}
