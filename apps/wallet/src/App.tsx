import { useEffect, useState } from 'react';
import { makeHolderKey, makePresentation, type WalletIntent } from './presentation';

type Scenario = { id: string; title: string; purpose: string; requiredClaims: string[]; trustedVerifierIds: string[]; description?: string };
type Verifier = { id: string; name?: string; displayName?: string; audience?: string };
type RequestResult = { ok: boolean; code: string; intent?: WalletIntent; intentHash?: string };
type VerificationResult = { ok: boolean; code: string; disclosedClaims?: string[] | Record<string, unknown>; minimization?: { withheldCount: number; withheldPercent: number; baselineClaimSet: string[]; baselineDescription: string }; audit?: { event?: { sequence?: number; hash?: string } } };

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
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const scenario = scenarios.find((item) => item.id === scenarioId);

  useEffect(() => {
    Promise.all([api<{ scenarios: Scenario[] }>('/api/scenarios'), api<{ verifiers: Verifier[] }>('/api/verifiers')])
      .then(([s, v]) => { setScenarios(s.scenarios); setVerifiers(v.verifiers); setScenarioId(s.scenarios[0]?.id ?? ''); })
      .catch(() => setNotice('Cannot reach the local SETU server. Start it and refresh this page.'));
  }, []);

  async function request(broker = false) {
    if (!scenario) return;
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
      const { privateKey, publicJwk } = await makeHolderKey();
      const issued = await api<{ ok: boolean; code?: string; credential?: string }>('/api/demo/issue', {
        intent: pending.intent, intentHash: pending.intentHash, holderPublicJwk: publicJwk,
      });
      if (!issued.ok || !issued.credential) { setResult({ ok: false, code: issued.code || 'ISSUANCE_FAILED' }); setPending(null); return; }
      const presentation = await makePresentation(issued.credential, pending.intent, privateKey);
      const verified = await api<VerificationResult>('/api/demo/verify', { intent: pending.intent, intentHash: pending.intentHash, presentation });
      setResult(verified); setPending(null);
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Unable to complete this synthetic presentation.'); }
    finally { setBusy(false); }
  }

  const recipient = pending?.intent?.verifierId;
  const recipientName = verifiers.find((v) => v.id === recipient);
  const claimNames = result?.disclosedClaims ? (Array.isArray(result.disclosedClaims) ? result.disclosedClaims : Object.keys(result.disclosedClaims)) : [];

  return <div className="shell">
    <div className="sandbox">Synthetic Sandbox Credentials <span>— NO REAL AADHAAR DATA USED</span></div>
    <header className="topbar"><a className="brand" href="/"><span className="brand-mark">S</span><span>setu<small>TRUST SANDBOX</small></span></a><div className="top-right"><span className="status-dot" /> LOCAL DEMO <a href={port()}>Verifier inspector <span aria-hidden="true">↗</span></a></div></header>
    <main>
      <div className="intro"><div><p className="eyebrow">MILESTONE A / CITIZEN WALLET</p><h1>Proof, on your terms<span>.</span></h1><p className="lede">Explore how an identity request can share only what a service needs. Every credential and institution in this demo is fictional.</p></div><div className="intro-index"><span>01 / 03</span><strong>Citizen<br />control</strong><span className="rule" /></div></div>
      <div className="layout">
        <section className="journey" aria-labelledby="journey-heading"><div className="section-title"><div><p className="eyebrow">01 / CHOOSE A JOURNEY</p><h2 id="journey-heading">What would you like to do?</h2></div><span className="section-count">{String(scenarios.length).padStart(2, '0')} OPTIONS</span></div>
          <div className="scenario-list">{scenarios.map((item, index) => <button key={item.id} type="button" className={`scenario ${scenarioId === item.id ? 'selected' : ''}`} onClick={() => { setScenarioId(item.id); setPending(null); setResult(null); setNotice(''); }} aria-pressed={scenarioId === item.id} disabled={busy}><span className="scenario-number">0{index + 1}</span><span><strong>{item.title}</strong><small>{item.id === 'offline-eligibility' ? 'Eligibility metadata only · offline QR comes later' : item.description || `A limited proof for ${label(item.purpose)}`}</small></span><span className="scenario-arrow" aria-hidden="true">↗</span></button>)}</div>
          {scenario && <div className="request-panel"><div className="panel-top"><span className="mini-label">REQUESTED FOR THIS JOURNEY</span><span className="pill">MINIMUM SCOPE</span></div><div className="claim-list">{scenario.requiredClaims.map((claim) => <span className="claim" key={claim}><span aria-hidden="true">✓</span> {label(claim)}</span>)}</div><p>Only the attributes listed above are requested. The issuer attests these synthetic claims; this is not a real eligibility decision.</p><button className="primary" disabled={busy} onClick={() => request(false)}>Review request <span aria-hidden="true">→</span></button>{scenario.id === 'bfsi-insurance' && <button className="text-button" disabled={busy} onClick={() => request(true)}>Try the predatory broker request <span aria-hidden="true">↗</span></button>}</div>}
        </section>
        <aside className="wallet" aria-labelledby="wallet-heading"><div className="wallet-top"><div><p className="eyebrow">02 / YOUR APPROVAL</p><h2 id="wallet-heading">Citizen wallet</h2></div><span className="wallet-mark" aria-hidden="true">✳</span></div><div className="wallet-body" aria-live="polite">
          {pending?.intent ? <><div className="state-label"><span className="pending-dot" /> REVIEW REQUEST</div><h3>Before you share</h3><p>Review this request before the synthetic credential is issued and presented.</p><div className="detail"><span>REQUESTED BY</span><strong>{recipientName?.name || recipientName?.displayName || recipient}</strong></div><div className="detail"><span>PURPOSE</span><strong>{label(pending.intent.purpose)}</strong></div><div className="detail"><span>SHARING</span><strong>{pending.intent.claims.map(label).join(', ')}</strong></div><div className="detail"><span>EXPIRES</span><strong>{new Date(pending.intent.expiresAt).toLocaleTimeString()}</strong></div><p className="privacy-note">Other synthetic claims stay out of this presentation. Your temporary holder key stays in this browser.</p><button className="approve" disabled={busy} onClick={approve}>{busy ? 'Verifying…' : 'Approve & verify'} <span aria-hidden="true">→</span></button><button className="cancel" disabled={busy} onClick={() => { setPending(null); setNotice('Request dismissed. Nothing was shared.'); }}>Deny request</button></> : result ? <><div className={`state-label ${result.ok ? '' : 'denied'}`}><span className="pending-dot" /> {result.ok ? 'PRESENTATION VERIFIED' : 'REQUEST BLOCKED'}</div><h3>{result.ok ? 'A smaller share.' : 'The request stopped.'}</h3><p>{result.ok ? 'The synthetic verifier accepted the holder-bound presentation.' : 'The deterministic policy or verification gate rejected this request.'}</p><div className="detail"><span>RESULT CODE</span><strong className="code">{result.code}</strong></div>{claimNames.length > 0 && <div className="detail"><span>DISCLOSED CLAIMS</span><strong>{claimNames.map(label).join(', ')}</strong></div>}{result.minimization && <div className="detail"><span>ILLUSTRATIVE MINIMIZATION</span><strong>{result.minimization.withheldCount} of {result.minimization.baselineClaimSet.length} baseline fields withheld ({result.minimization.withheldPercent.toFixed(1)}%)</strong><small>{result.minimization.baselineDescription}</small></div>}{result.audit?.event?.sequence && <div className="detail"><span>AUDIT SEQUENCE</span><strong>#{result.audit.event.sequence}</strong></div>}<button className="cancel" onClick={() => setResult(null)}>Start another request</button></> : <><div className="empty-symbol" aria-hidden="true">✳</div><h3>Your choice comes first.</h3><p>Choose a journey, then review who is asking and which claims they need. Nothing is presented until you approve.</p><div className="waiting"><span /> WAITING FOR A REQUEST</div></>}
          {notice && <p className="notice" role="status">{notice}</p>}
        </div><div className="wallet-foot"><span>◈</span> SYNTHETIC CREDENTIAL · LOCAL DEMO</div></aside>
      </div>
      <div className="bottom-note"><span>DESIGNED FOR MINIMUM DISCLOSURE</span><p>Milestone A demo only. The wallet uses a temporary browser key; no passkey, UIDAI connection, offline QR, or real identity verification is implemented.</p></div>
    </main><footer><span>SETU / TRUST SANDBOX</span><span>Built to make consent visible.</span></footer>
  </div>;
}
