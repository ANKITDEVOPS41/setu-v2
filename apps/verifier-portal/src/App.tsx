import { useCallback, useEffect, useState } from 'react';
import { OfflineVerifier } from './offline/OfflineVerifier';

type RegistryEntry = { id: string; name: string; status: string; audience: string; keyIds: string[]; permittedScopes: { purpose: string; claims: string[] }[] };
type Key = { kid?: string; kty?: string; crv?: string; x?: string; alg?: string };
type AuditEntry = { event: Record<string, unknown>; checkpoint: Record<string, unknown>; publicJwk: Record<string, unknown> };
type Issuer = { jwks: { keys: Key[] }; validUntil?: string };

const readable = (value: string) => value.replaceAll('_', ' ');
const walletUrl = () => `${window.location.protocol}//${window.location.hostname}:5173`;
async function get<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`Server returned ${response.status}`);
  return response.json() as Promise<T>;
}

export default function App() {
  const [verifiers, setVerifiers] = useState<RegistryEntry[]>([]);
  const [issuer, setIssuer] = useState<Issuer | null>(null);
  const [events, setEvents] = useState<AuditEntry[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true); setError('');
    try {
      const [registry, keys, audit] = await Promise.all([get<{verifiers: RegistryEntry[]}>('/api/verifiers'), get<Issuer>('/api/issuer/jwks'), get<{events: AuditEntry[]}>('/api/audit')]);
      setVerifiers(registry.verifiers); setIssuer(keys); setEvents(audit.events);
    } catch { setError('Could not load the local server. Start the demo server and try again.'); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  return <div className="shell"><div className="sandbox">Synthetic Sandbox Credentials <span>— NO REAL AADHAAR DATA USED</span></div>
    <header className="topbar"><a className="brand" href={walletUrl()}><span className="brand-mark">S</span><span>setu<small>TRUST SANDBOX</small></span></a><div className="top-right"><span className="status-dot" /> LOCAL DEMO <a href={walletUrl()}>Citizen wallet <span aria-hidden="true">↗</span></a></div></header>
    <main><div className="intro"><div><p className="eyebrow">MILESTONE A / VERIFIER INSPECTOR</p><h1>Trust, in the open<span>.</span></h1><p className="lede">Inspect the fictional institutions, issuer public keys and recorded decisions behind this local sandbox.</p></div><button className="refresh" onClick={() => void refresh()} disabled={loading}>{loading ? 'Refreshing…' : '↻  Refresh data'}</button></div>
      {error && <p className="notice" role="alert">{error}</p>}
      <section aria-labelledby="registry-heading"><div className="section-title"><div><p className="eyebrow">01 / TRUST REGISTRY</p><h2 id="registry-heading">Recognised institutions</h2></div><span className="section-count">{String(verifiers.length).padStart(2, '0')} SYNTHETIC ENTRIES</span></div>
        <div className="registry">{verifiers.map((v, index) => <article className="entry" key={v.id}><div className="entry-header"><span className="entry-number">0{index + 1}</span><div><h3>{v.name}</h3><span className="mono">{v.id}</span></div><span className="status">{v.status}</span></div><dl><div><dt>AUDIENCE</dt><dd className="mono">{v.audience}</dd></div><div><dt>REGISTERED KEY IDs</dt><dd className="mono">{v.keyIds.join(', ')}</dd></div><div><dt>PERMITTED PURPOSE & CLAIMS</dt><dd>{v.permittedScopes.map((scope) => <div key={scope.purpose}><strong>{readable(scope.purpose)}</strong><p>{scope.claims.map(readable).join(' · ')}</p></div>)}</dd></div></dl></article>)}</div>
        {!loading && verifiers.length === 0 && !error && <p className="empty">No registry entries were returned.</p>}
      </section>
      <div className="lower"><section aria-labelledby="issuer-heading"><div className="section-title"><div><p className="eyebrow">02 / ISSUER KEYS</p><h2 id="issuer-heading">Synthetic public JWKS</h2></div></div><div className="info-card"><p className="explain">These are public keys from the local synthetic issuer. A key identifier alone does not establish trust.</p>{issuer?.jwks?.keys.map((key, index) => <div className="key" key={key.kid || index}><div><span>KEY ID</span><strong>{key.kid || 'not supplied'}</strong></div><div><span>ALGORITHM / CURVE</span><strong>{[key.alg, key.crv || key.kty].filter(Boolean).join(' / ') || 'not supplied'}</strong></div><div><span>PUBLIC KEY</span><strong className="mono break">{key.x || 'not supplied'}</strong></div></div>)}{issuer?.validUntil && <p className="fine">Key-set validity: {issuer.validUntil}</p>}</div></section>
        <section aria-labelledby="audit-heading"><div className="section-title"><div><p className="eyebrow">03 / LOCAL AUDIT</p><h2 id="audit-heading">Recorded decisions</h2></div><span className="section-count">{events.length} EVENTS</span></div><div className="audit-card">{events.length === 0 ? <p className="empty">No events yet. Complete a wallet request, then refresh.</p> : events.slice().reverse().map((entry, index) => <details key={index}><summary><span className="event-dot" /> <strong>Audit event</strong><span>VIEW CHECKPOINT +</span></summary><pre>{JSON.stringify({ event: entry.event, checkpoint: entry.checkpoint, publicJwk: entry.publicJwk }, null, 2)}</pre></details>)}<p className="fine">Checkpoints are signed and linked. A local chain alone cannot prove that events were not omitted or that history was not truncated.</p></div></section></div>
      <OfflineVerifier currentIssuer={issuer} />
      <div className="bottom-note"><span>DEMO BOUNDARY</span><p>All organisations and keys shown are synthetic. This screen does not establish real-world trust, UIDAI integration, or live revocation status.</p></div>
    </main><footer><span>SETU / TRUST SANDBOX</span><span>Built to make consent visible.</span></footer></div>;
}
