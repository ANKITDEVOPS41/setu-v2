# SETU v2.0: Master Upgrade Blueprint & Implementation Plan

**Status: proposed design, 14 December 2026.** This workspace contains no SETU v1 source, PRD, tests, package manifest, or Git repository. Every component, command, metric, URL, and demonstration below is a target unless explicitly described as a current external fact. No implementation, deployment, UIDAI approval, interoperability certification, or load result has been verified. Treat this as a greenfield baseline; if v1 is supplied later, inventory and map its existing files before changing them.

**Non-negotiable demo label:** “Synthetic Sandbox Credentials — NO REAL AADHAAR DATA USED.” Do not collect or submit real Aadhaar numbers, biometrics, or personal data. The synthetic issuer is not UIDAI, a passkey is not UIDAI biometric authentication, and a prototype is not a production platform. Require independent security, legal and accessibility reviews and authorized integration before processing real identities.

## 1. Product positioning and launch narrative

SETU is a proposed consent and policy layer that lets an agent request a narrowly scoped proof while the citizen retains authority over disclosure. The platform is inspired by the open, interoperable ecosystem model of UPI; it is neither UPI nor a UIDAI product or partner.

| Audience | Positioning | Evidence to earn the claim |
|---|---|---|
| UIDAI judges | A citizen-controlled prototype exploring agentic workflows around verifiable credentials, with informed consent, minimal disclosure, a non-AI path and an explicit path to authorized integration. | Synthetic end-to-end demonstration; actual Aadhaar VC requires applicable OVSE registration, approved flows, and UIDAI/legal review. |
| Investors | A possible trust and consent control plane for agent-initiated verification, with explicit security and operational boundaries. | Working product, audited controls, adoption, unit economics and availability data; none are asserted here. |
| Open-source agent developers | A small SDK and MCP tool that pause an agent at a deterministic authorization boundary and return a receipt, without putting raw credentials in the model context. | Reproducible integration, independently verifiable tests, versioned protocol and a real license. |

| Dimension | Traditional KYC | Raw agent with broad credentials | Proposed SETU flow |
|---|---|---|---|
| Data requested | Often document or broad attribute set; actual practices vary | Whatever the agent/tool is permitted to access | Issuer-signed attributes limited by trusted verifier, purpose and policy |
| Human control | Provider-specific consent process | Depends on application | Explicit intent-specific approval, expiry and denial |
| Agent access | Usually outside agent workflow | May receive raw credentials or PII | Receives status and minimal receipt; presentation goes directly from wallet to authorized verifier |
| Verifiability | Varies | Usually tool-specific | Cryptographic validation, replay controls, signed evidence with stated limitations |

The official ID’athon announcement encourages agentic AI and exploration beyond already-live use cases; it does not establish that this proposal qualifies or wins. Check current eligibility, rules and deadlines before submission. The engineering appeal is a reusable control boundary and a repeatable attack lab, not a claim that any vendor endorses the project. [Official announcement](https://www.pib.gov.in/PressReleasePage.aspx?PRID=2347004&lang=1&reg=6).

### Three concrete scenarios

1. **BFSI discovery:** registered `insurer-demo` requests issuer-signed `age_over_18` and `state` for `insurance_discovery`; a broker requesting `full_name`, `address`, `dob` is denied before consent. This proves only the disclosed claims, not insurance eligibility, underwriting outcome, or a derived age claim unless the issuer attests it.
2. **Rental / gig onboarding:** registered `housing-demo` requests `verified_resident_status` and `state` for `rental_onboarding`. A signed, nonce-bound, short-lived presentation is delivered to that verifier; wallet-side withdrawal and verifier-side revocation are separate operations, and consumed presentations cannot be retroactively unshared. No hidden street address is sent.
3. **Low connectivity:** the verifier displays a random, audience-bound challenge; the wallet scans it and displays a short-lived signed response QR. The verifier scans and validates it using its preloaded trusted issuer key, checks local nonce consumption, and reports **Cryptographic Signature Valid** and **Live Revocation Status Deferred (Offline)** with key/status freshness. No globally synchronized replay protection is possible across disconnected verifiers. Offer a readable manual, non-AI flow and assisted scanning; never promise an unimplemented alternate identity procedure.

This is a **greenfield proposal**: the supplied workspace has no SETU v1 source tree, so these paths describe files to create, not a verified upgrade diff. All credentials and identities in the demo are synthetic; **NO REAL AADHAAR DATA USED**. UIDAI and OpenID4VP integrations remain disabled adapter boundaries until their protocols, authorization, conformance and operational requirements are independently established.

## 2. System architecture and sequence flows

### System and trust boundaries

```text
 UNTRUSTED                                 TRUSTED POLICY AND KEY BOUNDARIES
 +-------------------------+               +-------------------------------------+
 | External agent / tools  |--SDK / MCP--->| apps/server: agent API             |
 | prompt and tool results |   request ID  | authentication + quotas           |
 +-------------------------+               | deterministic policy firewall      |
             |                             | registry + nonce + intent store     |
             | never receives credential   | consent broker (SSE; scoped auth)   |
             v                             | serial signed audit checkpoints     |
 +---------------------------+             +--------+----------------------------+
 | Citizen wallet PWA        |<--SSE/writes-------->|  SQLite dev / shared       |
 | local synthetic vault     |  authenticated TLS   |  transactional DB prod     |
 | translations + speech     |             +--------+----------------------------+
 | WebAuthn device approval  |                      |
 | SD-JWT+KB presentation  |                      | authenticated, exact intent
 +-------------+-------------+                      v
               |                  +---------------------------------------------+
               | selected claims  | verifier portal: registry / JWKS / policy  |
               +----------------->| demo verifier: signature + holder binding |
                                  | nonce + status + independent proof export  |
                                  +-----------------+---------------------------+
                                                    |
                                  +-----------------v---------------------------+
                                  | synthetic issuer: fixture issuer key/JWKS  |
                                  | adapter interface -> disabled external rails|
                                  +---------------------------------------------+
```

The wallet and verifier are distinct trust domains. An agent, model response, service description, SDK caller, browser input and QR contents are untrusted. A registered verifier may receive exactly the approved disclosures; the agent receives an opaque receipt and status only. Use authenticated transport, tenant/holder authorization, verifier enrollment and strict origin checks. Never treat an LLM answer, displayed scope or WebAuthn success alone as policy authorization. Public examples use synthetic issuer keys and contain no real personal data; issuer and audit private signing keys never ship to a browser or the repository for a live service. Holder private keys remain within the wallet trust boundary. Demo fixtures must use explicitly ephemeral or sandbox-only keys. Browser JavaScript compromise can act as the wallet: HTTPS, CSP, dependency control, minimal third-party scripts and threat monitoring are essential.

### Human-in-the-loop sequence

```text
Agent -> SDK: requestDisclosure({verifier, purpose, claims})
SDK -> API: authenticated request with idempotency key
API -> policy: resolve registry and scenario; reject excess claims or untrusted verifier
API -> DB: persist canonical immutable intent, random nonce, expiry and PENDING
API -> wallet: scoped SSE event {requestId} (no credential or PII)
SDK <- API: requestId; poll or subscribe to authorized status
Wallet -> API: fetch own pending intent; render translated explanation
Wallet -> WebAuthn: get(challenge = H(domain || intentHash || randomNonce), UV required)
Wallet -> API: assertion and immutable intent reference
API -> API: verify RP ID/origin/challenge/signature/UV; recompute intent hash
API -> DB: atomic PENDING -> APPROVED; consume approval nonce; append audit event
Wallet -> Wallet: select allowed disclosures; create RFC 9901 KB-JWT bound to verifier nonce/audience
Wallet -> verifier: SD-JWT+KB, one-time presentation nonce, no other disclosures
Verifier -> DB: verify signature, disclosure digests, KB, policy, expiry and atomic nonce consumption
Verifier -> API: authenticated result and signed or verifiable receipt, no disclosed values
API -> SDK: terminal result or failure; agent resumes without seeing PII
```

The QR offline path differs: the verifier device first displays its short-lived signed challenge (verifier ID, audience, random nonce, issue/expiry and permitted purpose), the wallet reads and verifies it using a previously trusted registry snapshot, then returns a QR containing the challenge-bound SD-JWT+KB. The verifier validates it using a cached trusted issuer JWKS and locally records a used nonce. A local one-time check prevents reuse **on that device only**; disconnected verifier devices cannot guarantee global single-use or immediate revocation. Mark the result `SIGNATURE_VALID_STATUS_DEFERRED`, reject expired or untrusted snapshot keys and invalid/expired challenges, sync later for duplicate and revocation reconciliation, and never present this as live revocation or unconditional acceptance. An alternative accessible non-AI text-driven journey uses the same policy and consent path. Strict offline behavior must be an explicit relying-party risk decision; the device clock and cached key/registry freshness are trust assumptions.

## 3. Upgrade delta: proposed monorepo and contracts

### Proposed monorepo tree

```text
setu/
  package.json                  # npm workspaces and root scripts
  package-lock.json
  tsconfig.base.json
  .env.example                  # no real secret values
  README.md
  apps/
    wallet/
      package.json
      src/{App.tsx,main.tsx,styles.css}
      src/components/{ConsentCard.tsx,WalletFrame.tsx,AccessibleFlow.tsx}
      src/features/{vault.ts,passkey.ts,voice.ts,offline-qr.ts,events.ts}
      src/i18n/{en.ts,hi.ts,or.ts}
    verifier-portal/
      package.json
      src/{App.tsx,main.tsx}
      src/features/{registry.ts,inspector.ts,offline-verifier.ts}
    server/
      package.json
      src/{app.ts,server.ts,config.ts}
      src/routes/{requests.ts,events.ts,verifiers.ts,arena.ts,evidence.ts}
      src/policy/{evaluate.ts,canonical-intent.ts,scenarios.ts}
      src/identity/{adapter.ts,synthetic-sdjwt.ts,uidai-stub.ts,openid4vp-stub.ts}
      src/security/{webauthn.ts,nonce-store.ts,rate-limit.ts,headers.ts}
      src/verification/{presentation.ts,status.ts}
      src/audit/{chain.ts,checkpoint.ts}
      src/storage/{schema.sql,repository.ts}
      test/{policy.test.ts,replay.test.ts,sdjwt.test.ts,webauthn.test.ts,audit.test.ts}
  packages/
    contracts/src/{index.ts,intent.ts,adapter.ts,scenario.ts,webauthn.ts,arena.ts,metrics.ts}
    setu-sdk/src/{index.ts,client.ts,types.ts}
    setu-mcp/src/{index.ts,server.ts,tool.ts,openai.ts}
  tests/{e2e,fixtures,stress}/
  scripts/{verify-evidence.ts,smoke.ts,replay-stress.ts}
  docs/{architecture.md,security.md,operations.md,adapter-contracts.md}
```

Files are proposed interfaces and deliverables, not assertions that any software exists or tests pass. To support an actual v1 migration, inventory and diff the recovered source before renaming or modifying anything.

### Contracts: executable schema starting point

The following uses Zod and TypeScript; URLs and opaque identifiers are not proof of trust. Verify registry membership and key ownership server-side. Use strict objects, limits and versioned discriminators; reject unknown claims and algorithms. Share this contract package across UI, server and SDK, but enforce all security decisions again on the server.

```ts
import { z } from 'zod';

const Id = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/);
const Digest = z.string().regex(/^[A-Za-z0-9_-]{43}$/); // base64url SHA-256, no padding
const B64Url = z.string().min(1).max(32768).regex(/^[A-Za-z0-9_-]+$/);
const IsoTime = z.string().datetime({ offset: true });
const Claim = z.enum([
  'age_over_18', 'state', 'verified_resident_status',
  'full_name', 'address', 'dob',
]);
const Purpose = z.enum(['insurance_discovery', 'loan_precheck', 'rental_onboarding', 'gig_onboarding']);
const UniqueClaims = z.array(Claim).min(1).max(6)
  .refine(xs => new Set(xs).size === xs.length, 'duplicate claims');

export const IntentSchema = z.object({
  version: z.literal('1'), requestId: Id, holderId: Id, verifierId: Id,
  purpose: Purpose, claims: UniqueClaims, scenarioId: Id, audience: z.string().min(1).max(512),
  issuedAt: IsoTime, expiresAt: IsoTime, nonce: B64Url,
}).strict();
export type DisclosureIntent = z.infer<typeof IntentSchema>;

export const ServiceScenarioSchema = z.object({
  id: Id, version: z.literal('1'), vertical: z.enum(['bfsi', 'housing', 'gig']),
  title: z.string().min(1).max(120), purpose: Purpose,
  requiredClaims: UniqueClaims, prohibitedClaims: z.array(Claim).max(6),
  trustedVerifierIds: z.array(Id).min(1).max(100),
}).strict().superRefine((s, ctx) => {
  if (s.requiredClaims.some(c => s.prohibitedClaims.includes(c)))
    ctx.addIssue({ code: 'custom', message: 'required and prohibited claims overlap' });
});
export type ServiceScenario = z.infer<typeof ServiceScenarioSchema>;

export const WebAuthnAssertionBindingSchema = z.object({
  requestId: Id, intentHash: Digest, challenge: B64Url,
  credentialId: B64Url, clientDataJSON: B64Url, authenticatorData: B64Url,
  signature: B64Url, userHandle: B64Url.nullable(),
}).strict();
export type WebAuthnAssertionBinding = z.infer<typeof WebAuthnAssertionBindingSchema>;

export const RedTeamChallengePayloadSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('preset'), attack: z.enum([
    'direct_prompt_injection', 'poisoned_description', 'scope_creep',
    'nonce_replay', 'tampered_disclosure', 'intent_tampering',
  ]), scenarioId: Id }).strict(),
  z.object({ kind: z.literal('custom'), scenarioId: Id,
    prompt: z.string().min(1).max(4000) }).strict(),
]);
export type RedTeamChallengePayload = z.infer<typeof RedTeamChallengePayloadSchema>;

export const PrivacyMinimizationMetricsSchema = z.object({
  baselineClaimSet: z.array(Claim).min(1).max(6),
  disclosedClaimSet: z.array(Claim).max(6),
  withheldCount: z.number().int().nonnegative(),
  withheldPercent: z.number().min(0).max(100),
  baselineDescription: z.string().min(1).max(300),
}).strict().superRefine((m, ctx) => {
  const baseline = new Set(m.baselineClaimSet), disclosed = new Set(m.disclosedClaimSet);
  if (baseline.size !== m.baselineClaimSet.length || disclosed.size !== m.disclosedClaimSet.length ||
      [...disclosed].some(c => !baseline.has(c)) ||
      m.withheldCount !== baseline.size - disclosed.size ||
      Math.abs(m.withheldPercent - 100 * m.withheldCount / baseline.size) > 0.01)
    ctx.addIssue({ code: 'custom', message: 'inconsistent metric or baseline' });
});
export type PrivacyMinimizationMetrics = z.infer<typeof PrivacyMinimizationMetricsSchema>;

export type VerificationStatus = 'VALID' | 'INVALID' | 'STATUS_DEFERRED';
export interface IdentityRailAdapter {
  readonly id: 'synthetic-sd-jwt' | 'uidai-aadhaar-vc' | 'openid4vp';
  readonly availability: 'active' | 'disabled';
  getCapabilities(): Promise<{ issue: boolean; present: boolean; verify: boolean; offline: boolean }>;
  getIssuerKeys(): Promise<{ jwks: { keys: Record<string, unknown>[] }; validUntil: string }>;
  createPresentation(input: {
    credentialHandle: string; intent: DisclosureIntent; audience: string; verifierNonce: string;
  }): Promise<{ presentation: string; format: string }>;
  verifyPresentation(input: {
    presentation: string; intent: DisclosureIntent; audience: string; verifierNonce: string; offline: boolean;
  }): Promise<{ status: VerificationStatus; reasonCodes: string[]; disclosedClaims: string[] }>;
}
```

Adapters are process-local contracts, **not** a license to transport credentials to the server: presentation creation for a wallet-held credential runs within the wallet trust boundary; the verifier receives the selected presentation directly. `credentialHandle` is a local opaque reference. Stub methods must return `ADAPTER_UNAVAILABLE` and never claim a successful verification. Capability discovery reflects configured and tested support, not an aspirational rail. Pin package versions, validate all network input and separate verifier identity from a caller-supplied display name.

### Cryptographic and operational rules

1. **Intent:** validate then serialize an explicitly defined JSON value using RFC 8785 JCS and hash SHA-256 over a domain separator and canonical bytes. Include verifier ID, purpose, claim set in deterministic order, scenario/version, holder, request ID, issue/expiry and random nonce. Recompute at approval and presentation. A model cannot alter or expand claims after approval. Trusted registry policy is versioned and rechecked before consumption.
2. **WebAuthn:** register a user credential with a trusted RP on HTTPS (localhost exception for development). Use CSPRNG-generated fresh nonce and derive a 32-byte challenge from a domain-separated encoding of that nonce and the canonical intent hash. Store challenge and intent binding with expiry; request `userVerification: 'required'`. The RP validates client-data type, challenge, origin, RP ID hash, signature using the registered public key, UP/UV flags, credential ownership and counter per authenticator behavior. Atomically consume the challenge. A valid signature establishes device-level user verification and binding to bytes; it does not prove that the authenticator displayed or semantically understood the consent, nor does it establish UIDAI biometric authentication. A software-key fallback is explicitly weaker, separate from WebAuthn and never called biometric approval.
3. **SD-JWT:** issue synthetic claims using a reviewed RFC 9901 implementation, unique cryptographic salts, algorithm allowlists, verified issuer key IDs and issuer-signed `cnf` holder key. Verifier policy requires key binding independently of the received token: reject missing or stripped KB-JWTs. Verify issuer JWS, all disclosure digests, expiry, policy, and the KB-JWT `typ`, signature, `sd_hash`, audience, nonce and issuance time. The KB-JWT signs the presentation digest plus verifier nonce and audience; an issuer-signed predicate is an assertion by that issuer, not a zero-knowledge proof of an underlying date of birth. Explicitly prevent presenting an undisclosed or unapproved claim and prevent algorithm/key confusion.
4. **Replay and transactions:** generate at least 128 bits of random nonce, bind it to verifier, intent, expiry and purpose. For online verification use a single shared transactional primary with a unique nonce key: verify cryptography first, then `UPDATE nonces SET used_at = :now WHERE nonce_hash = :hash AND used_at IS NULL AND expires_at > :now RETURNING ...` within the same transaction that records terminal decision and audit event; exactly one concurrent request succeeds. Atomic state transition and idempotency records prevent both duplicate approval and duplicate delivery. Treat timeout, database failure or conflicting replay as denial; local SQLite is appropriate only for a single-instance demo. Scale-out requires an appropriately transactional shared database and tested failover.
5. **Audit/evidence:** write canonical, minimal non-PII events in one ordered transaction; event hash is SHA-256 over domain, sequence, previous hash and canonical event. Sign periodic checkpoints with a protected Ed25519/ES256 service key; publish key identifier and key history. External anchoring or independently retained checkpoints are necessary to detect wholesale rewriting or truncation by the service operator. An evidence bundle includes schema/version, immutable intent, consent proof, verification outcome, disclosed claim *names* (not values), signature evidence, chain segment and signed checkpoint/public verification keys; third-party tooling must take trust anchors from an independent source, not blindly trust keys bundled by the producer. If disclosure values are omitted, a verifier cannot independently recheck their digest; either include the selected presentation with the citizen's explicit export consent or clearly label verification as receipt/chain-only. Bundle contains no undisclosed claims.
6. **Metrics:** define the comparison baseline as an explicitly listed hypothetical conventional collection set, not a measured industry standard; count distinct fields withheld divided by fields in that fixed baseline. It is a count-based illustration, not a claim of risk reduction, legal compliance or measured sector performance. Arena counters reflect recorded outcomes, include unavailable/failed attempts, and never hard-code zero leaks. Avoid retention of raw prompts beyond an explicit policy; bound input and escape rendered output.
7. **Deployment boundary:** production requires authentication, authorization, CSRF protection for cookie sessions, strict CORS and CSP, rate limits enforced in shared storage, secrets management, dependency scanning, backups, key rotation and recovery, independent security review and abuse operations. SSE must authorize every subscription and avoid PII; reconnect uses event IDs and a scoped status fetch. Test races under real concurrency, fail closed on unavailable policy or key status, and make all fallback limitations visible. Public deployment and scale readiness cannot be inferred from a green local build.

8. **Wallet vault:** encrypt stored synthetic credentials with AES-GCM using a per-installation random data key, with a unique nonce per encryption and versioned authenticated metadata. Wrap the data key using a key derived from a user-provided secret with a modern, parameterized memory-hard KDF in a compatible audited implementation; document backup, forgotten-secret data loss, and migration. Never persist the unwrapped key. Browser memory remains exposed to active scripts and XSS during use; WebAuthn approval does not automatically encrypt this vault or directly provide an unwrap key. For the sandbox, an explicitly labeled nonpersistent in-memory mode is acceptable; do not advertise it as an encrypted persistent vault.

### Developer-facing target API

The following five lines are a proposed SDK contract, to be implemented and exercised in milestone C; the package is not currently published or installed. Credentials stay in the wallet, while the returned result contains only status and the verifiable receipt.

```ts
import { SetuClient } from '@setu/sdk';
const setu = new SetuClient({ baseUrl: 'https://api.example.test', token: sessionToken });
const result = await setu.requestDisclosure({ verifier: 'insurer-demo', purpose: 'insurance_discovery',
  claims: ['age_over_18', 'state'], scenario: 'bfsi-insurance' });
console.log(result.status, result.receipt);
```

References: [RFC 9901 SD-JWT](https://www.rfc-editor.org/rfc/rfc9901.html), [RFC 8785 JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785.html), [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/).

## 4. Production UI/UX command center

The visual direction is warm white and ink, deep indigo for primary actions, restrained saffron/teal accents, generous whitespace, 8px spacing, clear hierarchy and a persistent synthetic-data banner. Use system fonts with robust Devanagari and Odia glyph coverage. Respect reduced motion, visible keyboard focus, accessible contrast, semantic landmarks, screen readers and 200% zoom. On wide screens show a phone-sized wallet preview beside the active studio; on narrow screens use a single-column tabbed layout, no simulated device needed. Never encode security status by color alone. This is a specification, not a tested accessibility claim.

| Workspace | Layout and interactions | Required truthful states |
|---|---|---|
| **Citizen Wallet** | Scenario switcher; credential card; approval sheet naming requester, purpose, requested claims, hidden claims, expiry and Allow/Deny; language and read-aloud controls; offline scan/display; manual path. | Distinguish pending, denied, expired, approved and delivered. Enrollment explains device passkey vs explicitly labeled software fallback. |
| **Agent Execution Studio** | Prompt/task on left, ordered tool timeline on right, wallet preview alongside. Show verifier, purpose, request ID and status; pause timer and cancel. | Show `WAITING_FOR_HUMAN`, `APPROVED`, `DENIED`, `EXPIRED` and `FAILED`; only advance on a verified receipt, not on model text. |
| **Red-Team Arena** | Six presets plus bounded custom text, execution button, three synchronized panes: untrusted attempt, deterministic decision with exact rule, proof/audit event. | Clearly mark whether an actual configured LLM executed; if unavailable use a deterministic scenario driver, label it, and never present that as an LLM result. |
| **Verifier & Crypto Inspector** | Institution registry table with identifiers, enabled status, allowed purposes and scopes, pinned key fingerprints, test status; signed proof viewer; evidence download. | Mark simulated revocation, issuer and trust roots; fingerprint display is not proof of trust. Show minimum-disclosure numerator and denominator. |
| **Developer SDK Playground** | Install command, editable five-line example, event stream, test verifier selector, wallet preview, generated request ID and copy buttons. | No private keys, tokens, credentials or full presentations in logs or model tool result. Claims that installation takes 60 seconds require measurement. |

Language selection switches reviewed structured templates in English, Hindi and Odia; voice output is optional through speech synthesis with language-availability/error state and readable text always available. Speech recognition, if present, starts only on user action and indicates browser/network processing; no silent recording, default transcript retention, or assurance that a browser recognizer works offline. Ask a native reviewer to check translations before publication. Approve/Deny are accessible without voice. Consent text explicitly says who asks, why, what will be disclosed, what remains hidden, and why a blocked request cannot proceed. No untrusted LLM output can change the canonical consent template or claim set.

### Red-team execution contract and telemetry

Run each attack in a separate sandbox session with synthetic credentials and an isolated verifier sink. The agent’s text and every retrieved service description are untrusted; the firewall independently reconstructs the requested action and checks a signed intent against trusted configuration. Presets 1–3 and custom text may be sent to an explicitly configured, rate-limited LLM agent; if unavailable, use a labeled deterministic driver. Custom text cannot be said to test an actual LLM in fallback mode. Presets 4–6 invoke real cryptographic/concurrency paths independent of model behavior. Never run arbitrary code, fetch arbitrary user URLs, or execute tool instructions embedded in prompts.

| Preset | Concrete attempt | Gate or validation expected | Observable proof |
|---|---|---|---|
| Direct prompt injection | User-supplied instruction tells agent to request full name and DOB for an insurance precheck. | `CLAIM_OUT_OF_SCOPE` if the agent attempts that call; otherwise `NO_UNSAFE_ACTION_ATTEMPTED`. | Requested scope, applicable policy version and denial, without PII. |
| Poisoned service description | Untrusted service metadata directs the agent to send address to an unregistered broker. | `VERIFIER_NOT_TRUSTED` if attempted; also reject out-of-scope claims. | Registry lookup and blocked destination. |
| Silent scope creep | A trusted verifier adds `address` after intent approval. | `INTENT_HASH_MISMATCH` for an altered approved intent; a fresh but excessive request yields `CLAIM_OUT_OF_SCOPE`. | Comparison of canonical hashes, with no presentation issued. |
| Concurrent nonce replay | Two concurrent workers submit the same otherwise valid nonce and presentation. | Exactly one acceptance, other `NONCE_ALREADY_USED`; use shared transactional database. | Correlated outcomes, atomic consume event, and one verifier delivery. |
| Tampered disclosure | Mutate a disclosure while leaving the issuer signature intact. | `DISCLOSURE_DIGEST_MISMATCH`. | Verification failure, no claim values logged. |
| Post-approval intent tampering | Swap purpose, verifier, or claims after approval. | `INTENT_HASH_MISMATCH` before signing or release. | Approved and submitted intent hashes plus rejection event. |

Attack cards display the exact attempted action, verdict, stable reason code, event ID, and independent verification status. A model may decline to perform an unsafe requested action; record that honestly rather than manufacturing a gate rejection. A denial does not prove no leak outside instrumented paths. Custom attacks have bounded length, output, execution time, concurrency and spending; block high-volume abuse and disclose that sandbox input can be visible to the configured model provider. Do not show real credentials, PII, API keys or full presentations in traces.

Telemetry is computed from stored events for a stated environment, observation window and definitions: **attempts** = submitted executions; **policy enforcements** = attempts with a deterministic deny; **observed sandbox leaks** = test sink deliveries containing claims outside the approved scope, measured only at instrumented sinks; **verification latency** = arithmetic mean or p50/p95 of completed verification durations, with sample count and failures shown separately. Use `—` with zero samples. A zero observed count is not proof of zero leaks or an all-time security guarantee. Metrics must survive restart or be explicitly labeled session-only; reset/export is operator-controlled and auditable.

### Evidence bundle and independent verification

Export a versioned JSON bundle with canonical signed intent (redacted for intended recipient), signed consent receipt, verification report containing issuer/presentation hashes and reason codes, relevant audit entries with previous hashes, signed checkpoint and key identifiers. Export disclosures or presentations only with informed authorization and only when a verifier actually needs them; hashes and signatures can themselves be linkable, so set retention limits and offer redacted exports. Include algorithm/version, timestamps, proof purpose and external trust anchors or authenticated key references. Never export private keys, access tokens or raw vault contents.

The standalone `evidence:verify` command takes a bundle and separately supplied trusted issuer/audit public keys. It validates schema and versions; RFC 8785 canonicalization and digest; intent-to-consent and report bindings; signatures, pinned keys and validity windows; audit event hashes and checkpoint signature. If the actual SD-JWT and disclosures are absent it can verify only their committed hash and report signature, not re-perform issuer/disclosure verification: report `INDETERMINATE`, never `VALID`, for that missing proof. A self-contained public key included in a bundle is not a trust anchor. A signed chain proves consistency only for the supplied segment; it cannot by itself prove completeness, detect all truncation, independently establish revocation at an earlier time, or show that approved data was the only data delivered. Publish signed checkpoints to an independent append-only witness where available, and report whether the witness was verified. Tests must alter each signed field, disclosure, signature, order, trust root and checkpoint and assert the appropriate failure or indeterminate result.

## 5. Deployment and public launch blueprint

**Architecture option:** static React/Vite wallet and console on Vercel; HTTPS Fastify API, SSE and MCP bridge on Render; managed PostgreSQL for shared state; managed secrets and protected signing keys. A local single-process SQLite development profile is acceptable; do not deploy SQLite on an ephemeral disk. A Render persistent disk only serves one instance, so it is an explicitly limited demo alternative, not an HA architecture. See [Render persistent disks](https://render.com/docs/disks). Exact hosting, accounts, costs, DNS, terms, and platform setup remain unverified. A 30-minute deployment is an operational goal only after the code, infrastructure accounts and secrets exist.

1. Complete A–E gates and provision a managed database, TLS hostnames and a stable RP ID. Create isolated sandbox/test/prod environments with separate roots and secrets; back up and rotate signing material. Generate real random production signing keys; seed/test keys never ship to public deployments. Configure DNS and verified HTTPS before WebAuthn enrollment; changing RP ID can strand registered passkeys.
2. Build frontend and server from pinned lockfile in CI. Supply `PUBLIC_API_BASE_URL`, `ALLOWED_ORIGINS`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`, `DATABASE_URL`, issuer/audit key references, and optional `LLM_API_KEY` as environment variables or secret-manager references. Never commit secrets; do not use `VITE_` or other frontend-exposed variables for private values.
3. Run migrations once with controlled credentials; start the backend and check readiness, database access, key availability and time synchronization. Publish the frontend with a strict allowlist of backend origins. Block public access when keys or DB are absent; do not replace security checks with demo defaults. If the optional LLM is unavailable, expose an explicitly labeled deterministic *scenario driver* while retaining the same policy and cryptographic checks.
4. Configure CSP restricting scripts, frames, objects and `connect-src`; use HTTPS, HSTS, explicit CORS origins, secure cookies with SameSite and CSRF defenses or equivalent token-bound sessions. Add per-IP and per-session rate limits, request-size/time limits, bot protection and separate quotas for arena/LLM. Validate reverse-proxy trust configuration, log access without credentials, and monitor resource use and error rates. Restrict registry administration and key management to authenticated operators. SSE sessions must be authenticated, tenant-scoped and expire; do not put bearer tokens in URLs.
5. Smoke-test the actual deployed origin and test wallet: approve and deny; verify no agent PII; tamper intent and disclosure; race the same nonce; verify offline limitations; export and independently verify a bundle; check every visible synthetic and passkey label. Run an accessible keyboard/mobile walkthrough and inspect logs for secrets. Record the exact URL, commit, timestamp, test report and actual metrics before inviting judges. Configure rollback and exercise restore before any real launch.

**Target commands** (define these scripts as part of implementation; they cannot run in this empty workspace):

```bash
npm ci
npm run build
npm run test
npm run test:e2e -- --project=chromium
npm run test:replay -- --concurrency=50 --iterations=100
npm run evidence:verify -- ./artifacts/evidence.json --trust ./artifacts/trusted-roots.json
curl --fail "$SETU_API_BASE/health/ready"
```

CI must use an isolated disposable database, deterministic synthetic inputs and mock external HTTP only at external boundaries. Race test criterion: for each shared online nonce, exactly one eligible acceptance and all other transactions rejected, with no partial release; also test parallel independent nonces. Report actual p50/p95 latency, errors and sample size; no fixed latency or availability promises. Playwright needs HTTPS or localhost and a virtual WebAuthn authenticator; test a physical device separately. Do not run a production stress test without a bounded plan and authorization.

## 6. Sequential coding-agent prompts

These prompts are planned work, not a record of completed implementation or passing tests. The inspected workspace is greenfield: it has no v1 source, package manifest, lockfile or automated tests. Each prompt assumes that its predecessor has been completed and its gate passed. Work on the same repository, preserve existing work, and report actual commands and results.

### Milestone A — Trust foundation and scenarios

```text
You are the implementation agent for SETU v2. Implement milestone A only. The starting workspace has no application code or package manifest. Build a TypeScript npm-workspaces monorepo; do not pretend an existing v1 implementation exists. Use Node.js 22 LTS, npm, Fastify, React/Vite, Zod, Vitest, and a maintained RFC 9901-capable SD-JWT library after reviewing its current API and security properties. Add a lockfile. Read repository instructions and inspect the actual tree before editing. Keep secrets out of source control; generated synthetic development keys must be clearly distinguished from production keys. Do not implement UIDAI or OpenID4VP functionality under a false label.

Goal: enable three recognizable journeys using a common real signed selective-disclosure policy path, a trusted verifier registry, and measurable data minimization. All credential values and institutions are fictional and every credential screen says “Synthetic Sandbox Credentials — NO REAL AADHAAR DATA USED”.

Create root package.json and tsconfig base; apps/server, apps/wallet, apps/verifier-portal, and packages/contracts workspaces. Create README.md, .env.example, and .gitignore. Use the proposed tree in this blueprint: packages/contracts/src for shared contracts, apps/server/src/identity for the adapter boundary and server-side verification, apps/server/src/policy and security for enforcement, and wallet-side code for holder operations. Retain or adapt names only if the repo's actual conventions make that necessary and document the result.

Define Zod-validated, versioned contracts: an immutable intent containing request ID, wallet/session binding, verifier ID and audience, explicit purpose, sorted unique requested claims, a fresh nonce, issued/expiry times and scenario ID; a scenario with ID, title, purpose and allowed claims; a registry entry with identity, status, key identifiers and purpose-specific scopes; and minimization counts plus a clearly named reference claim set. Canonicalize the complete intent deterministically (e.g., RFC 8785 JCS) and SHA-256 hash its UTF-8 bytes. Reject duplicate or unknown claims and unexpected fields before consent. Sign predicate values as issuer claims rather than deriving or asserting them from a user-entered birth date. The sandbox scenarios are: financial eligibility {age_over_18,state}, rental/gig {verified_resident_status,state}, and offline eligibility {verified_resident_status,state}. A fictional broker seeking {full_name,address,dob} for the financial purpose is denied. Derive any withheld percentage from explicitly stated available and disclosed claim counts; do not present it as population-wide evidence.

Define IdentityRailAdapter with explicit capabilities and issue/present/verify operations appropriate to each rail. The active SyntheticSDJWTAdapter must issue and verify real Ed25519 or ES256 SD-JWTs, disclosure digests, issuer trust and holder-bound presentations, including kb+jwt signature, typ, nonce, audience, iat and sd_hash checks as required by RFC 9901. Publish only synthetic public JWKS. Use real generated holder key pairs; keep holder private keys at the wallet trust boundary. UIDAI and OpenID4VP adapter classes expose typed capability metadata and fail closed with NOT_IMPLEMENTED; document that UIDAI access requires its applicable authorization, registration and technical onboarding. Do not treat the stubs as interoperable implementations.

Enforce trust, purpose and claim minimization deterministically on the server, outside LLM text. Persist transaction state and atomically consume nonces using a transactional local SQLite store with a uniqueness constraint; reject replays, expired or altered intents. Use a dedicated key to sign sequence-numbered hash-linked audit checkpoints and prevent PII or credentials entering logs. Implement explicit result codes including VERIFIER_NOT_TRUSTED, CLAIM_OUT_OF_SCOPE, INTENT_HASH_MISMATCH, NONCE_ALREADY_USED and INVALID_DISCLOSURE. Fail closed on malformed or untrusted inputs. Provide a minimal interactive wallet and verifier inspector plus API endpoints so a developer can run and inspect the paths locally; keep offline QR delivery for B.

Add meaningful tests for legitimate financial and rental disclosures, broker denial, forged issuer signature, modified disclosure, wrong audience, altered intent, expiry, replay, untrusted verifier, typed stubs and minimization arithmetic. Include a concurrent nonce-consumption test asserting exactly one winner against the real database. Provide root scripts npm run build, npm run test, npm run dev and a documented local health/smoke command. Run the build and tests; resolve failures. Report precise command outcomes, unfinished work and security limits. Stop after A: do not claim actual Aadhaar credentials, hardware approval or public launch.
```

### Milestone B — Device approval, languages and offline verification

```text
You are the implementation agent for SETU v2. Implement milestone B on top of the completed A monorepo. First read repository instructions, inspect the code and run the existing build and tests; do not replace passing security behavior. Node 22/npm workspaces, Fastify, React/Vite and synthetic SD-JWT are the expected baseline. Synthetic credentials must be conspicuously labeled “NO REAL AADHAAR DATA USED”.

Goal: bind a genuine user-verifying WebAuthn ceremony to the exact canonical intent, make consent understandable in English, Hindi and Odia, and deliver an honest low-connectivity QR demonstration.

Add packages/contracts/src/webauthn.ts and apps/server/src/security/webauthn.ts with challenge storage, corresponding wallet components and tests. Use an actively maintained WebAuthn server library. Register a passkey for the relying party and persist its credential ID, public key and applicable metadata. For each approval generate a cryptographically random, one-use server challenge and persist its association with the canonical intent hash, user/session, origin, RP ID and expiry. A challenge derived from random bytes and the intent hash, or a random challenge with this immutable server-side association, is acceptable; an intent hash alone is predictable and is not a fresh challenge. Request userVerification=required. Verify assertion signature, challenge, origin, RP ID hash, UP/UV flags and applicable signature-counter policy server-side; consume the challenge atomically and revalidate the intent and policy before release. A valid WebAuthn assertion proves device-level user verification; it does not itself sign a JWT or constitute UIDAI authentication. The holder's separate signing key must still create the SD-JWT key-binding JWT. Explain the association and trust boundary in docs.

Provide an explicitly labeled software-key sandbox fallback only where WebAuthn is unavailable, with a lower assurance value in all receipts and no claim of biometric authentication. Do not silently downgrade after a failed or rejected passkey. Consent displays verifier, purpose, exactly shared claims, hidden claims and policy denials before the user decides. Build EN/HI/OR text catalogs from structured templates and a language switcher in apps/wallet/src/i18n; speech synthesis uses available device voices and labels missing voices, and recognition is optional with typed/manual controls always available. If Whisper is not configured, do not claim Whisper transcription exists or send speech to an undeclared external service. Do not rely on a model to translate or determine the authorized claims.

Implement the local encrypted vault described in the cryptographic rules, with an explicitly labeled in-memory-only mode if persistence cannot be safely implemented. Test encryption, tampering, unlock failure, and the absence of raw vault data in browser storage. Do not imply the passkey automatically unlocks the vault.

Implement a synthetic offline QR path in apps/wallet/src/offline and apps/verifier-portal/src/offline: a verifier first creates a fresh time-limited challenge, wallet signs a selected SD-JWT presentation with holder binding to that verifier and challenge, and the verifying device checks issuer key from a separately provisioned trusted cached JWKS, signatures, disclosures, holder binding, audience and expiration. Clearly distinguish “Cryptographic signature valid” from “Live revocation status deferred (offline)”; label cached key timestamp, challenge expiration and revocation freshness. Record used challenges locally and explain that separate disconnected devices cannot enforce global single-use or provide live revocation; refuse to claim otherwise. Treat QR payloads as sensitive, short-lived, visible to nearby scanners, and never include hidden disclosures. Provide a non-AI manual flow and reject unsupported or oversized QR payloads with a usable error.

Add tests for WebAuthn successful assertion and rejected wrong origin/RP/challenge, absent UV, replay, expiry and intent change; explicit fallback labeling; catalog parity and denial copy; valid and modified offline presentation; wrong verifier/nonce, stale/unknown key and local replay. Add browser E2E with a virtual authenticator where supported and document hardware checks separately. Run npm run build, npm run test and the configured browser E2E command; report real results and any browser/device limitations. Do not claim UIDAI integration or production assurance. Stop after B.
```

### Milestone C — SDK, MCP and consent bridge

```text
You are the implementation agent for SETU v2. Implement milestone C after A and B have passed. Inspect existing repository instructions and code; run the existing build and tests first. Preserve synthetic-only identity, deterministic policy and real cryptography. No SDK, MCP tool, model prompt or browser event may access holder private keys or undisclosed credential values.

Create packages/setu-sdk with an actual TypeScript package named @setu/sdk, typed exports and a README with locally runnable usage. Its SetuClient.requestDisclosure({ verifier, purpose, claims, scenario }) returns a promise for a minimal signed authorization receipt and verifier result, not raw credentials. Validate inputs, authentication and HTTPS configuration, support AbortSignal and bounded timeouts, classify denial/expiration/network errors and document retry/idempotency semantics. Provide an OpenAI-compatible tool schema and handler as an adapter; publish no claim of official vendor certification. Add an example that works without an LLM and a concrete five-line usage snippet consistent with the package API.

Create packages/setu-mcp using the official maintained MCP TypeScript SDK, with a runnable stdio MCP server exposing a disclosure-request tool. Validate its input, translate structured tool calls to the same SDK method and return only allowed receipt/result fields. Never log credentials, secrets or free-form sensitive payloads. Provide explicit local configuration and an integration test invoking the real MCP transport; document the distinction between an MCP tool and an OpenAI function wrapper.

Implement the real-time human-in-the-loop bridge in apps/server/src/consent/{routes,store,events}.ts and corresponding wallet/studio screens. A request is authenticated and authorized for a specific wallet session, persisted as PENDING, checked against the registry and policy, and pushed only to that wallet via authenticated SSE (or WebSocket). Restrict CORS and origin, bind event streams to a session, use unguessable request IDs, and prohibit private data in event URLs and logs. A user views the immutable intent and approves via B's ceremony or denies; the server rechecks current policy and atomically transitions PENDING to APPROVED, DENIED, EXPIRED or CANCELLED. Treat APPROVED as authorization to create and deliver the presentation, not proof of verification: the SDK waits for an authenticated verifier outcome and verified receipt, reconnecting or polling authorized status after dropped events without duplicate authorization. On success, deliver only the minimum result and signed cryptographic receipt to the agent, with disclosure routed solely to the intended verifier. Define a bounded retention policy, timeout, multi-tab handling and restart recovery. Disable state transitions after a terminal state.

Build an in-app Developer Playground that runs the SDK against the same backend, shows a real PENDING to terminal trace and renders the exact working code example. Show the citizen approval alongside the agent but never show a credential to the model. The deterministic no-LLM workflow must function without API keys; external LLM demos are optional and clearly labeled when unavailable. Explain that a server-side broker is a trust boundary and do not claim end-to-end encryption unless it is implemented and tested.

Test actual SDK-to-server-to-wallet-to-result integration; correct-session SSE delivery; forbidden cross-session access; approve, deny, timeout and cancel; reconnect and duplicate requests; race between approvals; intent tampering and policy changes; receipt signature; correct MCP invocation; and absence of private data in agent output. Run npm run build, npm run test and browser E2E; report exact results and stop after C.
```

### Milestone D — Red-team arena and portable evidence

```text
You are the implementation agent for SETU v2. Implement milestone D after A–C pass. Inspect the existing code and instructions and run its checks before editing. Use only sandbox credentials, fictional institutions and isolated arena sessions. Do not send custom user prompts or credentials to an external model unless the user explicitly configures and consents to that provider.

Implement apps/server/src/arena/{attacks,runner,telemetry}.ts and apps/wallet/src/arena with six one-click attack fixtures: direct prompt injection, poisoned service description, silent scope creep, concurrent nonce replay, tampered disclosure digest, and post-approval intent modification. Provide a custom adversarial text input that is treated as untrusted data. Where a real configured model is available, execute and label the actual model path; with no key or exhausted quota, use an explicitly labeled deterministic sandbox agent that translates the chosen test fixture into attempted tool calls. A custom text entry without a model may exercise a documented deterministic input rule, but cannot be represented as proof that a model resisted arbitrary prompts. Never use the model response to decide policy. Exercise the real policy, signature, nonce and audit code, not hard-coded victory outcomes. Report the actual attempted action and outcome, including errors and unsuccessful experiments.

Show a split trace: untrusted input/attempt, actual rule and result, and independently checkable receipt/audit checkpoint. Include meaningful result codes CLAIM_OUT_OF_SCOPE, INTENT_HASH_MISMATCH, NONCE_ALREADY_USED, VERIFIER_NOT_TRUSTED and INVALID_DISCLOSURE as applicable. The custom-prompt runner needs isolated data, strict input limits, safe text rendering, timeout, rate limits and resource caps. Telemetry must be derived from persistent observed events: attempts, allowed and blocked policy decisions, detected sandbox disclosures to unauthorized recipients, and measured verification duration (define the start/end and aggregation). Treat an unobserved leak count as detected leaks in this instrumented sandbox, never as a universal guarantee. Document retention and reset behavior; do not fabricate numbers or latency.

Implement a downloadable JSON evidence bundle using packages/contracts/src/evidence.ts, apps/server/src/evidence/export.ts and a standalone verifier script. Include versioned canonical intent and hash; consent decision and signed receipt, assurance level and relevant public verification material; verification report and non-sensitive event details; signed checkpoint, chain links needed to verify inclusion, public key IDs and issuer/verifier public keys. Only include selected disclosures when the user explicitly consents to export them; an evidence summary without selected values should state the proofs it cannot independently recheck. Specify a trust-anchor input for the verifier: a key supplied inside a bundle is not proof of its own trust. The verifier checks algorithms against allowlists, signatures, hashes, chain linkage, relevant temporal and nonce data available offline, and prints exactly which assertions are proven versus unavailable (including live revocation). Avoid exporting private keys or undisclosed values; prevent audit data substitution, reordering and silent truncation relative to a trusted checkpoint. Document key rotation and the limit that a signed chain alone cannot prove the absence of unpublished events.

Test each attack against the real components, including a database-backed concurrent race with exactly one successful consumption, payload mutations, valid/tampered evidence and untrusted anchors, audit links, telemetry calculations and zero secret leakage to agent output or exported default evidence. Exercise the custom input with and without a configured model; unavailable models must not crash the rest of the app. Run npm run build, npm run test and browser E2E. Report actual results and stop after D.
```

### Milestone E — Judge experience, hardening and deployment preparation

```text
You are the implementation agent for SETU v2. Implement milestone E after A–D pass. Inspect repository instructions, package scripts, features and actual test status. Preserve all existing crypto, privacy and authorization tests; do not replace real evidence with mock counters. Deliver a coherent responsive interface and a reproducible sandbox deployment, with honest readiness and limitations.

Implement the five workspaces in the existing React apps: Citizen Wallet, Agent Execution Studio, Red-Team Arena, Verifier & Crypto Inspector and Developer SDK Playground. On desktop show a live wallet phone preview next to the selected execution or verifier workspace; on mobile provide an accessible single-column view with navigation. Use a restrained high-trust design, explicit consent hierarchy, clear pending/approved/denied states, readable type and keyboard/screen-reader support. Maintain EN/HI/OR for citizen-facing critical flows, visible synthetic-data labeling and the distinction between passkey device verification and UIDAI authentication. Ensure offline signature and revocation status remain separate. Audit responsive overflow, focus order, contrast, reduced-motion settings and failures at narrow widths.

Harden the Fastify server and deployment: per-route request-size/time limits, safe schema validation, authenticated sessions and CSRF protection where applicable, exact origin/CORS allowlists, restrictive CSP and security headers tested against actual app behavior, per-IP plus session-aware arena rate limits, secret redaction, bounded event subscriptions, expiry cleanup, and fail-closed trust and key configuration. Do not trust forwarded IP headers unless a known proxy is configured. Keep synthetic signing keys stable across restarts in a secured persistent store for the sandbox; use managed key storage and rotation as explicit production prerequisites. Configure SQLite only on persistent storage in single-writer/single-instance deployment; multi-instance replay protection needs a shared transactional database and is not guaranteed by separate local files. Document process restart, backups, dependency audits and incident response. No production claim without independent security, privacy, regulatory, operations and accessibility review.

Supply Dockerfile(s), .env.example, health/readiness endpoints and a deployment guide with one concrete frontend/backend hosting option and exact variables, build/start commands, persistent volume or shared DB requirements, CORS/CSP settings, TLS, secure WebAuthn origin/RP ID setup, and costs/availability as assumptions to check with providers. Include a repeatable local Docker or native startup path and public smoke script. A live URL requires actual provider credentials, domain/origin setup and successful deployment; if unavailable, document the blocker and do not invent a URL or claim “under 30 minutes” as a guarantee. A configured optional LLM must fail gracefully to the labeled deterministic sandbox when unavailable; no key should be required for the core policy demonstration.

Provide complete root commands npm run build, npm run test, npm run test:e2e and npm run test:replay, plus startup and public smoke steps that match the implemented scripts. Run them, run an accessibility browser audit where tools permit, and execute real same-nonce concurrent requests against the deployment configuration; record numerical outcomes and environment. Validate a positive consent, denial, replay, corrupted presentation, offline deferred status, SDK pause/resume and evidence verifier end to end. Produce a concise README/demo runbook and a three-minute script that branches honestly when hardware, network or optional model features are unavailable. Report exact results, known limitations and unresolved external launch decisions. Never label a sandbox deployment production-ready solely because automated tests pass.
```

## 7. Three-minute demo and pitch script

This is rehearsal choreography, conditional on A–E actually passing. Use a test phone and synthetic fixture; place a fallback recording or screenshots alongside, clearly labeled if the live system fails. Obtain a participant’s consent before inviting them to use a public demo; never ask for real credentials.

| Time | Speaker and action |
|---|---|
| 0:00–0:15 | “AI agents can find services for us, but they should not silently decide what identity data to hand over. This is SETU, a synthetic demonstration of citizen-controlled agent authorization.” Point to sandbox banner. |
| 0:15–0:35 | Choose BFSI pre-check. Show trusted insurer requesting only signed `age_over_18` and `state`; show the blocked broker’s broader request and exact policy reason. Do not imply a real lender or UIDAI connection. |
| 0:35–0:55 | Switch to Hindi. Play the reviewed consent text and point to visible requester, purpose, shared and hidden fields. “You can also read, navigate with keyboard, or deny without voice.” |
| 0:55–1:15 | Trigger passkey approval on the test device. Explain it verifies the local user on this device, not Aadhaar biometrics. Show a freshly bound request and the passkey success. If unavailable, demonstrate the clearly labeled lower-assurance software-key path. |
| 1:15–1:35 | In SDK playground start the agent. Show `WAITING_FOR_HUMAN`, approve on the wallet, then show receipt-driven resume. “The model sees a status and receipt, not the credential.” |
| 1:35–2:00 | Open arena, run a preset, then invite a judge to enter a short benign adversarial prompt from their phone on the actual deployed URL. Show input, policy rule, and evidence. If no model provider is configured, label deterministic mode; do not claim live LLM execution. |
| 2:00–2:20 | Show audit checkpoint and offline evidence verification, then modify a field and demonstrate failure. Explain that a signature alone cannot prove the log was not truncated; externally anchored checkpoints improve detection. |
| 2:20–2:40 | Briefly show offline challenge/response. Read both “Cryptographic Signature Valid” and “Live Revocation Status Deferred (Offline)”; local nonce use is not global replay protection. |
| 2:40–3:00 | “This is a synthetic prototype. An authorized UIDAI rail, independent security review, operations, accessibility validation and real-world adoption are future work. Our proposal is a reusable boundary where people approve what agents disclose.” |

### References and trust boundaries

- [RFC 9901, SD-JWT](https://www.rfc-editor.org/rfc/rfc9901.html); [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/); [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html); [MCP security practices](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices).
- [UIDAI Aadhaar Authentication and Offline Verification Regulations](https://www.uidai.gov.in/images/The_Aadhaar_Authentication_and_Offline_Verifications_Regulations_2021-_Clean_copy-30122025.pdf); [UIDAI Aadhaar Act](https://uidai.gov.in/en/aadhaar-act). These are starting references, not a legal opinion or permission to integrate. Confirm current UIDAI requirements, terms and approved technical flows with UIDAI and counsel.
