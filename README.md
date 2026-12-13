# SETU — Milestone A synthetic trust sandbox

**Synthetic Sandbox Credentials — NO REAL AADHAAR DATA USED.** This is a local, single-user engineering demonstration with fictional issuers, institutions and attributes. It is not connected to UIDAI, Aadhaar VC, OpenID4VP, a real identity provider or any financial institution. The issuer-signed `age_over_18` is a synthetic assertion, not an actual age or eligibility check.

## Run locally

Use Node.js **22.13–22.x** (verified on 22.19.0) and npm. The SQLite module is built into Node 22 and currently emits Node's experimental-feature warning. No external API keys or native database build are required.

```sh
npm ci
npm run build
npm run test
npm run dev
```

Open the wallet at <http://127.0.0.1:5173> and the verifier inspector at <http://127.0.0.1:5174>. The backend listens only on `127.0.0.1:3000`; check it with:

```sh
curl --fail http://127.0.0.1:3000/health/ready
```

`DEMO_MODE` defaults to `true`; setting it to anything else fails closed. `PORT` defaults to `3000`, and `DATABASE_PATH` defaults to `./setu-demo.sqlite` relative to the server process working directory. Environment variables in `.env.example` are examples; the application reads actual process environment variables and does not automatically load `.env`. The default Vite proxies assume port 3000. Stop all processes with Ctrl+C.

The wallet presents financial eligibility, rental/gig onboarding and offline eligibility metadata. Select a scenario, review the requested claims, then approve or dismiss. The broker button attempts a forbidden scope and should receive `CLAIM_OUT_OF_SCOPE`. The third scenario is online metadata only; offline QR is not implemented. The inspector shows the fictional registry, issuer public key and signed audit records.

## What is implemented

- A synthetic issuer signs Ed25519 SD-JWT credentials with selective disclosures. The browser creates an ephemeral, non-extractable holder key, selects only approved claims and signs a nonce- and audience-bound `kb+jwt`. The verifier checks signatures, issuer trust, issuer-signed holder key, disclosure digests, exact claim scope, `typ`, `aud`, `nonce`, `iat` and `sd_hash`.
- Versioned Zod contracts and deterministic registry/purpose/claim policy; RFC 8785 canonical JSON and SHA-256 bind a request's intent. The illustrated minimization percentage compares field counts against a named six-field synthetic baseline and is not an industry statistic.
- Node SQLite stores hashed nonces and intent hashes under real unique constraints. Conditional update and successful audit append occur together in a `BEGIN IMMEDIATE` transaction. The replay suite starts eight separate processes against one SQLite database and asserts one winner.
- Audit events contain a server-generated request ID, event type, reason, time and chain hashes; they exclude credentials, attribute values and private keys. Each checkpoint is Ed25519-signed by a separate ephemeral audit key. Inspecting a checkpoint's supplied public key is not the same as independently establishing trust; chain signatures cannot prove log completeness or prevent operator truncation without an independently retained or witnessed checkpoint.
- UIDAI and OpenID4VP adapters are typed, disabled stubs returning `NOT_IMPLEMENTED`. Registration, authorization, official technical onboarding, conformance and security review are prerequisites for real integration.

## Boundaries and limitations

This is a **local sandbox**, not a production consent or identity system. The API has no account authentication; its first-holder binding and on-screen approval are local demo behavior, not proof of authenticated human consent. Anyone with local API access and a pending intent can race to bind a holder key. Do not expose the service to a public network or use real data. The demo creates fresh issuer and audit keys on each server start, so outstanding credentials fail after restart and checkpoint key continuity is not established. The SQLite file is suitable only for a single host with one shared database, not a distributed deployment or a global replay guarantee. No encryption-at-rest vault, WebAuthn/passkey, voice, offline QR, agent SDK, public arena, real revocation, or production hardening is implemented in Milestone A.

Credential generation happens only after the browser's explicit demo approval, but the server cannot independently prove that approval. The private holder key stays in browser memory and is not sent to the API. Browser Ed25519/WebCrypto support is required. Protecting against a compromised browser or malicious scripts requires later security work. All signing material in this demo is ephemeral and unsuitable for production.

API endpoints: `GET /health/ready`, `GET /api/scenarios`, `GET /api/verifiers`, `GET /api/issuer/jwks`, `GET /api/audit`, and `POST /api/demo/{request,issue,verify}`. Request bodies are validated and limited. The server intentionally does not write raw request bodies, tokens, or credentials to logs.
