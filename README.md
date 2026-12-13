# SETU — Milestone B synthetic trust sandbox

**Synthetic Sandbox Credentials — NO REAL AADHAAR DATA USED.** This local, single-user engineering demonstration uses fictional issuers, institutions and attributes. It is not connected to UIDAI, Aadhaar VC, OpenID4VP, a real identity provider or a financial institution. An issuer-signed synthetic `age_over_18` is not a real eligibility check.

## Run locally

Use Node.js **22.13–22.x** (tested on 22.19.0) and npm. `node:sqlite` emits Node's experimental-feature warning. No external keys or native database build are needed.

```sh
npm ci
npm run build
npm run test
npm run dev
```

Open the wallet at <http://localhost:5173> and the verifier inspector at <http://localhost:5174>. The backend listens on `127.0.0.1:3000`; its readiness endpoint is <http://127.0.0.1:3000/health/ready>. Use **localhost**, not the numeric address, for the wallet: the default WebAuthn relying-party ID is `localhost` and the expected origin is exactly `http://localhost:5173`. To change this intentionally, configure `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` together and use a valid HTTPS origin (localhost is allowed for local development). Changing RP ID can make existing passkeys unusable. `DEMO_MODE` defaults to `true`; any other value fails closed. `DATABASE_PATH` defaults to `./setu-demo.sqlite` relative to the server process working directory. `.env.example` is documentation: set environment variables in your shell; the app does not automatically load that file. The Vite proxies assume backend port 3000. Stop the processes with Ctrl+C.

In the wallet, register a device passkey, choose a scenario, review the requester, purpose, shared and hidden attributes, and approve or deny. If the browser does not expose WebAuthn, a clearly labeled software-key sandbox path is offered; a failed or cancelled passkey ceremony never triggers a fallback. The broker button requests forbidden attributes and is blocked. English, Hindi and Odia text and optional system speech are available; missing voices are reported. These translations are drafts and require native-language review before publication.

The credential can stay in memory or be encrypted in local storage. The encrypted envelope uses a random AES-256-GCM data key, separately wrapped with a passphrase key derived using WebCrypto PBKDF2-SHA256 with 600,000 iterations and a random salt. PBKDF2 is not memory-hard. Never reuse a weak passphrase; forgetting it loses access. The non-extractable holder private key remains in the current browser session and is not persisted by the vault, so after a reload an unlocked stored credential cannot be presented without its original key; issue a fresh synthetic credential. A passkey does not unlock this vault. The demo is not an encrypted persistent wallet with key recovery.

## Offline QR walk-through

1. While online, obtain a synthetic credential in the wallet and keep the page open so its temporary holder key remains in memory. Open the verifier inspector and pin the displayed synthetic issuer JWKS from a trusted connection.
2. In the inspector's **Offline verifier QR**, create a temporary verifier device and separately convey its registry snapshot to the wallet over a trusted channel. The wallet never treats a key inside a scanned QR as a trust anchor. For this demo, manually paste the snapshot; the verifier device key disappears on reload.
3. Generate the signed, two-minute verifier challenge. Paste its payload or upload an image of its QR into the wallet, verify it, review the exact claims, then use **Approve offline disclosure**. The wallet produces a signed holder-bound response QR and a copyable payload.
4. Paste or upload the response in the verifier. It checks the pinned issuer key and holder-bound disclosure, then records the nonce in its local IndexedDB. It separately displays **Cryptographic Signature Valid** and **Live Revocation Status Deferred (Offline)** with the key-cache timestamp. Reusing a nonce on that device is rejected.

The offline action is an explicit manual approval and holder-key signature; it is **not WebAuthn user verification** and does not contact the online server or consume a server WebAuthn challenge. Independently disconnected devices cannot coordinate global replay protection or check live revocation. The verifier clock and freshness of separately pinned snapshots are assumptions. QR data is visible to nearby scanners. The two pages must already be loaded before disconnection; no offline app shell is implemented.

## Security boundary and verification

The online demo validates real SD-JWT issuer and disclosure signatures, holder `kb+jwt` binding (`typ`, `aud`, `nonce`, `iat` and `sd_hash`), exact claim scope, and an intent-bound device approval before issuance and verification. The browser retains the holder private key. WebAuthn registration and assertion credentials, counters, challenges and lower-assurance approval records use local SQLite. A passkey verifies the user at the device level; it neither proves the authenticator displayed the intent nor constitutes UIDAI biometric authentication. The software fallback requires a real signature, but a server cannot independently prove the browser's statement that WebAuthn is unavailable.

Hashed nonces and intent hashes use unique SQLite constraints. A conditional update and the success audit event occur in the same transaction. The replay suite starts eight processes against one shared database. Signed audit checkpoints use a separate ephemeral key and contain no credential values; an independently pinned key and external checkpoint witness would be needed to establish trust and detect truncation. Issuer and audit keys regenerate on server restart. UIDAI and OpenID4VP adapters are typed, disabled stubs returning `NOT_IMPLEMENTED`.

This is a **local sandbox**, not a production identity or consent system. There is no account authentication; the locally stored session ID is a bearer value and a local attacker can impersonate a session or assert WebAuthn unavailability. Do not expose the service publicly or use real data. No production key management, live revocation, multi-host replay guarantee, security audit, accessibility certification or regulatory authorization is claimed.

`npm run test:e2e` runs the Playwright Chromium virtual-authenticator spec. It requires an installed compatible Chromium browser or an explicit executable path in `SETU_CHROMIUM`; set `PLAYWRIGHT_BROWSERS_PATH`, temporary directories, and browser profile directories as needed for your environment. A virtual authenticator is not a physical biometric-device test.
