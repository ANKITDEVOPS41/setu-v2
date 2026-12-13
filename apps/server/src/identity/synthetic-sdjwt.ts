import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { SdJwtInstance } from '@sd-jwt/core';
import { digest, generateSalt } from '@sd-jwt/crypto-nodejs';
import { importJWK, jwtVerify, type JWK } from 'jose';
import { IntentSchema, type DisclosureIntent, type IdentityRailAdapter } from '@setu/contracts';

const ISSUER = 'https://setu.local/synthetic-issuer';
const ALGORITHM = 'EdDSA';
const CLAIMS = {
  age_over_18: true,
  state: 'Odisha',
  verified_resident_status: true,
  full_name: 'Synthetic Citizen',
  address: 'Synthetic Address',
  dob: '1995-01-01',
};

function publicEd25519Jwk(value: Record<string, unknown>): JWK {
  // Do not accept a private or symmetric key in an issuer API request or cnf.
  if (value.kty !== 'OKP' || value.crv !== 'Ed25519' || typeof value.x !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(value.x) || 'd' in value || 'k' in value) {
    throw new Error('Invalid Ed25519 public JWK');
  }
  return { kty: 'OKP', crv: 'Ed25519', x: value.x };
}

function sha256Base64url(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('base64url');
}

function publicKeyFromJwk(jwk: JWK): KeyObject {
  return createPublicKey({ key: jwk as import('node:crypto').JsonWebKey, format: 'jwk' });
}

function createCore(privateKey: KeyObject, publicKey: KeyObject): SdJwtInstance<Record<string, unknown>> {
  return new SdJwtInstance<Record<string, unknown>>({
    hasher: (data, algorithm) => {
      if (algorithm !== 'sha-256') throw new Error('Unsupported disclosure hash');
      return digest(data, algorithm);
    },
    hashAlg: 'sha-256',
    allowedDisclosureHashAlgorithms: ['sha-256'],
    // This helper emits hex characters, so 32 characters provide 128 bits.
    saltGenerator: () => generateSalt(32),
    signer: (data) => sign(null, Buffer.from(data), privateKey).toString('base64url'),
    verifier: (data, signature) => verify(null, Buffer.from(data), publicKey, Buffer.from(signature, 'base64url')),
    signAlg: ALGORITHM,
    kbVerifier: (data, signature, payload) => {
      const cnf = payload.cnf;
      if (!cnf || typeof cnf !== 'object' || !cnf.jwk) return false;
      try {
        const holderKey = publicKeyFromJwk(publicEd25519Jwk(cnf.jwk as Record<string, unknown>));
        return verify(null, Buffer.from(data), holderKey, Buffer.from(signature, 'base64url'));
      } catch {
        return false;
      }
    },
  });
}

/** Sandbox issuer and verifier. The generated issuer key exists only in this process. */
export class SyntheticSDJWTAdapter implements IdentityRailAdapter {
  readonly id = 'synthetic-sd-jwt' as const;
  readonly availability = 'active' as const;
  private readonly issuerPrivateKey: KeyObject;
  private readonly issuerPublicKey: KeyObject;
  private readonly publicJwk: JWK;
  private readonly keyId: string;
  private readonly core: SdJwtInstance<Record<string, unknown>>;

  constructor() {
    const keys = generateKeyPairSync('ed25519');
    this.issuerPrivateKey = keys.privateKey;
    this.issuerPublicKey = keys.publicKey;
    const jwk = keys.publicKey.export({ format: 'jwk' }) as JWK;
    this.keyId = `synthetic-${sha256Base64url(jwk.x!).slice(0, 16)}`;
    this.publicJwk = { ...jwk, alg: ALGORITHM, kid: this.keyId, use: 'sig' };
    this.core = createCore(this.issuerPrivateKey, this.issuerPublicKey);
  }

  static async create(): Promise<SyntheticSDJWTAdapter> {
    return new SyntheticSDJWTAdapter();
  }

  async getCapabilities() {
    return { issue: true, present: true, verify: true, offline: false };
  }

  async getIssuerKeys() {
    return { jwks: { keys: [this.publicJwk as Record<string, unknown>] }, validUntil: new Date(Date.now() + 3600_000).toISOString() };
  }

  async issue(input: { holderPublicJwk: Record<string, unknown> }): Promise<{ credential: string }> {
    const holder = publicEd25519Jwk(input.holderPublicJwk);
    // Parsing the key also rejects a malformed public point/encoding.
    publicKeyFromJwk(holder);
    const iat = Math.floor(Date.now() / 1000);
    const credential = await this.core.issue(
      { iss: ISSUER, iat, exp: iat + 3600, cnf: { jwk: holder }, ...CLAIMS },
      { _sd: Object.keys(CLAIMS) as (keyof typeof CLAIMS)[] },
      { header: { kid: this.keyId } },
    );
    return { credential };
  }

  /** Use only inside a trusted holder process; browser callers sign locally and never send a private key. */
  async createPresentation(input: { credential: string; holderPrivateJwk: Record<string, unknown>; intent: DisclosureIntent }) {
    const intent = IntentSchema.parse(input.intent);
    const holderPrivate = createPrivateKey({ key: input.holderPrivateJwk as import('node:crypto').JsonWebKey, format: 'jwk' });
    const presenting = createCore(this.issuerPrivateKey, this.issuerPublicKey);
    presenting.config({
      kbSignAlg: ALGORITHM,
      kbSigner: (data) => sign(null, Buffer.from(data), holderPrivate).toString('base64url'),
    });
    const frame = Object.fromEntries(intent.claims.map((name) => [name, true]));
    const presentation = await presenting.present(input.credential, frame, {
      kb: { payload: { iat: Math.floor(Date.now() / 1000), aud: intent.audience, nonce: intent.nonce } },
    });
    return { presentation, format: 'sd-jwt+kb' };
  }

  async verifyPresentation(input: { presentation: string; intent: DisclosureIntent }) {
    try {
      const intent = IntentSchema.parse(input.intent);
      if (input.presentation.length > 32768) throw new Error('Presentation too large');
      const parts = input.presentation.split('~');
      if (parts.length < 3 || !parts[0] || !parts.at(-1) || parts.slice(1, -1).some((d) => !d)) throw new Error('Missing key binding or disclosure');
      const issuerJwt = parts[0];
      const bindingJwt = parts.at(-1)!;
      const disclosures = parts.slice(1, -1);
      const { payload: issuerPayload, protectedHeader: issuerHeader } = await jwtVerify(issuerJwt, await importJWK(this.publicJwk, ALGORITHM), {
        algorithms: [ALGORITHM], issuer: ISSUER, requiredClaims: ['iss', 'iat', 'exp', 'cnf'],
      });
      if (issuerHeader.kid !== this.keyId || issuerPayload._sd_alg !== 'sha-256' || !Array.isArray(issuerPayload._sd)) throw new Error('Untrusted issuer or hash');
      if (!issuerPayload.cnf || typeof issuerPayload.cnf !== 'object' || !('jwk' in issuerPayload.cnf) ||
          !issuerPayload.cnf.jwk || typeof issuerPayload.cnf.jwk !== 'object') throw new Error('Missing holder key');
      const holder = publicEd25519Jwk(issuerPayload.cnf.jwk as Record<string, unknown>);
      const { payload: kb, protectedHeader: kbHeader } = await jwtVerify(bindingJwt, await importJWK(holder, ALGORITHM), {
        algorithms: [ALGORITHM], audience: intent.audience, requiredClaims: ['iat', 'aud', 'nonce', 'sd_hash'], maxTokenAge: '5m',
      });
      const unsignedPart = `${parts.slice(0, -1).join('~')}~`;
      if (kbHeader.typ !== 'kb+jwt' || kb.nonce !== intent.nonce || kb.sd_hash !== sha256Base64url(unsignedPart) ||
          typeof kb.iat !== 'number' || kb.iat > Math.floor(Date.now() / 1000) + 30) throw new Error('Invalid holder binding');
      const allowedDigests = new Set(issuerPayload._sd);
      if (allowedDigests.size !== issuerPayload._sd.length) throw new Error('Duplicate issuer digest');
      const names = new Set<string>();
      for (const disclosure of disclosures) {
        if (!/^[A-Za-z0-9_-]+$/.test(disclosure) || !allowedDigests.has(sha256Base64url(disclosure))) throw new Error('Invalid disclosure digest');
        const bytes = Buffer.from(disclosure, 'base64url');
        if (bytes.toString('base64url') !== disclosure) throw new Error('Noncanonical disclosure');
        const decoded = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
        if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[0] !== 'string' || typeof decoded[1] !== 'string' || names.has(decoded[1])) throw new Error('Invalid disclosure');
        names.add(decoded[1]);
      }
      if (names.size !== intent.claims.length || intent.claims.some((claim) => !names.has(claim))) throw new Error('Unexpected disclosed claims');
      // Core verification independently rechecks issuer signature, digests and holder binding.
      const result = await this.core.verify(input.presentation, {
        keyBindingNonce: intent.nonce, expectedKeyBindingAudience: intent.audience, keyBindingMaxAgeSeconds: 300,
        requiredClaimKeys: intent.claims, allowedIssuerAlgorithms: [ALGORITHM], allowedKeyBindingAlgorithms: [ALGORITHM], expectedIssuer: ISSUER,
      });
      if (!result.kb) throw new Error('Missing holder binding');
      return { status: 'VALID' as const, reasonCodes: [], disclosedClaims: [...names].sort() };
    } catch {
      return { status: 'INVALID' as const, reasonCodes: ['INVALID_DISCLOSURE'], disclosedClaims: [] };
    }
  }
}
