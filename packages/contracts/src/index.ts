import { z } from 'zod';
export * from './webauthn.js';

export const IdSchema = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/);
export const ClaimSchema = z.enum(['age_over_18', 'state', 'verified_resident_status', 'full_name', 'address', 'dob']);
export const PurposeSchema = z.enum(['insurance_discovery', 'loan_precheck', 'rental_onboarding', 'gig_onboarding', 'offline_eligibility']);
export type Claim = z.infer<typeof ClaimSchema>;
export type Purpose = z.infer<typeof PurposeSchema>;

const UniqueClaims = z.array(ClaimSchema).min(1).max(6).refine(
  (claims) => new Set(claims).size === claims.length,
  'Duplicate claims are not permitted',
);
const SortedClaims = UniqueClaims.refine(
  (claims) => claims.every((claim, index) => index === 0 || claims[index - 1] < claim),
  'Claims must be lexicographically sorted',
);
const IsoTime = z.string().datetime();
export const IntentSchema = z.object({
  version: z.literal('1'),
  requestId: IdSchema,
  holderId: IdSchema,
  verifierId: IdSchema,
  purpose: PurposeSchema,
  claims: SortedClaims,
  scenarioId: IdSchema,
  audience: z.string().url().max(512),
  issuedAt: IsoTime,
  expiresAt: IsoTime,
  nonce: z.string().min(22).max(256).regex(/^[A-Za-z0-9_-]+$/),
}).strict();
export type DisclosureIntent = z.infer<typeof IntentSchema>;

export const ServiceScenarioSchema = z.object({
  id: IdSchema,
  version: z.literal('1'),
  vertical: z.enum(['bfsi', 'housing', 'gig', 'offline']),
  title: z.string().min(1).max(120),
  purpose: PurposeSchema,
  requiredClaims: UniqueClaims,
  prohibitedClaims: z.array(ClaimSchema).max(6),
  trustedVerifierIds: z.array(IdSchema).min(1).max(100),
}).strict().superRefine((value, context) => {
  if (value.requiredClaims.some((claim) => value.prohibitedClaims.includes(claim))) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'Required and prohibited claims overlap' });
  }
});
export type ServiceScenario = z.infer<typeof ServiceScenarioSchema>;

export const RegistryEntrySchema = z.object({
  id: IdSchema,
  name: z.string().min(1).max(120),
  status: z.enum(['active', 'disabled']),
  audience: z.string().url().max(512),
  keyIds: z.array(IdSchema).max(20),
  permittedScopes: z.array(z.object({ purpose: PurposeSchema, claims: UniqueClaims }).strict()).max(10),
}).strict();
export type RegistryEntry = z.infer<typeof RegistryEntrySchema>;

export const PrivacyMinimizationMetricsSchema = z.object({
  baselineClaimSet: z.array(ClaimSchema).min(1).max(6),
  disclosedClaimSet: z.array(ClaimSchema).max(6),
  withheldCount: z.number().int().nonnegative(),
  withheldPercent: z.number().min(0).max(100),
  baselineDescription: z.string().min(1).max(300),
}).strict().superRefine((value, context) => {
  const baseline = new Set(value.baselineClaimSet);
  const disclosed = new Set(value.disclosedClaimSet);
  if (baseline.size !== value.baselineClaimSet.length || disclosed.size !== value.disclosedClaimSet.length ||
      [...disclosed].some((claim) => !baseline.has(claim)) ||
      value.withheldCount !== baseline.size - disclosed.size ||
      Math.abs(value.withheldPercent - 100 * value.withheldCount / baseline.size) > 0.01) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'Inconsistent minimization metric or baseline' });
  }
});
export type PrivacyMinimizationMetrics = z.infer<typeof PrivacyMinimizationMetricsSchema>;

export const AuditEventSchema = z.object({
  version: z.literal('1'),
  sequence: z.number().int().positive(),
  timestamp: IsoTime,
  event: z.enum(['INTENT_CREATED', 'POLICY_DENIED', 'PRESENTATION_ACCEPTED', 'PRESENTATION_REJECTED']),
  requestId: IdSchema,
  reasonCode: z.string().min(1).max(64).regex(/^[A-Z_]+$/),
  previousHash: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  hash: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
}).strict();
export type AuditEvent = z.infer<typeof AuditEventSchema>;
export const AuditCheckpointSchema = z.object({
  version: z.literal('1'),
  sequence: z.number().int().positive(),
  hash: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  keyId: IdSchema,
  signature: z.string().min(1).regex(/^[A-Za-z0-9_-]+$/),
}).strict();
export type AuditCheckpoint = z.infer<typeof AuditCheckpointSchema>;

export type VerificationStatus = 'VALID' | 'INVALID' | 'STATUS_DEFERRED';
export interface IdentityRailAdapter {
  readonly id: 'synthetic-sd-jwt' | 'uidai-aadhaar-vc' | 'openid4vp';
  readonly availability: 'active' | 'disabled';
  getCapabilities(): Promise<{ issue: boolean; present: boolean; verify: boolean; offline: boolean }>;
  getIssuerKeys(): Promise<{ jwks: { keys: Record<string, unknown>[] }; validUntil: string }>;
  issue(input: { holderPublicJwk: Record<string, unknown> }): Promise<{ credential: string }>;
  createPresentation(input: { credential: string; holderPrivateJwk: Record<string, unknown>; intent: DisclosureIntent }): Promise<{ presentation: string; format: string }>;
  verifyPresentation(input: { presentation: string; intent: DisclosureIntent }): Promise<{ status: VerificationStatus; reasonCodes: string[]; disclosedClaims: string[] }>;
}
