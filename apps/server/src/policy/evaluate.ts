import { IntentSchema, PrivacyMinimizationMetricsSchema, type Claim, type DisclosureIntent, type PrivacyMinimizationMetrics } from '@setu/contracts';
import { SCENARIOS, VERIFIERS } from './scenarios.js';

export type PolicyDecision = { allowed: boolean; code: 'ALLOWED' | 'VERIFIER_NOT_TRUSTED' | 'CLAIM_OUT_OF_SCOPE' | 'INVALID_INTENT' | 'INTENT_EXPIRED' };

export function evaluatePolicy(input: DisclosureIntent, now = Date.now()): PolicyDecision {
  const parsed = IntentSchema.safeParse(input);
  if (!parsed.success) return { allowed: false, code: 'INVALID_INTENT' };
  const intent = parsed.data;
  if (Date.parse(intent.issuedAt) > now || Date.parse(intent.expiresAt) <= now || Date.parse(intent.expiresAt) <= Date.parse(intent.issuedAt)) {
    return { allowed: false, code: 'INTENT_EXPIRED' };
  }
  const verifier = VERIFIERS.find((item) => item.id === intent.verifierId);
  const scenario = SCENARIOS.find((item) => item.id === intent.scenarioId);
  if (!verifier || verifier.status !== 'active' || !scenario || !scenario.trustedVerifierIds.includes(verifier.id) || verifier.audience !== intent.audience) {
    return { allowed: false, code: 'VERIFIER_NOT_TRUSTED' };
  }
  const scope = verifier.permittedScopes.find((item) => item.purpose === intent.purpose);
  if (scenario.purpose !== intent.purpose || !scope || intent.claims.some((claim) => !scope.claims.includes(claim) || !scenario.requiredClaims.includes(claim)) || scenario.requiredClaims.some((claim) => !intent.claims.includes(claim))) {
    return { allowed: false, code: 'CLAIM_OUT_OF_SCOPE' };
  }
  return { allowed: true, code: 'ALLOWED' };
}

export function computeMinimization(disclosedClaimSet: Claim[]): PrivacyMinimizationMetrics {
  const baselineClaimSet: Claim[] = ['age_over_18', 'state', 'verified_resident_status', 'full_name', 'address', 'dob'];
  const withheldCount = baselineClaimSet.length - new Set(disclosedClaimSet).size;
  return PrivacyMinimizationMetricsSchema.parse({
    baselineClaimSet, disclosedClaimSet, withheldCount,
    withheldPercent: 100 * withheldCount / baselineClaimSet.length,
    baselineDescription: 'Illustrative six-field synthetic collection baseline, not an industry measurement',
  });
}
