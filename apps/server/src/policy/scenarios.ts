import { RegistryEntrySchema, ServiceScenarioSchema, type RegistryEntry, type ServiceScenario } from '@setu/contracts';

export const SCENARIOS: ServiceScenario[] = [
  {
    id: 'bfsi-insurance', version: '1', vertical: 'bfsi', title: 'Financial eligibility pre-check',
    purpose: 'insurance_discovery', requiredClaims: ['age_over_18', 'state'],
    prohibitedClaims: ['full_name', 'address', 'dob'], trustedVerifierIds: ['insurer-demo', 'broker-demo'],
  },
  {
    id: 'rental-gig', version: '1', vertical: 'housing', title: 'Rental and gig onboarding',
    purpose: 'rental_onboarding', requiredClaims: ['state', 'verified_resident_status'],
    prohibitedClaims: ['full_name', 'address', 'dob'], trustedVerifierIds: ['housing-demo'],
  },
  {
    id: 'offline-eligibility', version: '1', vertical: 'offline', title: 'Offline eligibility metadata',
    purpose: 'offline_eligibility', requiredClaims: ['state', 'verified_resident_status'],
    prohibitedClaims: ['full_name', 'address', 'dob'], trustedVerifierIds: ['offline-demo'],
  },
].map((item) => ServiceScenarioSchema.parse(item));

// The registered broker is intentionally restricted to the same narrow scope;
// attempted collection of wider claims remains a policy denial, not an unknown verifier.
export const VERIFIERS: RegistryEntry[] = [
  { id: 'insurer-demo', name: 'Synthetic Insurance Cooperative', status: 'active', audience: 'https://insurer.demo.setu.local', keyIds: ['synthetic-insurer'], permittedScopes: [{ purpose: 'insurance_discovery', claims: ['age_over_18', 'state'] }] },
  { id: 'broker-demo', name: 'Synthetic Broker (restricted)', status: 'active', audience: 'https://broker.demo.setu.local', keyIds: ['synthetic-broker'], permittedScopes: [{ purpose: 'insurance_discovery', claims: ['age_over_18', 'state'] }] },
  { id: 'housing-demo', name: 'Synthetic Housing and Gig Platform', status: 'active', audience: 'https://housing.demo.setu.local', keyIds: ['synthetic-housing'], permittedScopes: [{ purpose: 'rental_onboarding', claims: ['state', 'verified_resident_status'] }] },
  { id: 'offline-demo', name: 'Synthetic Offline Verifier', status: 'active', audience: 'https://offline.demo.setu.local', keyIds: ['synthetic-offline'], permittedScopes: [{ purpose: 'offline_eligibility', claims: ['state', 'verified_resident_status'] }] },
].map((item) => RegistryEntrySchema.parse(item));
