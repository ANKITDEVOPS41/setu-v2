import { en } from './en';
import { hi } from './hi';
import { or } from './or';

export const catalogs = { en, hi, or };
export type Language = keyof typeof catalogs;
export type ClaimName = keyof typeof en.claims;
export type PurposeName = keyof typeof en.purposes;
export const speechLanguage: Record<Language, string> = { en: 'en-IN', hi: 'hi-IN', or: 'or-IN' };

/** Structured, fixed templates: values are rendered as text and cannot change the intent. */
export function formatConsent(language: Language, input: { requester: string; purpose: string; shared: string[]; hidden: string[]; denial?: string }) {
  const catalog = catalogs[language];
  const claim = (name: string) => catalog.claims[name as ClaimName] ?? name;
  const purpose = catalog.purposes[input.purpose as PurposeName] ?? input.purpose;
  const denial = input.denial === 'CLAIM_OUT_OF_SCOPE' ? catalog.policyDenial : input.denial === 'VERIFIER_NOT_TRUSTED' ? catalog.untrustedDenial : catalog.genericDenial;
  return {
    requester: input.requester,
    purpose,
    shared: input.shared.length ? input.shared.map(claim).join(', ') : catalog.none,
    hidden: input.hidden.length ? input.hidden.map(claim).join(', ') : catalog.noHidden,
    denial,
    speech: `${catalog.requester}: ${input.requester}. ${catalog.purpose}: ${purpose}. ${catalog.shared}: ${input.shared.length ? input.shared.map(claim).join(', ') : catalog.none}. ${catalog.hidden}: ${input.hidden.length ? input.hidden.map(claim).join(', ') : catalog.noHidden}.${input.denial ? ` ${catalog.denied}: ${denial}` : ''}`,
  };
}
