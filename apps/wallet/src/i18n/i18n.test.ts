import { describe, expect, it } from 'vitest';
import { catalogs, formatConsent, type Language } from './index';

describe('structured consent catalog', () => {
  it('has complete parallel text, claim and purpose catalogs in all supported languages', () => {
    for (const language of ['en', 'hi', 'or'] as Language[]) {
      const catalog = catalogs[language];
      expect(Object.keys(catalog).sort()).toEqual(Object.keys(catalogs.en).sort());
      expect(Object.keys(catalog.claims).sort()).toEqual(Object.keys(catalogs.en.claims).sort());
      expect(Object.keys(catalog.purposes).sort()).toEqual(Object.keys(catalogs.en.purposes).sort());
      for (const value of [...Object.values(catalog.claims), ...Object.values(catalog.purposes)]) expect(value.trim()).not.toBe('');
    }
  });

  it.each(['en', 'hi', 'or'] as Language[])('explains requester, purpose, shared, hidden and denial in %s', language => {
    const view = formatConsent(language, { requester: 'Demo verifier', purpose: 'insurance_discovery', shared: ['age_over_18', 'state'], hidden: ['full_name', 'address'], denial: 'CLAIM_OUT_OF_SCOPE' });
    expect(view.requester).toBe('Demo verifier');
    expect(view.purpose).toBe(catalogs[language].purposes.insurance_discovery);
    expect(view.shared).toContain(catalogs[language].claims.age_over_18);
    expect(view.hidden).toContain(catalogs[language].claims.address);
    expect(view.denial).toBe(catalogs[language].policyDenial);
    expect(view.speech).toContain(view.denial);
    expect(formatConsent(language, { requester: '', purpose: '', shared: [], hidden: [], denial: 'VERIFIER_NOT_TRUSTED' }).denial).toBe(catalogs[language].untrustedDenial);
  });
});
