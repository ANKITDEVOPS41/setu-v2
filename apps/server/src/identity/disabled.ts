import type { IdentityRailAdapter } from '@setu/contracts';

abstract class DisabledAdapter implements IdentityRailAdapter {
  abstract readonly id: 'uidai-aadhaar-vc' | 'openid4vp';
  readonly availability = 'disabled' as const;
  async getCapabilities() { return { issue: false, present: false, verify: false, offline: false }; }
  async getIssuerKeys(): Promise<never> { throw new Error('NOT_IMPLEMENTED'); }
  async issue(): Promise<never> { throw new Error('NOT_IMPLEMENTED'); }
  async createPresentation(): Promise<never> { throw new Error('NOT_IMPLEMENTED'); }
  async verifyPresentation(): Promise<never> { throw new Error('NOT_IMPLEMENTED'); }
}

export class UIDAIAadhaarVCAdapter extends DisabledAdapter { readonly id = 'uidai-aadhaar-vc' as const; }
export class OpenID4VPAdapter extends DisabledAdapter { readonly id = 'openid4vp' as const; }
