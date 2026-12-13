import { z } from 'zod';
import { IntentSchema } from './index.js';

const SessionId = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const ChallengeId = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const IntentHash = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
// Deferred to avoid a runtime initialization cycle when the package re-exports this module.
const DeferredIntent = z.lazy(() => IntentSchema);

export const WebAuthnRegistrationOptionsRequestSchema = z.object({ sessionId: SessionId }).strict();
export const WebAuthnRegistrationVerificationRequestSchema = z.object({
  sessionId: SessionId, challengeId: ChallengeId, response: z.unknown(),
}).strict();
export const WebAuthnAssertionOptionsRequestSchema = z.object({
  sessionId: SessionId, intent: DeferredIntent, intentHash: IntentHash,
}).strict();
export const WebAuthnAssertionVerificationRequestSchema = z.object({
  sessionId: SessionId, challengeId: ChallengeId, intent: DeferredIntent,
  intentHash: IntentHash, response: z.unknown(),
}).strict();
export const ApprovalAssuranceSchema = z.enum(['WEBAUTHN_USER_VERIFIED', 'SOFTWARE_KEY_SANDBOX']);
export const ApprovalReceiptSchema = z.object({
  version: z.literal('1'), requestId: z.string().min(1), intentHash: IntentHash,
  assurance: ApprovalAssuranceSchema, approvedAt: z.string().datetime(), expiresAt: z.string().datetime(),
}).strict();
export type ApprovalReceipt = z.infer<typeof ApprovalReceiptSchema>;
