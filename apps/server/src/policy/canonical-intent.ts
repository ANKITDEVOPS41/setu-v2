import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { IntentSchema, type DisclosureIntent } from '@setu/contracts';

export function makeIntentHash(value: DisclosureIntent): string {
  const intent = IntentSchema.parse(value);
  const json = canonicalize(intent);
  if (!json) throw new Error('Invalid canonical intent');
  return createHash('sha256').update('SETU-INTENT-V1\0', 'utf8').update(json, 'utf8').digest('base64url');
}
