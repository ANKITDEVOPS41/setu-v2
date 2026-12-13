import { Repository } from '../src/storage/repository.js';
import type { DisclosureIntent } from '@setu/contracts';

const store = new Repository(process.env.REPLAY_DB!);
process.send?.({ ready: true });
process.on('message', (message: { intent: DisclosureIntent; intentHash: string }) => {
  try {
    const result = store.consume(message.intent, message.intentHash);
    process.send?.({ ok: result.ok, code: result.code }, () => { store.close(); process.exit(0); });
  } catch (error) {
    process.send?.({ error: String(error) }, () => { store.close(); process.exit(1); });
  }
});
