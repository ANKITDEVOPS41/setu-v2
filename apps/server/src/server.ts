import { createApp } from './app.js';

if ((process.env.DEMO_MODE ?? 'true') !== 'true') {
  throw new Error('Only DEMO_MODE=true is implemented; production identity rails are unavailable.');
}
const { app } = createApp({ databasePath: process.env.DATABASE_PATH ?? './setu-demo.sqlite', rpId: process.env.WEBAUTHN_RP_ID, origin: process.env.WEBAUTHN_ORIGIN });
const port = Number(process.env.PORT ?? 3000);
await app.listen({ host: '127.0.0.1', port });
process.stdout.write(`SETU synthetic sandbox listening at http://127.0.0.1:${port}\n`);
