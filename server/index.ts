import { createApp, DEFAULT_DEV_ADMIN_PASSWORD } from './app.js';

const PORT = Number(process.env.PORT ?? 3080);
const HOST = process.env.HOST ?? '127.0.0.1';

async function main(): Promise<void> {
  const { server, pqc, close } = await createApp();

  server.listen(PORT, HOST, () => {
    console.log(`[outerheaven] v2.0.0 listening on http://${HOST}:${PORT}`);
    console.log(
      `[outerheaven] CNSA 2.0 signer active: ML-DSA-87 (FIPS 204) + SHA-384 | key=${pqc.keyFingerprint}`
    );
    if (!process.env.OUTERHEAVEN_ADMIN_PASSWORD && !process.env.AIRENDER_ADMIN_PASSWORD) {
      console.log(
        `[outerheaven] Dev admin seed: admin@airender.local / ${DEFAULT_DEV_ADMIN_PASSWORD}`
      );
    }
  });

  const shutdown = async () => {
    await close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[outerheaven] fatal startup error:', err);
  process.exit(1);
});
