export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { migrate } = await import("./lib/db");
  const { ensureSetupToken, startWorker } = await import("./lib/worker");
  const n = await migrate();
  if (n) console.log(`database: applied ${n} migration(s)`);
  await ensureSetupToken();
  if (process.env.DASHBOARD_WORKER !== "0") startWorker();
}
