import { loadConfig, loadSecret } from './config.js';
import { startApp } from './app.js';

try {
  const cfg = loadConfig();
  const app = await startApp(cfg, loadSecret(cfg));
  console.log(`maze       ${app.world.url('www')}  (listening on ${cfg.host}:${app.port})`);
  console.log(`dashboard  http://localhost:${app.dashPort}`);
  // A log is no place for a token: it is only shown to somebody at a terminal.
  if (!app.access.hash) console.log(process.stdout.isTTY ? `token      ${app.access.issue()}  (shown only now; "npm run token" makes a new one)` : 'No dashboard token yet: run "node src/token.js" in this folder');
  for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => app.close().then(() => process.exit(0)));
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
