'use strict';
const path = require('path');
const { createApp } = require('./app');

const PORT = Number(process.env.PORT) || 3000;
// Bind to localhost by default: evidence files are sensitive. Set HOST=0.0.0.0 only with Microsoft sign-in configured.
const HOST = process.env.HOST || '127.0.0.1';
const DATA_DIR = process.env.DATA_DIR || path.resolve(__dirname, '..', 'data');

const DATABASE_URL = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
const app = createApp({ dataDir: DATA_DIR, databaseUrl: DATABASE_URL });

const server = app.listen(PORT, HOST, () => {
  console.log(`IT ControlLens running at http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
  console.log(DATABASE_URL ? 'Storage: Postgres (DATABASE_URL)' : `Storage: JSON files in ${DATA_DIR}`);
  console.log(app.locals.sso.enabled ? 'Sign-in: Microsoft Entra ID (allowed domains: ' + [...app.locals.sso.allowedDomains].join(', ') + ')'
    : app.locals.local.enabled ? `Sign-in: admin account ${app.locals.local.commonPassword ? '+ common password for people on the Users & Access page' : 'only'}`
    : 'Sign-in: off (set ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET to require Microsoft sign-in)');
  if (HOST !== '127.0.0.1' && HOST !== 'localhost' && !app.locals.sso.enabled && !app.locals.local.enabled) {
    console.warn('WARNING: server is reachable from the network without sign-in configured.');
  }
});

async function shutdown() {
  server.close();
  await app.locals.store.flush();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
