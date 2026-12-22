'use strict';
const path = require('path');
const { createFileRepository } = require('./file');
const { createPostgresRepository } = require('./postgres');

/**
 * Picks the storage backend:
 *  - DATABASE_URL (or POSTGRES_URL, as set by Vercel's Neon/Postgres integration) -> Postgres
 *  - otherwise JSON files in dataDir (local development / single server)
 * On Vercel without a database the file store cannot work (read-only, ephemeral disk), so we
 * return null and the API answers 503 with setup instructions instead of silently losing data.
 */
function createRepository({ databaseUrl, dataDir, serverless } = {}) {
  if (databaseUrl) return createPostgresRepository({ connectionString: databaseUrl });
  if (serverless) return null;
  return createFileRepository(dataDir || path.resolve(__dirname, '..', '..', 'data'));
}

module.exports = { createRepository };
