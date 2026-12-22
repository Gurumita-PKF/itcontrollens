'use strict';
/*
 * Vercel serverless entry point. vercel.json rewrites /api/* and /auth/* here; static files
 * (client/: login page, scripts, styles - no data) are served by Vercel's CDN. The app page itself
 * (server/views/app.html) is only served by this function, after the Microsoft sign-in check.
 *
 * Environment variables (Vercel project -> Settings -> Environment Variables):
 *   DATABASE_URL          Postgres connection string (added by the Neon integration)
 *   ENTRA_CLIENT_ID       Microsoft Entra ID app registration: Application (client) ID
 *   ENTRA_CLIENT_SECRET   Microsoft Entra ID app registration: client secret value (sensitive)
 *   Optional: ENTRA_ALLOWED_TENANTS, ALLOWED_EMAIL_DOMAINS, SESSION_SECRET, SESSION_HOURS (see server/sso.js)
 */
const { createApp } = require('../server/app');

module.exports = createApp({
  serverless: true,
  databaseUrl: process.env.DATABASE_URL || process.env.POSTGRES_URL || '',
});
