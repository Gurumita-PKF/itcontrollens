'use strict';
/*
 * API authentication: Microsoft Entra ID single sign-on (see server/sso.js).
 *
 *  - SSO configured            -> every /api call needs a valid session cookie (401 AUTH_REQUIRED otherwise)
 *  - SSO not configured, Vercel -> saved data stays off (503 AUTH_NOT_CONFIGURED): never serve evidence openly
 *  - SSO not configured, local  -> open (developer machine)
 */
const { HttpError } = require('./validate');
const { getUser } = require('./sso');
const { getLocalUser } = require('./local-auth');

const PUBLIC_API = new Set(['/health', '/config']);

function createAuthMiddleware({ sso, local, required }) {
  return (req, _res, next) => {
    if (PUBLIC_API.has(req.path)) return next();
    if (local && local.enabled) { // username / password sign-in
      const user = getLocalUser(req, local);
      if (!user) {
        const err = new HttpError(401, 'Your session has ended. Please sign in again.');
        err.code = 'AUTH_REQUIRED';
        return next(err);
      }
      req.user = user;
      return next();
    }
    if (sso && sso.enabled) {
      const user = getUser(req, sso);
      if (!user) {
        const err = new HttpError(401, 'Your session has ended. Sign in again with your PKF Microsoft account.');
        err.code = 'AUTH_REQUIRED';
        return next(err);
      }
      req.user = user;
      return next();
    }
    if (required) {
      const err = new HttpError(503, 'Saved assessments are not available yet. They will be enabled together with Microsoft sign-in.');
      err.code = 'AUTH_NOT_CONFIGURED';
      return next(err);
    }
    next();
  };
}

module.exports = { createAuthMiddleware };
