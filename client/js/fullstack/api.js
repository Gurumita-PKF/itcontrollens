/*
 * IT ControlLens - REST API client.
 * Authentication is Microsoft Entra ID single sign-on: the server sets an HTTP-only session cookie
 * after Microsoft sign-in (see server/sso.js), so requests here carry no tokens of their own.
 */
(function () {
  'use strict';
  let configPromise = null;
  let expiredNotified = false;
  let authMode = null;

  class AuthRequiredError extends Error {
    constructor(message) {
      super(message || 'Your session has ended. Sign in again with your PKF Microsoft account.');
      this.name = 'AuthRequiredError';
      this.authRequired = true;
    }
  }

  /**
   * @param {object} [opts]
   * @param {boolean} [opts.interactive=true]  false for background loads: an expired session is reported
   *                                           to the caller only, without the "sign in again" banner.
   */
  async function request(method, url, body, opts = {}) {
    const headers = { Accept: 'application/json' };
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
      // Gzip large bodies (evidence text shrinks ~5-10x). Hosted serverless functions cap request
      // bodies at a few MB; the server inflates gzip transparently.
      if (payload.length > 256 * 1024 && typeof CompressionStream === 'function') {
        payload = await new Response(new Blob([payload]).stream().pipeThrough(new CompressionStream('gzip'))).blob();
        headers['Content-Encoding'] = 'gzip';
      }
    }

    const res = await fetch('/api' + url, { method, headers, body: payload, credentials: 'same-origin' });

    if (res.status === 401) {
      const data = await res.json().catch(() => ({}));
      if (opts.interactive !== false && !expiredNotified) {
        expiredNotified = true;
        window.dispatchEvent(new CustomEvent('itcl-session-expired'));
      }
      throw new AuthRequiredError(data.error);
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || ('Request failed (' + res.status + ')'));
      err.status = res.status;
      err.code = data.code;
      err.unavailable = data.code === 'AUTH_NOT_CONFIGURED';
      throw err;
    }
    return data;
  }

  window.ITCLApi = {
    health: () => request('GET', '/health'),
    /** Server capabilities, fetched once: { ssoEnabled, savingEnabled, allowedDomains }. */
    config: () => (configPromise ||= fetch('/api/config', { headers: { Accept: 'application/json' } })
      .then(r => (r.ok ? r.json() : { savingEnabled: false }))
      .then(c => { authMode = c.authMode || null; return c; })
      .catch(() => ({ savingEnabled: false }))),
    /** The signed-in user ({ name, email, org }) or null. */
    me: () => request('GET', '/me', undefined, { interactive: false }).then(r => r.user).catch(() => null),
    getPreferences: opts => request('GET', '/preferences', undefined, opts),
    savePreferences: (prefs, opts) => request('PUT', '/preferences', prefs, opts),
    listAssessments: (params = {}, opts) => request('GET', '/assessments?' + new URLSearchParams(params), undefined, opts),
    getAssessment: id => request('GET', '/assessments/' + encodeURIComponent(id)),
    createAssessment: data => request('POST', '/assessments', data),
    updateAssessment: (id, data) => request('PUT', '/assessments/' + encodeURIComponent(id), data),
    deleteAssessment: id => request('DELETE', '/assessments/' + encodeURIComponent(id)),
    // Knowledge Repository (ITKX)
    listKnowledge: (params = {}, opts) => request('GET', '/knowledge?' + new URLSearchParams(params), undefined, opts),
    getKnowledge: id => request('GET', '/knowledge/' + encodeURIComponent(id)),
    createKnowledge: data => request('POST', '/knowledge', data),
    updateKnowledge: (id, data) => request('PUT', '/knowledge/' + encodeURIComponent(id), data),
    deleteKnowledge: id => request('DELETE', '/knowledge/' + encodeURIComponent(id)),
    getDoc: name => request('GET', '/docs/' + name),
    saveDoc: (name, data) => request('PUT', '/docs/' + name, data),
    resetDoc: name => request('DELETE', '/docs/' + name),
    knowledgeFileUrl: id => '/api/knowledge/' + encodeURIComponent(id) + '/file',
    // Audit observations
    listObservations: (params = {}, opts) => request('GET', '/observations?' + new URLSearchParams(params), undefined, opts),
    observationFacets: opts => request('GET', '/observations/facets', undefined, opts),
    observationStats: (params = {}, opts) => request('GET', '/observations/stats?' + new URLSearchParams(params), undefined, opts),
    getObservation: id => request('GET', '/observations/' + encodeURIComponent(id)),
    createObservation: data => request('POST', '/observations', data),
    updateObservation: (id, data) => request('PUT', '/observations/' + encodeURIComponent(id), data),
    deleteObservation: id => request('DELETE', '/observations/' + encodeURIComponent(id)),
    uploadObservationFile: (id, file) => request('PUT', '/observations/' + encodeURIComponent(id) + '/file', file),
    deleteObservationFile: id => request('DELETE', '/observations/' + encodeURIComponent(id) + '/file'),
    observationFileUrl: id => '/api/observations/' + encodeURIComponent(id) + '/file',
    bulkObservations: data => request('POST', '/observations/bulk', data),
    observationImports: opts => request('GET', '/observations/imports', undefined, opts),
    importObservations: data => request('POST', '/observations/import', data),
    undoObservationImport: batch => request('DELETE', '/observations/imports/' + encodeURIComponent(batch)),
    observationDuplicates: data => request('POST', '/observations/duplicates', data, { interactive: false }),
    knowledgeImports: (kind, opts) => request('GET', '/knowledge/imports?' + new URLSearchParams({ kind }), undefined, opts),
    importKnowledge: data => request('POST', '/knowledge/import', data),
    undoKnowledgeImport: (kind, batch) => request('DELETE', '/knowledge/imports/' + encodeURIComponent(batch) + '?' + new URLSearchParams({ kind })),
    // Users & Access (administrators)
    listUsers: () => request('GET', '/users'),
    addUsers: data => request('POST', '/users', data),
    updateUser: (email, data) => request('PUT', '/users/' + encodeURIComponent(email), data),
    saveContributorRules: data => request('PUT', '/users/rules', data),
    removeUser: email => request('DELETE', '/users/' + encodeURIComponent(email)),
    accessHistory: () => request('GET', '/users/history'),
    auth: {
      /** Re-authenticates in a new tab so unsaved work in this tab is kept. */
      signInAgain: () => {
        expiredNotified = false;
        // username / password sign-in: open the login page in a new tab so unsaved work here is kept
        if (authMode === 'local') { window.open('/login', '_blank', 'noopener'); return; }
        window.open('/auth/login?' + new URLSearchParams({ returnTo: '/signin.html?signedin=1' }), '_blank', 'noopener');
      },
      signOutUrl: '/auth/logout',
    },
  };
})();
