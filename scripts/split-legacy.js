#!/usr/bin/env node
/*
 * One-shot migration tool: splits the original single-file app (legacy/index.html)
 * into the client/ tree served by the Express backend.
 *
 *   node scripts/split-legacy.js            -> writes client/index.html, client/css/*, client/js/*
 *
 * Inline <style> and <script> blocks are extracted verbatim and in the same order,
 * so the audit engines behave exactly as they did in the single-file version.
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SRC = path.join(ROOT, 'legacy', 'index.html');
const OUT = path.join(ROOT, 'client');
const PRIVATE = path.join(ROOT, 'server', 'private'); // js/app: served to signed-in people only

const scriptNames = [
  'vendor/jspdf.umd.min.js',
  'vendor/xlsx.full.min.js',
  'app/01-core-unix-windows.js',
  'app/02-database-adapter.js',
  'app/03-sap-adapter.js',
  'app/04-requirements-data.js',
  'app/05-excel-table.js',
  'app/06-requirements-assistant.js',
  'app/07-html-evidence-reader.js',
  'app/08-collector-downloads.js',
];
const styleNames = ['base.css', 'overrides.css', 'comfort-theme.css'];

const html = fs.readFileSync(SRC, 'utf8');

function write(rel, content) {
  const file = path.join(rel.startsWith('js/app/') ? PRIVATE : OUT, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

let i = 0;
let out = html.replace(/<script([^>]*)>([\s\S]*?)<\/script>/g, (_m, _attrs, body) => {
  const name = scriptNames[i++];
  if (!name) throw new Error('Unexpected extra <script> block');
  write('js/' + name, body);
  return `<script src="/js/${name}"></script>`;
});
if (i !== scriptNames.length) throw new Error(`Expected ${scriptNames.length} script blocks, found ${i}`);

// Styles are only taken from <head>: script bodies contain literal <style> strings (report templates).
let s = 0;
const headEnd = out.indexOf('</head>');
const head = out.slice(0, headEnd).replace(/<style([^>]*)>([\s\S]*?)<\/style>/g, (_m, _attrs, body) => {
  const name = styleNames[s++];
  if (!name) throw new Error('Unexpected extra <style> block');
  write('css/' + name, body.replace(/^\n/, ''));
  return `<link rel="stylesheet" href="/css/${name}">`;
});
out = head + out.slice(headEnd);
if (s !== styleNames.length) throw new Error(`Expected ${styleNames.length} style blocks, found ${s}`);

// The single-file build blocked all network access. The full-stack build talks to its own API.
out = out.replace(
  /<meta http-equiv="Content-Security-Policy"[^>]*>/,
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'">`
);

// Full-stack additions: API client + server persistence UI, loaded after the engines.
out = out.replace(
  '</body>',
  '<link rel="stylesheet" href="/css/fullstack.css">\n<script src="/js/fullstack/api.js"></script>\n<script src="/js/fullstack/persistence.js"></script>\n</body>'
);

// "Saved assessments" entry point in the header, beside the theme toggle.
out = out.replace(
  '<button id="theme-toggle"',
  '<div class="flex items-center gap-3"><button id="fs-open-saved" class="btn btn-outline" type="button" title="Saved assessments on the server">Saved Assessments</button>\n        <button id="theme-toggle"'
);
out = out.replace(/(<button id="theme-toggle"[\s\S]*?<\/button>)/, '$1</div>');

// "Save to server" in the Export tab.
out = out.replace(
  `<button class="btn btn-outline" onclick="exportOriginal('generateExcel')">Excel</button>`,
  `<button class="btn btn-outline" onclick="exportOriginal('generateExcel')">Excel</button><button id="fs-save-assessment" class="btn btn-primary" type="button">Save to Server</button>`
);

fs.writeFileSync(path.join(ROOT, 'server', 'views', 'app.html'), out);
console.log(`Wrote client/index.html (${(out.length / 1024).toFixed(1)} KB), ${s} stylesheets, ${i} scripts.`);
