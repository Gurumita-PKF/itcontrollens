'use strict';
/* Column and value matching of the Excel import (client/js/fullstack/obs-import.js), run in a bare VM. */
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const window = { ITCLApi: {}, ITKX: { esc: s => s, svg: () => '', ICONS: {}, modal: () => null, closeModal() {}, toast() {} } };
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'client', 'js', 'fullstack', 'obs-import.js'), 'utf8'), { window });
const { autoMap, toMonth } = window.ITKXImport._test;
const matchOption = (v, o) => { const r = window.ITKXImport._test.matchOption(v, o); return r && { ...r }; }; // plain objects outside the VM

const FIELDS = [
  ['date', 'Month/Year'], ['company', 'Client name'], ['industry', 'Industry'], ['office', 'Office'], ['partner', 'Partner'], ['teamLeader', 'Eng. Leader'],
  ['process', 'Domain'], ['controlArea', 'Control area'], ['system', 'System'], ['observation', 'Observation'], ['risk', 'Risk rating'],
  ['recommendation', 'Recommendation'], ['controlType', 'Control type'], ['mitigation', 'Mitigation, if any performed'],
].map(([key, label]) => ({ key, label, defaultLabel: label, builtin: true })).concat({ key: 'x_root_cause', label: 'Root cause', builtin: false });

const map = (headers, learned = new Map()) => autoMap(headers, FIELDS, learned).map(m => [m.key, m.kind]);

test('headers match by name, other names and close spellings', () => {
  assert.deepStrictEqual(map(['CLIENT NAME *', 'Domin', 'Finding', 'Severity', 'Root Cause', 'S.No']), [
    ['company', 'exact'], ['process', 'fuzzy'], ['observation', 'alias'], ['risk', 'alias'], ['x_root_cause', 'exact'], ['', 'none'],
  ]);
  assert.deepStrictEqual(map(['Doamin', 'Recomendation', 'Obsevation', 'Mitigation if any performed']).map(x => x[0]), ['process', 'recommendation', 'observation', 'mitigation']);
  assert.deepStrictEqual(map(['Client name (as per LOE)'])[0], ['company', 'fuzzy']);
});

test('each field is used once: the stronger match wins', () => {
  assert.deepStrictEqual(map(['Domin', 'Domain']), [['', 'none'], ['process', 'exact']]);
});

test('a mapping from an earlier import beats the built-in names', () => {
  assert.deepStrictEqual(map(['Area'], new Map([['area', 'controlArea']])), [['controlArea', 'learned']]);
  assert.deepStrictEqual(map(['Area']), [['process', 'alias']]);
});

test('dropdown values', () => {
  const risks = ['Critical', 'High', 'Major', 'Medium', 'Low'];
  assert.deepStrictEqual(matchOption('high', risks), { value: 'High', kind: 'exact' });
  assert.deepStrictEqual(matchOption('Hgh', risks), { value: 'High', kind: 'fuzzy' });
  assert.deepStrictEqual(matchOption('Acess management', ['Access management', 'Network security']), { value: 'Access management', kind: 'fuzzy' });
  assert.strictEqual(matchOption('Cyber', ['Access management', 'Network security']), null);
});

test('month and year from dates and text', () => {
  assert.strictEqual(toMonth(new Date(2026, 6, 15)), '2026-07');
  for (const s of ['Jul-2026', 'July 2026', "Jul'26", '2026-07', '2026/07/10', '07/2026', '10/07/2026', '10-Jul-2026']) assert.strictEqual(toMonth(s), '2026-07', s);
  assert.strictEqual(toMonth(''), '');
  assert.strictEqual(toMonth('FY 25-26'), null);
  assert.strictEqual(toMonth('not a date'), null);
});
