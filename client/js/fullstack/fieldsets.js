/*
 * IT ControlLens - shared "form fields" editor (ITKX → Controls).
 * Lists a form's fields in order: rename, reorder, require, hide built-in fields; add / edit / delete your own.
 *   ITKXFields.renderEditor(host, model)
 *   model = { fields(): Field[], defaults: Field[], locked: key, listNote(key): string|'', save(next): Promise, what: 'case study' }
 *   Field = { key, label, builtin, hidden, required, type, options? }
 */
(function () {
  'use strict';
  const K = window.ITKX;
  if (!K) return;
  const { esc, svg, ICONS, modal, closeModal, toast } = K;
  const TYPE_NAMES = { text: 'Short text', long: 'Long text', select: 'Dropdown', month: 'Month/Year', chips: 'Multiple choice', check: 'Checkbox', file: 'File upload', date: 'Date', link: 'Web link' };
  const ADDABLE = ['text', 'long', 'select', 'month'];
  const isLocked = (model, key) => [].concat(model.locked).includes(key);
  const SAFE = /^[^<>"'`]+$/;

  function renderEditor(host, model) {
    if (!host) return;
    const F = model.fields();
    const b = (attrs, text, cls = 'btn-outline') => `<button type="button" class="btn ${cls} kx-ctl-btn" ${attrs}>${text}</button>`;
    host.innerHTML = `<div class="kx-ctl-top"><p class="kx-muted">The fields of the ${esc(model.what)} form, in order. Rename, reorder, hide or require built-in fields; add your own. Hiding a field keeps its saved values.</p>${b('data-ff="add"', '+ Add field', 'btn-primary')}</div>
      <div class="ob-fields">${F.map((f, i) => `<div class="ob-frow${f.hidden ? ' ob-fhidden' : ''}" data-i="${i}">
        <span class="ob-fmove">${b(`data-ff="up"${i === 0 ? ' disabled' : ''} aria-label="Move up"`, '↑')}${b(`data-ff="down"${i === F.length - 1 ? ' disabled' : ''} aria-label="Move down"`, '↓')}</span>
        <span class="ob-fname"><strong>${esc(f.label)}</strong><small>${TYPE_NAMES[f.type] || 'Short text'}${f.builtin ? ' · built-in' : ' · your field'}${f.required ? ' · required' : ''}${f.hidden ? ' · hidden' : ''}${f.type === 'select' && !f.builtin ? ' · ' + (f.options || []).length + ' options' : ''}</small></span>
        <span class="kx-ctl-actions">${b('data-ff="edit"', 'Update')}${isLocked(model, f.key) ? '' : f.builtin ? b('data-ff="toggle"', f.hidden ? 'Show' : 'Remove (hide)', f.hidden ? 'btn-outline' : 'btn-danger') : b('data-ff="delete"', 'Delete', 'btn-danger')}</span>
      </div>`).join('')}</div>
      <button type="button" class="kx-linkbtn" data-ff="reset">Reset the form to the default fields</button>`;
    const save = async (next, msg) => {
      try { await model.save(next); toast(msg, 'success'); } catch (err) { toast(err.message, 'error'); }
      renderEditor(host, model);
    };
    host.onclick = e => {
      const btn = e.target.closest('[data-ff]');
      if (!btn) return;
      const row = btn.closest('[data-i]'), i = row ? +row.dataset.i : -1, f = F[i];
      const next = F.map(x => ({ ...x }));
      switch (btn.dataset.ff) {
        case 'up': case 'down': { const j = btn.dataset.ff === 'up' ? i - 1 : i + 1; [next[i], next[j]] = [next[j], next[i]]; save(next, 'Order saved.'); break; }
        case 'toggle': next[i].hidden = !f.hidden; save(next, f.hidden ? `"${f.label}" shown.` : `"${f.label}" hidden from the form.`); break;
        case 'delete': if (confirm(`Delete the field "${f.label}"? Values already saved are kept but no longer shown.`)) save(next.filter((_, j) => j !== i), `"${f.label}" deleted.`); break;
        case 'reset': if (confirm('Reset the form to the default fields? Your own fields are removed from the form.')) save(JSON.parse(JSON.stringify(model.defaults)), 'Form reset.'); break;
        case 'add': dialog(model, null, rec => save(F.concat(rec), `"${rec.label}" added.`)); break;
        case 'edit': dialog(model, f, rec => { next[i] = { ...f, ...rec }; save(next, `"${rec.label}" saved.`); }); break;
      }
    };
  }

  function dialog(model, f, done) {
    const isNew = !f, builtin = f && f.builtin, F = model.fields();
    const note = builtin && model.listNote ? model.listNote(f.key) : '';
    const m = modal(`<form id="ff-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-section">${svg(ICONS.folder)}${esc(model.what)} form</span><h3>${isNew ? 'Add a field' : 'Update field'}</h3>${builtin ? `<p class="kx-muted">Built-in field: you can change its name and whether it is required.${note ? ' ' + esc(note) : ''}</p>` : ''}</div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <label class="kx-field"><span>Field name <i>*</i></span><input class="form-input" name="label" maxlength="60" value="${esc(f ? f.label : '')}" placeholder="e.g. Engagement partner"></label>
        ${builtin ? '' : `<label class="kx-field"><span>Type</span><select class="form-input" name="type">${ADDABLE.map(k => `<option value="${k}"${f && f.type === k ? ' selected' : ''}>${TYPE_NAMES[k]}</option>`).join('')}</select></label>
        <label class="kx-field ff-opts"><span>Dropdown options (one per line)</span><textarea class="form-input" name="options" rows="5">${esc(((f && f.options) || []).join('\n'))}</textarea></label>`}
        ${f && isLocked(model, f.key) ? '' : `<label class="kx-check"><input type="checkbox" name="required"${f && f.required ? ' checked' : ''}><span>Required</span></label>`}
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="ff-msg"></span><button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add field' : 'Save'}</button></footer></form>`, 'kx-sec-modal');
    const form = m.querySelector('#ff-form'), msg = m.querySelector('#ff-msg');
    const sync = () => { const o = m.querySelector('.ff-opts'); if (o) o.hidden = form.type.value !== 'select'; };
    if (form.type) { form.type.addEventListener('change', sync); sync(); }
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
    form.addEventListener('submit', e => {
      e.preventDefault();
      const label = form.label.value.trim();
      if (!label || !SAFE.test(label)) { msg.textContent = 'Enter a name (without < > " \' or `).'; return; }
      if (F.some(x => x.label.toLowerCase() === label.toLowerCase() && x.key !== (f && f.key))) { msg.textContent = 'Another field already has this name.'; return; }
      const rec = { label, required: form.required ? form.required.checked : true };
      if (!builtin) {
        rec.type = form.type.value;
        if (rec.type === 'select') {
          rec.options = [...new Set(form.options.value.split(/\r?\n/).map(x => x.trim()).filter(Boolean))];
          if (!rec.options.length) { msg.textContent = 'Add at least one dropdown option.'; return; }
          if (rec.options.some(x => !SAFE.test(x))) { msg.textContent = 'Options cannot contain < > " \' or `.'; return; }
        } else delete rec.options;
        if (isNew) {
          const base = 'x_' + (label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 30) || 'field');
          let key = base, n = 2;
          while (F.some(x => x.key === key)) key = base + '_' + n++;
          Object.assign(rec, { key, builtin: false, hidden: false });
        }
      }
      closeModal();
      done(rec);
    });
  }

  window.ITKXFields = { renderEditor };
})();
