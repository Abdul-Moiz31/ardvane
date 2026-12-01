// @ts-check
// What changed: the places on this computer where code starts by itself (start-up items, shell files, git settings,
// AI-tool settings), compared with the baseline you saved. scanner/baseline.py does the work; the command line shows the same.
import { api } from '../api.js';
import { h, button, card, banner, pageHead, pill, busy } from '../dom.js';
import { icon } from '../icons.js';
import { modal, closeModal, toast, showError, errorText } from '../feedback.js';
import { fmtTime, plural } from '../format.js';
import { S, rerender } from '../store.js';

/** @type {Record<string, string>} */
const PILL = { high: 'danger', medium: 'warn', low: 'neutral' };
const HONEST = 'A baseline is trusted as of the day you save it, not proven clean: anything already on this computer then is in it. A list of changes never says the computer is safe.';

export function renderChanges() {
  if (S.baseline === undefined) { S.baseline = null; load(); }
  const b = S.baseline;
  return [
    pageHead('What changed', 'Programs and settings that start by themselves, compared with the day you last said "this is what I expect".',
      button('Check again', () => { S.baseline = undefined; rerender(); }, 'btn-sm', 'refresh')),
    !b ? card('Looking', 'clock', h('div', { class: 'card-pad' }, h('div', { class: 'skeleton' }))) :
      b.error ? banner('warn', 'alert', 'Couldn\'t check', b.error) :
      !b.status.exists ? firstSave() : saved(b),
  ];
}

async function load() {
  try { S.baseline = await api('/api/baseline'); } catch (e) { S.baseline = { error: errorText(e) }; }
  rerender();
}

function firstSave() {
  const go = button('Save a baseline', () => busy(go, async () => {
    try { S.baseline = await api('/api/baseline', { action: 'save' }); toast('Baseline saved'); } catch (e) { showError(e); }
    rerender();
  }), 'btn-primary', 'check');
  return h('div', { class: 'stack' },
    banner('info', 'clock', 'No baseline yet', 'A baseline remembers which start-up items, shell start-up files, git settings and AI-tool settings are on this computer right now, so Ardvane can tell you what changes.'),
    h('div', { class: 'card' }, h('div', { class: 'card-pad stack' },
      h('p', { text: HONEST }),
      h('p', { class: 'help', text: 'Run a scan first and save the baseline once you trust its result. Only fingerprints, sizes, permissions and a one-line description of each item are stored in your Ardvane folder: never file contents, keys or passwords.' }),
      h('div', { class: 'row' }, go))));
}

/** @param {any} b */
function saved(b) {
  const st = b.status, changes = /** @type {any[]} */ (b.changes || []), checked = Object.entries(st.not_checked_now || {});
  return h('div', { class: 'stack' },
    !st.chain_ok ? banner('danger', 'shieldAlert', 'The baseline file was changed outside Ardvane', 'Its fingerprint chain is broken, so do not trust it. Scan this computer, then save a new baseline.') : null,
    st.old ? banner('warn', 'clock', `This baseline is ${st.age_days} days old`, 'Look at the changes below, accept the ones you expect, and it is fresh again.') : null,
    checked.length ? banner('warn', 'alert', 'Some places could not be checked just now', checked.map(([c, why]) => `${c}: ${why}`).join('; ') + '. Changes there are not shown below.') : null,
    changes.length ? changeList(changes) : banner('info', 'info', 'Nothing changed in the places the baseline watches',
      'That is not a guarantee: other places are not watched, and anything already present when the baseline was saved is part of it.'),
    statusCard(st));
}

/** @param {any[]} changes */
function changeList(changes) {
  const accept = button('Accept these changes…', () => confirmAccept(changes.length), 'btn-sm', 'check');
  return card(`${plural(changes.length, 'change')} since your baseline`, 'alert', h('div', { class: 'list' }, changes.map(c => h('div', { class: 'list-row' },
    h('div', { class: 'row-icon ' + (c.severity === 'high' ? 'danger' : c.severity === 'medium' ? 'warn' : '') }, icon(c.change === 'removed' ? 'x' : 'alert')),
    h('div', { class: 'grow' },
      h('div', { class: 'title', text: `${c.change[0].toUpperCase() + c.change.slice(1)}: ${c.kind}` }),
      h('div', { class: 'desc mono', text: c.path }),
      h('div', { class: 'desc', text: c.why }),
      c.summary && c.change !== 'removed' ? h('div', { class: 'desc mono', text: 'now: ' + c.summary }) : null,
      c.was ? h('div', { class: 'desc mono', text: 'was: ' + c.was }) : null,
      h('div', { class: 'desc', text: 'First noticed ' + fmtTime(c.first_noticed) })),
    pill(PILL[c.severity], c.severity === 'high' ? 'Look now' : c.severity === 'medium' ? 'Review' : 'FYI')))), accept);
}

/** @param {number} n */
function confirmAccept(n) {
  const go = button('Accept and save', () => busy(go, async () => {
    try { S.baseline = await api('/api/baseline', { action: 'update', expect: n }); closeModal(); toast('Baseline updated'); } catch (e) { closeModal(); showError(e); }
    rerender();
  }), 'btn-primary', 'check');
  modal('Accept these changes?', [
    h('p', { text: `This saves the computer as it is now, with the ${plural(n, 'change')} listed, as your new baseline. Ardvane will stop reporting them.` }),
    h('p', { class: 'strong', text: 'Only accept what you recognise.' }),
    h('p', { class: 'help', text: 'Accepting does not make a change safe; it says you expect it. The previous baseline is kept in your Ardvane folder.' })],
  [button('Cancel', closeModal, 'btn-ghost'), go]);
}

/** @param {any} st */
function statusCard(st) {
  return card('The baseline', 'clock', h('div', { class: 'card-pad stack' },
    h('p', { text: `Saved ${fmtTime(st.updated)} by "${st.how}" on ${st.os}: ${plural(st.records, 'item')}.` }),
    h('p', { class: 'help', text: HONEST }),
    h('p', { class: 'help mono', text: 'Fingerprint: ' + st.head }),
    h('p', { class: 'help', text: 'Copy the fingerprint somewhere Ardvane cannot reach (a private note). Malware running as you could rewrite this baseline; the fingerprint is how you would notice.' }),
    h('div', { class: 'section-head', text: 'What it does not cover' }),
    h('ul', { class: 'help' }, /** @type {string[]} */ (st.notes || []).map(n => h('li', { text: n })))));
}
