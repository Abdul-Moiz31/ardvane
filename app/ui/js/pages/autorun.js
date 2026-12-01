// @ts-check
// Auto-run: every place a folder, or your own AI-tool settings, can run code without you typing a command.
// scanner/surface.py does the work (same rules as the scan); `ardvane surface` prints the same list.
import { api } from '../api.js';
import { h, button, card, banner, pageHead, pill, busy } from '../dom.js';
import { icon } from '../icons.js';
import { errorText } from '../feedback.js';
import { plural } from '../format.js';
import { S, rerender } from '../store.js';

/** @type {Record<string, [string, string]>} */
const VERDICT = { danger: ['danger', 'Malware'], warning: ['warn', 'Worth a look'], unread: ['warn', 'Not fully checked'], clear: ['neutral', 'Nothing flagged'] };

export function renderAutorun() {
  if (S.userSurface === undefined) { S.userSurface = null; loadUser(); }
  return [
    pageHead('Auto-run', 'Everything that can run code on this computer without you typing a command: when a folder is opened, when you install, commit or start an AI tool.'),
    banner('info', 'info', '"Nothing flagged" is not "safe"', 'It means none of Ardvane\'s rules fired on that file. The list shows what exists, what it runs, and when.'),
    userCard(),
    folderCard(),
  ];
}

async function loadUser() {
  try { S.userSurface = await api('/api/surface'); } catch (e) { S.userSurface = { error: errorText(e) }; }
  rerender();
}

/** @param {any} r @param {string} title */
function report(r, title) {
  const entries = /** @type {any[]} */ (r.entries);
  return card(`${title} · ${plural(entries.length, 'item')}`, 'play', h('div', {},
    entries.length ? h('div', { class: 'list' }, entries.map(e => row(e))) : h('div', { class: 'card-pad' }, h('p', { text: 'Nothing found in the places this report reads.' })),
    h('div', { class: 'card-pad stack' },
      r.other.length ? h('div', { class: 'stack' }, h('div', { class: 'section-head', text: 'Also flagged by the scanner, in files this list could not break down' }),
        h('ul', { class: 'help' }, /** @type {any[]} */ (r.other).map(o => h('li', { text: `${o.where}: ${o.detail}` })))) : null,
      r.not_scanned ? h('p', { class: 'help', text: r.not_scanned }) : null,
      h('div', { class: 'section-head', text: 'Not covered' }),
      h('ul', { class: 'help' }, /** @type {string[]} */ (r.not_covered).map(n => h('li', { text: n }))))));
}

/** @param {any} e */
function row(e) {
  const [level, label] = VERDICT[e.verdict];
  return h('div', { class: 'list-row' }, h('div', { class: 'row-icon ' + (level === 'danger' ? 'danger' : level === 'warn' ? 'warn' : '') }, icon(e.verdict === 'danger' ? 'shieldAlert' : 'play')),
    h('div', { class: 'grow' }, h('div', { class: 'title', text: `${e.kind}: ${e.name}` }), h('div', { class: 'desc mono', text: e.where }),
      h('div', { class: 'desc', text: 'Runs ' + e.when }),
      e.command ? h('div', { class: 'desc mono', text: e.command }) : null,
      h('div', { class: 'desc', text: 'Why it matters: ' + e.why }),
      e.detail ? h('div', { class: 'desc', text: 'Scanner (about the whole file): ' + e.detail }) : null),
    pill(level, label));
}

function userCard() {
  const r = S.userSurface;
  if (!r) return card('Your AI tools and editor settings', 'play', h('div', { class: 'card-pad' }, h('div', { class: 'skeleton' })));
  return r.error ? banner('warn', 'alert', 'Couldn\'t read your AI-tool settings', r.error) : report(r, 'Your AI tools and editor settings');
}

function folderCard() {
  const input = h('input', { type: 'text', 'aria-label': 'Project folder', placeholder: '~/code/my-project', value: S.surfaceDraft });
  input.addEventListener('input', () => { S.surfaceDraft = /** @type {HTMLInputElement} */ (input).value; });
  const go = button('Show what it can run', () => busy(go, async () => {
    try { S.folderSurface = await api('/api/surface?path=' + encodeURIComponent(S.surfaceDraft.trim())); } catch (e) { S.folderSurface = { error: errorText(e) }; }
    rerender();
  }), 'btn-primary', 'radar');
  const r = S.folderSurface;
  return h('div', { class: 'stack' },
    card('A project folder', 'folder', h('div', { class: 'card-pad stack' },
      h('p', { class: 'help', text: 'Check a project before you open it. The folder must be inside one of the project folders in Settings.' }),
      h('div', { class: 'row' }, input, go))),
    r ? (r.error ? banner('warn', 'alert', 'Couldn\'t read that folder', r.error) : report(r, r.root)) : null);
}
