// Hidden schema names: tables and columns listed in mask.hide reach the AI as keyed aliases
// (t_3fa1c2, c_date_91bc07) and the AI's calls are mapped back to the real names before the server runs them.
// Aliases are HMAC-derived (mask key), so they stay stable across sessions and servers.
import crypto from 'node:crypto';
import { maskKey } from './mask.mjs';

const HINTS = [
  ['date', /date|time|ngay|_at$|^at$|day|month|year/i],
  ['money', /amount|price|total|money|salary|cost|fee|tien|balance|revenue/i],
  ['flag', /^(is|has|can)[A-Z_]|flag|active|enabled|deleted/],
  ['id', /id$|_id|code|key|number|no$/i],
];
const hintOf = (name) => HINTS.find(([, re]) => re.test(name))?.[0];
const WORD = '[\\p{L}\\p{N}_]';
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Parse mask.hide lines: `Table`, `Table.Column` (hides both), `.Column` (a column of any table),
 * each optionally `:hint` (date, money, flag, id, text…). Columns without a hint get one guessed from the name.
 */
export function hiddenNames(hide = []) {
  const out = new Map(); // lower real name -> { real, kind, hint }
  const add = (real, kind, hint) => { if (real && !out.has(real.toLowerCase())) out.set(real.toLowerCase(), { real, kind, hint }); };
  for (const line of hide) {
    const [name, hint] = line.trim().split(':');
    const [a, b] = name.split('.');
    if (b === undefined) add(a, 'table');
    else { add(a, 'table'); add(b, 'column', hint || hintOf(b)); }
  }
  return [...out.values()];
}

let cached = { json: null, r: null };
/** { hide, reveal } for a mask config (cached), or null when no names are hidden. */
export function renamerFor(mask) {
  if (!mask?.hide?.length) return null;
  const json = JSON.stringify(mask.hide);
  if (cached.json === json) return cached.r;
  const key = maskKey();
  const toAlias = new Map(), toReal = new Map();
  for (const n of hiddenNames(mask.hide)) {
    const h = crypto.createHmac('sha256', key).update(n.real.toLowerCase()).digest('hex').slice(0, 6);
    const alias = n.kind === 'table' ? `t_${h}` : `c_${n.hint ? n.hint + '_' : ''}${h}`;
    toAlias.set(n.real.toLowerCase(), alias);
    toReal.set(alias.toLowerCase(), n.real);
  }
  const rx = (words) => new RegExp(`(?<!${WORD})(${[...words].sort((x, y) => y.length - x.length).map(escape).join('|')})(?!${WORD})`, 'giu');
  const swap = (re, map) => {
    const str = (s) => s.replace(re, (m) => map.get(m.toLowerCase()) ?? m);
    const walk = (v) => {
      if (typeof v === 'string') return str(v);
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [str(k), walk(x)]));
      return v;
    };
    return walk;
  };
  const r = { hide: swap(rx(toAlias.keys()), toAlias), reveal: swap(rx(toReal.keys()), toReal), names: [...toAlias].map(([, a]) => [toReal.get(a.toLowerCase()), a]) };
  cached = { json, r };
  return r;
}

/** Real names into aliases (data heading to the AI); the value itself when nothing is hidden. */
export const hideNames = (value, mask) => renamerFor(mask)?.hide(value) ?? value;
/** Aliases back into real names (the AI's calls, text the AI wrote). */
export const revealNames = (value, mask) => renamerFor(mask)?.reveal(value) ?? value;
