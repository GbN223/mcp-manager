import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pageRecords } from '../log-page.mjs';

// 27 calls, each preceded by its "req" record; every 9th call is on another server.
const lines = Array.from({ length: 27 }, (_, i) => i + 1).flatMap((id) => [
  JSON.stringify({ dir: 'req', server: 'demo', id }),
  JSON.stringify({ dir: 'call', server: id % 9 ? 'demo' : 'other', id, args: { query: `SELECT ${id}` } }),
]);
const get = (o) => pageRecords(lines, (l) => l, o);
const ids = (o) => get(o).rows.map((r) => r.id);
const range = (from, to) => Array.from({ length: from - to + 1 }, (_, i) => from - i);

test('pages hold 10 calls, newest first, and say whether older ones follow', () => {
  assert.deepEqual(ids({ calls: '1', page: '1' }), range(27, 18));
  assert.equal(get({ calls: '1', page: '2' }).more, true);
  assert.deepEqual(ids({ calls: '1', page: '3' }), range(7, 1));
  assert.equal(get({ calls: '1', page: '3' }).more, false);
  assert.deepEqual(get({ calls: '1', page: '4' }), { rows: [], more: false });
  for (const page of ['0', '-2', 'x', '']) assert.equal(ids({ calls: '1', page })[0], 27, page);
  assert.equal(pageRecords(lines.slice(0, 20), (l) => l, { calls: '1' }).more, false, 'exactly one full page');
});

test('load all and the filters', () => {
  assert.equal(get({ calls: '1', all: '1', page: '3' }).rows.length, 27);
  assert.equal(get({ all: '1' }).rows.length, 54, 'every record without "tool calls only"');
  assert.deepEqual(ids({ calls: '1', server: 'other' }), [27, 18, 9]);
  assert.deepEqual(ids({ calls: '1', q: 'select 2' }), [...range(27, 20), 2]);
  assert.equal(pageRecords(['{broken', ...lines], (l) => (l.includes('"id":27') ? null : l), { calls: '1' }).rows[0].id, 26, 'unreadable lines are skipped');
  const events = ['child-exit', 'policy-changed'].map((event) => JSON.stringify({ dir: 'event', event }));
  assert.deepEqual(pageRecords(events, (l) => l, { calls: '1' }).rows.map((r) => r.event), ['policy-changed'], 'policy changes stay in the calls view');
});
