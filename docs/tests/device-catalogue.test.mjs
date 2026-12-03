import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { flattenFacts, loadCatalogue, projectCatalogue, tableFor } from '../src/lib/device-catalogue.mjs';

const sources = { bundle: { version: 'example' }, products: { version: 'example' } };
const device = (changes = {}) => ({ name: 'Device', type: 'future-type', ...changes });

test('projection preserves exact identities, raw unknown fields and recorded false/zero values', () => {
  const input = { UALR6v2: device({ names: { fullName: 'U6 Long-Range', sku: 'U6-LR' }, power: { capacity: 0 }, features: { supported: false }, unknown: { keep: true } }) };
  const before = JSON.stringify(input);
  const result = projectCatalogue(input, { UALR6v2: {} }, sources);
  assert.equal(result.rows[0].code, 'UALR6v2');
  assert.equal(result.rows[0].sku, 'U6-LR');
  assert.deepEqual(result.rows[0].record.unknown, { keep: true });
  assert.deepEqual(result.rows[0].sections[2].facts, [['capacity', '0']]);
  assert.deepEqual(flattenFacts({ supported: false }), [['supported', 'false']]);
  assert.equal(JSON.stringify(input), before);
  assert.equal(result.rows[0].historical, false);
  assert.equal(result.types[0].code, 'future-type');
});

test('absence is not unsupported, physical port counts or radio units are not inferred', () => {
  const result = projectCatalogue({ OLD: device({ ports: { standard: 24, plus: [25, 26] } }) }, {}, sources);
  const row = result.rows[0];
  assert.equal(row.sku, '');
  assert.deepEqual(row.sections[0].facts, [['standard', '24'], ['plus', '25, 26']]);
  assert.deepEqual(row.sections[1].facts, []);
  assert.deepEqual(row.sections[2].facts, []);
  assert.deepEqual(row.recorded, ['ports']);
  assert.equal(row.historical, true);
});

test('new SDK records appear automatically; withheld hardware codes do not become named entries', () => {
  const result = projectCatalogue({ OLD: device(), NewCase: device({ name: 'Added', type: 'other' }) }, { NewCase: {}, NEWCASE: {} }, sources);
  assert.equal(result.rows.length, 2);
  assert.deepEqual(result.withheld, ['NEWCASE']);
  assert.equal(result.historical, 1);
  assert.equal(result.types.reduce((n, type) => n + type.count, 0), result.rows.length);
  assert.equal(result.rows.find((r) => r.code === 'NewCase').id, 'device-NewCase');
});

test('search projection includes names, SKU, controller code and capabilities without changing keys', () => {
  const result = projectCatalogue({ ExactCode: device({ names: { fullName: 'Named product', sku: 'SKU-123' }, deviceCapabilities: ['SMART_POWER'] }) }, {}, sources);
  const row = result.rows[0];
  for (const term of ['exactcode', 'named product', 'sku-123', 'smart_power']) assert.ok(row.search.includes(term));
  assert.equal(row.code, 'ExactCode');
});

test('all bundled records are represented once, with byte-equivalent JSON values', () => {
  const sdk = JSON.parse(readFileSync(new URL('../../unifi_controller_api/device-models.json', import.meta.url), 'utf8'));
  const result = loadCatalogue();
  assert.equal(result.rows.length, Object.keys(sdk).length);
  assert.equal(new Set(result.rows.map((row) => row.id)).size, result.rows.length);
  for (const row of result.rows) {
    assert.deepEqual(row.record, sdk[row.code]);
    // Derived, so a catalogue refresh that rewords a name doesn't break the docs build.
    assert.equal(row.name, sdk[row.code].names?.fullName || sdk[row.code].name);
  }
});

test('keyed flat objects become tables; anything else stays a list of facts', () => {
  assert.deepEqual(tableFor({ na: { maxPower: 26, gain: 3 }, ng: { gain: 5 } }), {
    columns: ['gain', 'maxPower'],
    rows: [['na', '3', '26'], ['ng', '5', '']],
  });
  for (const value of [undefined, null, [], { standard: 24 }, { na: { nested: { x: 1 } } }, {}]) assert.equal(tableFor(value), null);
  const result = projectCatalogue({ AP: device({ type: 'uap', radios: { ng: { gain: 0 } } }) }, {}, sources);
  assert.equal(result.rows[0].typeLabel, 'Access points');
  assert.deepEqual(result.rows[0].details.map((section) => section.key), ['radios']);
  assert.equal(result.types[0].label, 'Access points');
});

test('invalid bundled records fail the build instead of creating misleading empty rows', () => {
  assert.throws(() => projectCatalogue({ BAD: {} }, {}, sources), /Invalid bundled device/);
  assert.throws(() => projectCatalogue({ BAD: device({ type: {} }) }, {}, sources), /Invalid bundled device/);
  assert.deepEqual(flattenFacts({ nested: [{ x: 1 }] }), [['nested', '{"x":1}']]);
});
