// Exercise the rendered catalog so transport refactors cannot silently label writes as reads.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const load = (path) => readFile(new URL(path, import.meta.url), 'utf8');
const html = await load('../dist/reference/methods/index.html');
const source = await load('../../unifi_controller_api/api_client.py');
const publicNames = [...source.matchAll(/^    def ([a-z]\w*)\(/gm)].map((m) => m[1]);
const rows = new Map();
const plain = (value) => value.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
for (const match of html.matchAll(/<li\b[^>]*data-effect="([^"]+)"[^>]*>([\s\S]*?)<\/li>/g)) {
  const name = plain(match[2].match(/<code\b[^>]*>([\s\S]*?)<\/code>/)?.[1] ?? '');
  assert(!rows.has(name), `Duplicate rendered method: ${name}`);
  rows.set(name, { effect: match[1], text: plain(match[2]) });
}
assert.deepEqual([...rows.keys()].sort(), [...publicNames].sort(), 'Every public method must render once');
const local = new Set(['normalize_mac', 'load_device_models', 'generate_device_report']);
for (const [name, row] of rows) {
  const expected = local.has(name) ? 'local'
    : /^(delete|forget)_/.test(name) ? 'destructive'
    : ['authenticate', 'devices_report'].includes(name) || /^(get|list|count|invoke_get)_/.test(name) ? 'read'
    : 'write';
  assert.equal(row.effect, expected, `${name} effect`);
  if (expected === 'destructive') assert(row.text.includes('Destructive: deletes controller data'), name);
  if (expected === 'write') assert(row.text.includes(
    ['request', 'request_json'].includes(name) ? 'Can change or delete controller data' : 'Changes controller state'
  ), name);
  if (expected === 'read') assert(!row.text.includes('Destructive: deletes controller data'), name);
}
const lifecycle = {
  create_qos_rule_v2: ['POST', '/v2/api/site/{site_name}/qos-rules'],
  update_qos_rule_v2: ['PUT', '/v2/api/site/{site_name}/qos-rules/{rule_id}'],
  delete_qos_rules_v2: ['POST', '/v2/api/site/{site_name}/qos-rules/batch-delete'],
  create_content_filtering_policy_v2: ['POST', '/v2/api/site/{site_name}/content-filtering/create'],
  update_content_filtering_policy_v2: ['PUT', '/v2/api/site/{site_name}/content-filtering/{policy_id}'],
  delete_content_filtering_policy_v2: ['DELETE', '/v2/api/site/{site_name}/content-filtering/{policy_id}'],
  create_port_profile: ['POST', '/api/s/{site_name}/rest/portconf'],
  update_port_profile: ['PUT', '/api/s/{site_name}/rest/portconf/{profile_id}'],
  delete_port_profile: ['DELETE', '/api/s/{site_name}/rest/portconf/{profile_id}'],
};
for (const [name, [verb, endpoint]] of Object.entries(lifecycle)) {
  const row = rows.get(name);
  assert(row, `Missing ${name}`);
  assert(row.text.includes(verb), `${name} verb`);
  assert(row.text.replace(/\s/g, '').includes(endpoint), `${name} endpoint`);
  assert(!row.text.includes('no controller call'), `${name} is not local`);
}
const home = plain(await load('../dist/index.html'));
assert(home.includes(`${rows.size} public methods`), 'Homepage total must match rendered catalog');
const homepageHtml = await load('../dist/index.html');
const group = homepageHtml.match(/<a\b[^>]*href="[^"]*#group-configuration-commands"[^>]*>([\s\S]*?)<\/a>/)?.[1];
assert(group && plain(group).includes('6 writes') && plain(group).includes('3 destructive'), 'Lifecycle capability counts must retain destructive calls');
console.log(`Verified ${rows.size} rendered method labels, nine lifecycle endpoints and homepage counts.`);
