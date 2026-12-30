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
    : ['authenticate', 'devices_report', 'download_packet_capture_v2'].includes(name) || /^(get|list|count|invoke_get)_/.test(name) ? 'read'
    : 'write';
  assert.equal(row.effect, expected, `${name} effect`);
  if (expected === 'destructive') assert(row.text.includes('Deletes controller data'), name);
  if (expected === 'write') assert(row.text.includes(
    ['request', 'request_json'].includes(name) ? 'Can change or delete controller data' : 'Changes controller state'
  ), name);
  if (expected === 'read') assert(!/Changes controller state|Deletes controller data/.test(row.text), name);
}
const endpoints = {
  create_network_configuration: ['POST', '/api/s/{site_name}/rest/networkconf'],
  update_network_configuration: ['PUT', '/api/s/{site_name}/rest/networkconf/{network_id}'],
  delete_network_configuration: ['DELETE', '/api/s/{site_name}/rest/networkconf/{network_id}'],
  get_dhcp_leases_v2: ['GET', '/v2/api/site/{site_name}/active-leases'],
  get_dhcp_excluded_ips_v2: ['GET', '/v2/api/site/{site_name}/excluded-ips/{network_id}'],
  get_dhcp_reservations: ['GET', '/api/s/{site_name}/rest/user'],
  create_dhcp_reservation: ['POST', '/api/s/{site_name}/rest/user'],
  get_dhcp_options: ['GET', '/api/s/{site_name}/rest/dhcpoption'],
  create_dhcp_option: ['POST', '/api/s/{site_name}/rest/dhcpoption'],
  update_dhcp_option: ['PUT', '/api/s/{site_name}/rest/dhcpoption/{option_id}'],
  delete_dhcp_option: ['DELETE', '/api/s/{site_name}/rest/dhcpoption/{option_id}'],
  start_packet_capture_v2: ['POST', '/v2/api/site/{site_name}/pcap-start'],
  get_packet_capture_status_v2: ['GET', '/v2/api/site/{site_name}/pcap-status/{mac}'],
  stop_packet_capture_v2: ['POST', '/v2/api/site/{site_name}/pcap-stop/{mac}'],
  download_packet_capture_v2: ['GET', '/v2/api/site/{site_name}/pcap-get/{mac}'],
  create_qos_rule_v2: ['POST', '/v2/api/site/{site_name}/qos-rules'],
  update_qos_rule_v2: ['PUT', '/v2/api/site/{site_name}/qos-rules/{rule_id}'],
  delete_qos_rules_v2: ['POST', '/v2/api/site/{site_name}/qos-rules/batch-delete'],
  create_content_filtering_policy_v2: ['POST', '/v2/api/site/{site_name}/content-filtering/create'],
  update_content_filtering_policy_v2: ['PUT', '/v2/api/site/{site_name}/content-filtering/{policy_id}'],
  delete_content_filtering_policy_v2: ['DELETE', '/v2/api/site/{site_name}/content-filtering/{policy_id}'],
  create_port_profile: ['POST', '/api/s/{site_name}/rest/portconf'],
  update_port_profile: ['PUT', '/api/s/{site_name}/rest/portconf/{profile_id}'],
  delete_port_profile: ['DELETE', '/api/s/{site_name}/rest/portconf/{profile_id}'],
  create_static_dns_record_v2: ['POST', '/v2/api/site/{site_name}/static-dns'],
  update_static_dns_record_v2: ['PUT', '/v2/api/site/{site_name}/static-dns/{record_id}'],
  delete_static_dns_record_v2: ['DELETE', '/v2/api/site/{site_name}/static-dns/{record_id}'],
  get_firewall_policies_v2: ['GET', '/v2/api/site/{site_name}/firewall-policies'],
  get_firewall_policy_defaults_v2: ['GET', '/v2/api/site/{site_name}/firewall-policies/defaults'],
  get_firewall_zones_v2: ['GET', '/v2/api/site/{site_name}/firewall/zone'],
  get_firewall_zone_defaults_v2: ['GET', '/v2/api/site/{site_name}/firewall/zone/defaults'],
  get_firewall_zone_matrix_v2: ['GET', '/v2/api/site/{site_name}/firewall/zone-matrix'],
  get_wlan_enriched_configuration_v2: ['GET', '/v2/api/site/{site_name}/wlan/enriched-configuration'],
  get_wan_enriched_configuration_v2: ['GET', '/v2/api/site/{site_name}/wan/enriched-configuration'],
  get_wifi_radio_statistics_v2: ['GET', '/v2/api/site/{site_name}/wifi-stats/radios'],
  get_wifi_connectivity_statistics_v2: ['GET', '/v2/api/site/{site_name}/wifi-connectivity'],
  get_wifi_connectivity_events_v2: ['POST', '/v2/api/site/{site_name}/wifi-connectivity/events'],
  get_wifi_roaming_topology_v2: ['POST', '/v2/api/site/{site_name}/wifi-connectivity/roaming/topology'],
  get_static_dns_devices_v2: ['GET', '/v2/api/site/{site_name}/static-dns/devices'],
  get_mdns_services_v2: ['GET', '/v2/api/site/{site_name}/lan/mdns'],
  get_firewall_application_blocks_v2: ['GET', '/v2/api/site/{site_name}/firewall-app-blocks'],
  get_site_topology_v2: ['GET', '/v2/api/site/{site_name}/topology/snapshot/live'],
  get_wireless_links_v2: ['GET', '/v2/api/site/{site_name}/device/wireless-links'],
  get_device_wireless_links_v2: ['GET', '/v2/api/site/{site_name}/device/{device_mac}/wireless-links'],
};
for (const [name, [verb, endpoint]] of Object.entries(endpoints)) {
  const row = rows.get(name);
  assert(row, `Missing ${name}`);
  assert(row.text.includes(verb), `${name} verb`);
  assert(row.text.replace(/\s/g, '').includes(endpoint), `${name} endpoint`);
  assert(!row.text.includes('no controller call'), `${name} is not local`);
  if (name.startsWith('get_')) {
    assert.equal(row.effect, 'read', `${name} is read-only regardless of HTTP verb`);
    if (verb === 'POST') assert(!/\bGET\b/.test(row.text), `${name} must not invent a GET`);
  }
}
const home = plain(await load('../dist/index.html'));
assert(home.includes(`${rows.size} public methods`), 'Homepage total must match rendered catalog');
const homepageHtml = await load('../dist/index.html');
const group = homepageHtml.match(/<a\b[^>]*href="[^"]*#group-configuration-commands"[^>]*>([\s\S]*?)<\/a>/)?.[1];
assert(group && plain(group).includes('8 writes') && plain(group).includes('4 deletes'), 'Lifecycle capability counts must retain destructive calls');
const wifi = homepageHtml.match(/<a\b[^>]*href="[^"]*#group-wifi-diagnostics"[^>]*>([\s\S]*?)<\/a>/)?.[1];
assert(wifi && plain(wifi).includes('6 reads') && !/writes|deletes/.test(plain(wifi)), 'Wi-Fi query POSTs must count as reads');
assert(rows.get('get_dhcp_leases_v2').text.replace(/\s/g, '').includes('/v2/api/site/{site_name}/active-leases/{network_id}'), 'Selected-network lease endpoint');
const dhcp = homepageHtml.match(/<a\b[^>]*href="[^"]*#group-dhcp"[^>]*>([\s\S]*?)<\/a>/)?.[1];
const dhcpNames = Object.keys(endpoints).filter((name) => name.includes('dhcp') || name.endsWith('_network_configuration'));
const dhcpCounts = dhcpNames.reduce((counts, name) => {
  const effect = rows.get(name).effect;
  counts[effect] = (counts[effect] ?? 0) + 1;
  return counts;
}, {});
for (const [effect, count] of Object.entries(dhcpCounts)) {
  const label = effect === 'destructive' ? 'deletes' : effect === 'write' ? 'writes' : 'reads';
  assert(dhcp && plain(dhcp).includes(`${count} ${label}`), `DHCP ${label} count`);
}
console.log(`Verified ${rows.size} rendered method labels, ${Object.keys(endpoints).length} endpoints and homepage counts.`);
