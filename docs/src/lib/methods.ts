/**
 * The UnifiController method catalog.
 *
 * Only the grouping is written by hand. Everything shown per method (summary,
 * HTTP verb, controller endpoint, link) is read from the package at build
 * time: summaries and links from the starlight-pydocs model, verbs and
 * endpoints from the method source. The build fails if a public method is
 * missing from the grouping or a grouped name no longer exists, so the index
 * cannot drift from the code.
 */
import { readFile } from 'node:fs/promises';

import { CLIENT_CLASS, getScope } from './api';
import { hrefForPath, summaryForPath } from 'starlight-pydocs/render';

export type Effect = 'read' | 'write' | 'destructive' | 'local';

export interface MethodEntry {
  name: string;
  href: string;
  summary: string;
  verbs: string[];
  endpoints: string[];
  /** Public methods this one delegates to, when it calls no endpoint itself. */
  via: { name: string; href: string }[];
  effect: Effect;
  /** Whether the method takes `raw` (dicts by default, models with raw=False). */
  hasRaw: boolean;
  /** Model class returned with raw=False, from the return annotation. */
  model: string | undefined;
  /** Look-back used when no start time is passed, e.g. "12 hours". */
  defaultWindow: string | undefined;
}

/** "12 * 3600 * 1000" in milliseconds (or seconds) as a readable span. */
function describeWindow(expr: string, unit: 'ms' | 's'): string | undefined {
  const factors = expr.split('*').map((f) => Number(f.trim()));
  if (factors.some(Number.isNaN)) return undefined;
  const seconds = factors.reduce((a, b) => a * b, 1) / (unit === 'ms' ? 1000 : 1);
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (seconds % 604800 === 0 && seconds > 604800) return plural(seconds / 604800, 'week');
  if (seconds % 86400 === 0) return plural(seconds / 86400, 'day');
  if (seconds % 3600 === 0) return plural(seconds / 3600, 'hour');
  return plural(seconds, 'second');
}

/** Signature facts read from the `def` header (everything before the docstring). */
function inspectHeader(body: string): Pick<MethodEntry, 'hasRaw' | 'model' | 'defaultWindow'> {
  const header = body.split('"""')[0] ?? '';
  const returns = header.split('->')[1] ?? '';
  const models = [...returns.matchAll(/\b(Unifi\w+)\b/g)].map((m) => m[1]);
  const window = body.match(/start_(ms|s) = end_(?:ms|s) - \(([^)]+)\)/);
  return {
    hasRaw: /\braw\b/.test(header),
    model: models.at(-1),
    defaultWindow: window ? describeWindow(window[2], window[1] as 'ms' | 's') : undefined,
  };
}

export interface MethodGroup {
  id: string;
  label: string;
  /** Guide that covers this group, as a site path without the base. */
  guide?: string;
  methods: MethodEntry[];
}

const GROUPS: { id: string; label: string; guide?: string; names: string[] }[] = [
  {
    id: 'session',
    label: 'Session and controller',
    guide: 'getting-started/connecting/',
    names: [
      'authenticate',
      'invoke_get_rest_api_call',
      'request',
      'request_json',
      'get_controller_status',
      'get_controller_full_status',
      'get_self',
      'get_sysinfo',
      'normalize_mac',
    ],
  },
  {
    id: 'sites',
    label: 'Sites',
    guide: 'guides/sites-and-devices/',
    names: [
      'get_unifi_site',
      'get_unifi_site_health',
      'get_site_settings',
      'get_dashboard_metrics',
      'get_site_admins',
      'get_all_admins',
      'get_auto_backups',
      'get_country_codes',
    ],
  },
  {
    id: 'devices',
    label: 'Devices',
    guide: 'guides/sites-and-devices/',
    names: [
      'get_unifi_site_device',
      'devices_report',
      'generate_device_report',
      'load_device_models',
      'get_device_name_mappings',
      'get_device_tags',
      'get_current_channels',
      'get_fingerprint_devices_v2',
      'get_spectrum_scan_state',
    ],
  },
  {
    id: 'device-commands',
    label: 'Device commands',
    guide: 'guides/device-commands/',
    names: [
      'adopt_device',
      'adopt_device_advanced',
      'migrate_device',
      'cancel_migrate_device',
      'restart_device',
      'force_provision_device',
      'reboot_cloudkey',
      'disable_device',
      'set_device_led_override',
      'locate_device',
      'set_device_radio_settings',
      'set_device_wlan_group',
      'set_device_name',
      'move_device_to_site',
      'delete_device',
      'power_cycle_switch_port',
      'start_spectrum_scan',
      'set_device_settings_base',
    ],
  },
  {
    id: 'clients',
    label: 'Clients',
    guide: 'guides/clients/',
    names: [
      'get_unifi_site_client',
      'get_client_details',
      'get_active_clients_v2',
      'get_offline_clients_v2',
      'get_all_known_clients',
      'get_all_clients_history',
      'get_guests',
      'get_authorizations',
      'get_client_sessions',
      'get_client_sessions_latest',
      'list_user_groups',
    ],
  },
  {
    id: 'client-commands',
    label: 'Client commands',
    guide: 'guides/clients/',
    names: [
      'authorize_client_guest',
      'unauthorize_client_guest',
      'reconnect_client',
      'block_client',
      'unblock_client',
      'forget_client',
      'create_client_user',
      'set_client_note',
      'set_client_name',
      'set_client_name_rest',
      'assign_client_to_group',
      'set_client_fixed_ip',
      'create_user_group',
      'edit_user_group',
      'delete_user_group',
    ],
  },
  {
    id: 'network',
    label: 'Network configuration',
    guide: 'guides/network-configuration/',
    names: [
      'get_unifi_site_wlanconf',
      'get_unifi_site_networkconf',
      'get_wlan_enriched_configuration_v2',
      'get_wan_enriched_configuration_v2',
      'get_unifi_site_portconf',
      'get_wlan_groups',
      'get_port_forwarding_rules',
      'get_static_routes',
      'get_dynamic_dns_config',
      'get_content_filtering_policies_v2',
      'get_acl_rules_v2',
      'get_nat_rules_v2',
      'get_static_dns_records_v2',
      'get_static_dns_devices_v2',
      'get_mdns_services_v2',
      'get_wlan_defaults_v2',
      'get_port_profile_defaults_v2',
      'get_wlan_capabilities_v2',
      'get_wan_defaults_v2',
      'get_wan_load_balancing_config_v2',
      'get_traffic_rules_v2',
      'get_traffic_routes_v2',
      'get_qos_rules_v2',
      'get_radius_profiles',
      'get_radius_accounts',
      'get_voip_extensions',
    ],
  },
  {
    id: 'dhcp',
    label: 'DHCP and network addressing',
    guide: 'guides/dhcp/',
    names: [
      'create_network_configuration',
      'update_network_configuration',
      'delete_network_configuration',
      'get_dhcp_leases_v2',
      'get_dhcp_excluded_ips_v2',
      'get_dhcp_reservations',
      'create_dhcp_reservation',
      'get_dhcp_options',
      'create_dhcp_option',
      'update_dhcp_option',
      'delete_dhcp_option',
    ],
  },
  {
    id: 'configuration-commands',
    label: 'Configuration changes',
    guide: 'guides/configuration-changes/',
    names: [
      'set_site_snmp_settings',
      'create_qos_rule_v2',
      'update_qos_rule_v2',
      'delete_qos_rules_v2',
      'create_content_filtering_policy_v2',
      'update_content_filtering_policy_v2',
      'delete_content_filtering_policy_v2',
      'create_port_profile',
      'update_port_profile',
      'delete_port_profile',
      'create_static_dns_record_v2',
      'update_static_dns_record_v2',
      'delete_static_dns_record_v2',
    ],
  },
  {
    id: 'firewall',
    label: 'Firewall',
    guide: 'guides/firewall-rules/',
    names: [
      'get_unifi_site_firewallrule',
      'create_unifi_site_firewallrule',
      'update_unifi_site_firewallrule',
      'delete_unifi_site_firewallrule',
      'get_firewall_rules',
      'get_firewall_groups',
      'get_firewall_policies_v2',
      'get_firewall_policy_defaults_v2',
      'get_firewall_zones_v2',
      'get_firewall_zone_defaults_v2',
      'get_firewall_zone_matrix_v2',
      'get_firewall_application_blocks_v2',
    ],
  },
  {
    id: 'wifi-diagnostics',
    label: 'Wi-Fi diagnostics',
    guide: 'guides/wifi-diagnostics/',
    names: [
      'get_wifi_radio_statistics_v2',
      'get_wifi_connectivity_statistics_v2',
      'get_wifi_connectivity_events_v2',
      'get_wifi_roaming_topology_v2',
      'get_wireless_links_v2',
      'get_device_wireless_links_v2',
    ],
  },
  {
    id: 'packet-capture',
    label: 'Packet capture',
    guide: 'guides/packet-capture/',
    names: ['start_packet_capture_v2', 'get_packet_capture_status_v2',
      'stop_packet_capture_v2', 'download_packet_capture_v2'],
  },
  {
    id: 'events',
    label: 'Events and alarms',
    guide: 'guides/sites-and-devices/',
    names: ['get_unifi_site_event', 'get_unifi_site_alarm', 'count_alarms', 'get_unifi_site_rogueap', 'get_ips_events'],
  },
  {
    id: 'statistics',
    label: 'Statistics',
    guide: 'guides/statistics/',
    names: [
      'get_site_stats_5minutes',
      'get_site_stats_hourly',
      'get_site_stats_daily',
      'get_site_stats_monthly',
      'get_aps_stats_5minutes',
      'get_aps_stats_hourly',
      'get_aps_stats_daily',
      'get_client_stats_daily',
      'get_client_stats_monthly',
      'get_gateway_stats_5minutes',
      'get_gateway_stats_hourly',
      'get_gateway_stats_daily',
      'get_gateway_stats_monthly',
      'get_speedtest_results',
      'get_speedtest_history_v2',
      'get_wan_load_balancing_status_v2',
      'get_dpi_stats',
      'get_dpi_stats_filtered',
      'get_port_forward_stats',
    ],
  },
  {
    id: 'hotspot',
    label: 'Hotspot',
    names: ['get_vouchers', 'get_payments', 'get_hotspot_operators'],
  },
];

/** Methods that act on the client object or local files, not on the controller. */
const LOCAL = new Set(['normalize_mac', 'load_device_models', 'generate_device_report']);

/** Methods other methods call along the way without delegating their work to them. */
const HELPERS = new Set(['normalize_mac', 'authenticate']);

/** Calls that reach the controller without changing its configuration. */
const READ_EXTRA = new Set(['authenticate', 'devices_report', 'download_packet_capture_v2']);

function effectOf(name: string): Effect {
  if (LOCAL.has(name)) return 'local';
  if (/^(delete|forget)_/.test(name)) return 'destructive';
  if (READ_EXTRA.has(name)) return 'read';
  if (/^(get|list|count|invoke_get)_/.test(name)) return 'read';
  return 'write';
}

/** Base URL expressions the client builds endpoint f-strings from. */
const BASE_PREFIX =
  /f"\{(?:self\.controller_url|self\.original_controller_url|original_url|base_api_path|self\.controller_url\.replace\(.*?\))\}([^"]*)"(?:\s*f"([^"]*)")?/g;

function normaliseEndpoint(path: string): string {
  return path
    .replace(/\{self\.normalize_mac\((\w+)\)\}/g, '{$1}')
    .replace(/\{uri_suffix\}/g, '[/{id}]')
    .replace(/\/$/, '');
}

/** HTTP verbs and endpoints a method calls, read from its source. */
function extractCalls(body: string): { verbs: string[]; endpoints: string[] } {
  const verbs = new Set<string>();
  for (const m of body.matchAll(/method=['"](GET|POST|PUT|DELETE|PATCH)['"]|(?:_invoke_api_call|request(?:_json)?|_send_command)\(\s*['"](GET|POST|PUT|DELETE|PATCH)['"]/g)) {
    verbs.add(m[1] ?? m[2]);
  }
  if (/\binvoke_get_rest_api_call\(/.test(body)) verbs.add('GET');
  if (/\bsession\.post\(/.test(body)) verbs.add('POST');

  const endpoints = new Set<string>();
  // The additive V2 helpers pass literal resource names into a shared path
  // builder. Read those arguments from source instead of keeping a second URL map.
  for (const m of body.matchAll(/_(get_site_collection|get_site_object|query_site_object|site_resource_path)_v2\(\s*site_name,\s*f?['"]([^'"]+)['"](?:\s*\)(?:\s*\+\s*f['"]([^'"]*)['"])?|(?=\s*,))/g)) {
    if (m[1] === 'query_site_object') verbs.add('POST');
    else if (m[1] !== 'site_resource_path') verbs.add('GET');
    endpoints.add(`/v2/api/site/{site_name}/${m[2]}${m[3] ?? ''}`);
  }
  // Paths built inline as `path = f'/api/...'`; other f-strings (URL rewrites and the like) aren't endpoints.
  for (const m of body.matchAll(/\bpath\s*=\s*f['"](\/(?:api|v2)\/[^'"]+)['"]/g)) {
    endpoints.add(normaliseEndpoint(m[1]));
  }
  for (const m of body.matchAll(BASE_PREFIX)) {
    const path = m[1] === '' && m[2] ? m[2] : m[1];
    if (/^\/(api|v2|status|dl)\b/.test(path)) endpoints.add(normaliseEndpoint(path));
  }
  for (const m of body.matchAll(/_get_stats\(\s*"([^"]+)"/g)) {
    verbs.add('POST');
    endpoints.add(`/api/s/{site_name}/stat/report/${m[1]}`);
  }
  const order = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
  return { verbs: [...verbs].sort((a, b) => order.indexOf(a) - order.indexOf(b)), endpoints: [...endpoints] };
}

let catalog: Promise<MethodGroup[]> | undefined;

export function getMethodCatalog(): Promise<MethodGroup[]> {
  catalog ??= buildCatalog();
  return catalog;
}

async function buildCatalog(): Promise<MethodGroup[]> {
  const scope = await getScope();
  const client = scope.model.objectsByPath.get(CLIENT_CLASS);
  if (!client) throw new Error(`[docs] ${CLIENT_CLASS} is missing from the API model.`);

  const methods = new Map(client.members.filter((m) => m.kind === 'function').map((m) => [m.name, m]));

  // Keep the grouping honest in both directions.
  const grouped = GROUPS.flatMap((g) => g.names);
  const duplicates = grouped.filter((name, i) => grouped.indexOf(name) !== i);
  const unknown = grouped.filter((name) => !methods.has(name));
  const ungrouped = [...methods.keys()].filter((name) => !grouped.includes(name));
  if (duplicates.length || unknown.length || ungrouped.length) {
    throw new Error(
      '[docs] src/lib/methods.ts is out of date with UnifiController:' +
        (ungrouped.length ? `\n  not in any group: ${ungrouped.join(', ')}` : '') +
        (unknown.length ? `\n  no longer exist: ${unknown.join(', ')}` : '') +
        (duplicates.length ? `\n  listed twice: ${duplicates.join(', ')}` : ''),
    );
  }

  const sources = new Map<string, string[]>();
  async function sourceOf(file: string): Promise<string[]> {
    if (!sources.has(file)) sources.set(file, (await readFile(file, 'utf8')).split(/\r?\n/));
    return sources.get(file)!;
  }

  return Promise.all(
    GROUPS.map(async (group) => ({
      id: group.id,
      label: group.label,
      guide: group.guide,
      methods: await Promise.all(
        group.names.map(async (name) => {
          const doc = methods.get(name)!;
          const { file, startLine, endLine } = doc.source ?? {};
          const body =
            file && startLine && endLine ? (await sourceOf(file)).slice(startLine - 1, endLine).join('\n') : '';
          const calls = extractCalls(body);
          const via =
            calls.endpoints.length > 0
              ? []
              : [...new Set([...body.matchAll(/\bself\.([a-z]\w*)\(/g)].map((m) => m[1]))]
                  // normalize_mac() is a helper and authenticate() only renews the session.
                  .filter((callee) => callee !== name && methods.has(callee) && !HELPERS.has(callee))
                  .map((callee) => ({ name: callee, href: hrefForPath(scope, methods.get(callee)!.path) ?? '' }));
          return {
            name,
            href: hrefForPath(scope, doc.path) ?? '',
            summary: summaryForPath(scope, doc.path) ?? '',
            effect: effectOf(name),
            via,
            ...inspectHeader(body),
            ...calls,
          } satisfies MethodEntry;
        }),
      ),
    })),
  );
}
