// Build-time projection only. The bundled SDK JSON remains the device authority.
import sdkCatalogue from '../../../unifi_controller_api/device-models.json' with { type: 'json' };
import hardwareSnapshot from '../../../tools/device-models/hardware.json' with { type: 'json' };
import sourceManifest from '../../../tools/device-models/sources.json' with { type: 'json' };

// Readable names for the common `type` values. Display only: filtering and the
// rows still use the raw code, and a type without a label shows its code.
export const TYPE_LABELS = {
  uap: 'Access points',
  usw: 'Switches',
  udm: 'UniFi OS consoles',
  uxg: 'Gateways',
  ugw: 'Security gateways',
  uck: 'Cloud Keys',
  unas: 'Storage',
  uph: 'Phones',
  udb: 'Device bridges',
  ubb: 'Building bridges',
  umbb: 'Mobile broadband',
  utr: 'Travel routers',
  uci: 'Cable internet',
};

/** A keyed object of flat objects (such as radios by band) as a small table; otherwise null. */
export function tableFor(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const entries = Object.entries(value);
  const flat = (item) => item && typeof item === 'object' && !Array.isArray(item)
    && Object.values(item).every((child) => child === null || typeof child !== 'object');
  if (!entries.length || !entries.every(([, item]) => flat(item))) return null;
  const columns = [...new Set(entries.flatMap(([, item]) => Object.keys(item)))].sort();
  return {
    columns,
    rows: entries.map(([key, item]) => [key, ...columns.map((column) => (column in item ? String(item[column]) : ''))]),
  };
}

export function flattenFacts(value, prefix = '') {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return [[prefix || 'Value', value.length ? value.map((item) => typeof item === 'object' ? JSON.stringify(item) : String(item)).join(', ') : 'None recorded']];
  if (typeof value === 'object') {
    return Object.entries(value).flatMap(([key, child]) => flattenFacts(child, prefix ? `${prefix}.${key}` : key));
  }
  return [[prefix || 'Value', String(value)]];
}

export function projectCatalogue(catalogue, hardware, sources) {
  const rows = Object.entries(catalogue).map(([code, record]) => {
    if (!record || typeof record !== 'object' || typeof record.type !== 'string' || !record.type || typeof record.name !== 'string' || !record.name) {
      throw new Error(`Invalid bundled device record: ${code}`);
    }
    const names = record.names ?? {};
    const name = names.fullName || record.name;
    const sku = names.sku || '';
    const capabilities = Array.isArray(record.deviceCapabilities) ? record.deviceCapabilities : [];
    return {
      code, name, sku, type: record.type, abbreviation: names.abbreviation || record.name,
      id: `device-${code}`,
      search: [code, name, sku, record.name, ...capabilities].join(' ').toLocaleLowerCase('en'),
      capabilities,
      historical: !Object.hasOwn(hardware, code),
      typeLabel: TYPE_LABELS[record.type],
      sections: ['ports', 'radios', 'power'].map((key) => ({ key, facts: flattenFacts(record[key]), table: tableFor(record[key]) })),
      recorded: ['ports', 'radios', 'power'].filter((key) => flattenFacts(record[key]).length > 0),
      record,
    };
  }).sort((a, b) => a.name.localeCompare(b.name, 'en') || a.code.localeCompare(b.code, 'en'));
  for (const row of rows) row.details = row.sections.filter((section) => section.facts.length > 0);
  const types = [...new Set(rows.map((row) => row.type))].sort().map((type) => ({
    code: type, label: TYPE_LABELS[type], count: rows.filter((row) => row.type === type).length,
  })).sort((a, b) => b.count - a.count || a.code.localeCompare(b.code, 'en'));
  return {
    rows, types, sources,
    withheld: Object.keys(hardware).filter((code) => !Object.hasOwn(catalogue, code)).sort(),
    historical: rows.filter((row) => row.historical).length,
  };
}

export function loadCatalogue() {
  return projectCatalogue(sdkCatalogue, hardwareSnapshot, sourceManifest);
}
