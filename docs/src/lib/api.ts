/**
 * Build-time access to the generated API reference.
 *
 * Hand-written pages link to the reference through these helpers rather than
 * through hard-coded URLs, so a renamed or removed symbol fails the build
 * instead of leaving a dead link.
 */
import context from 'virtual:starlight-pydocs/context';
import { apiCardFor, createRenderScope, hrefForPath, summaryForPath } from 'starlight-pydocs/render';
import type { RenderScope } from 'starlight-pydocs/render';

export const PACKAGE = 'unifi_controller_api';
export const CLIENT_CLASS = `${PACKAGE}.api_client.UnifiController`;

let scope: Promise<RenderScope> | undefined;

/** The render scope for the one documented package, built once per build. */
export function getScope(): Promise<RenderScope> {
  const pkg = context.packages.find((entry) => entry.name === PACKAGE);
  if (!pkg) throw new Error(`[docs] starlight-pydocs is not configured for '${PACKAGE}'.`);
  scope ??= createRenderScope(context, pkg.base);
  return scope;
}

export interface ApiSymbol {
  /** Dotted path the symbol is documented at. */
  path: string;
  kind: string;
  href: string;
  summary: string | undefined;
  /** Lines for starlight-codeblocks' hover card. */
  card: { head: string; summary?: string | undefined; source?: string | undefined } | undefined;
}

/**
 * Resolve a name as an author would write it (`UnifiController.get_unifi_site`,
 * `exceptions.UnifiAPIError`, or a full dotted path) to one documented symbol.
 *
 * @throws When nothing matches or the name is ambiguous, naming the candidates.
 */
export async function resolveSymbol(name: string): Promise<ApiSymbol> {
  const s = await getScope();
  const qualified = name.startsWith(`${PACKAGE}.`) ? name : `${PACKAGE}.${name}`;

  let matches = s.model.symbols.filter((symbol) => symbol.path === qualified);
  if (matches.length === 0) {
    matches = s.model.symbols.filter((symbol) => symbol.path.endsWith(`.${name}`));
  }

  if (matches.length !== 1) {
    const hint =
      matches.length === 0
        ? 'No documented symbol has that name.'
        : `It matches ${matches.length} symbols: ${matches.map((m) => m.path).join(', ')}.`;
    throw new Error(`[docs] <Api name="${name}"> does not resolve to one API symbol. ${hint}`);
  }

  const [symbol] = matches;
  const href = hrefForPath(s, symbol.path);
  if (!href) throw new Error(`[docs] <Api name="${name}"> resolved to ${symbol.path}, which has no page.`);

  return {
    path: symbol.path,
    kind: symbol.kind,
    href,
    summary: summaryForPath(s, symbol.path),
    card: apiCardFor(s, { kind: 'internal', path: symbol.path }, 'Open docs'),
  };
}
