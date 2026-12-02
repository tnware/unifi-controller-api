// @ts-check
/**
 * Inputs for starlight-llms-txt, built from the repository's agent skill so the
 * guidance in llms.txt is the skill's own operating contract, not a second copy.
 *
 * Runs in Node from astro.config.mjs, so it reads files with fs.
 */
import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

export const REPO = 'tnware/unifi-controller-api';
export const SITE = 'https://tnware.github.io';
export const BASE = '/unifi-controller-api';
export const DOCS_URL = `${SITE}${BASE}`;

const SKILL_DIR = 'skills/unifi-controller-api';
const root = new URL('../../../', import.meta.url);

/** The commit being built, so skill links match the documented revision. */
function sourceRef() {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
  try {
    return execSync('git rev-parse HEAD', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return 'main';
  }
}

const ref = sourceRef();

/** Raw file URL at the built revision; agents read raw Markdown more reliably than GitHub's HTML view. */
export const rawUrl = (path) => `https://raw.githubusercontent.com/${REPO}/${ref}/${path}`;

/** The skill's "Operating contract" section, with relative links made absolute. */
function operatingContract() {
  const skill = readFileSync(new URL(`${SKILL_DIR}/SKILL.md`, root), 'utf8').replace(/\r\n/g, '\n');
  const section = skill.split('\n## Operating contract\n')[1]?.split('\n## ')[0]?.trim();
  if (!section) throw new Error(`[docs] ${SKILL_DIR}/SKILL.md has no "## Operating contract" section.`);
  return section.replace(/\]\((?!https?:|#)([^)]+)\)/g, (_, target) => `](${rawUrl(`${SKILL_DIR}/${target}`)})`);
}

/** Text placed after the description in llms.txt (the format allows no headings here). */
export function llmsDetails() {
  return [
    `This library is an unofficial client for the controller's private API, not Ubiquiti's official API-key SDK. ` +
      `Agents using it should follow the project's agent skill, [SKILL.md](${rawUrl(`${SKILL_DIR}/SKILL.md`)}), ` +
      `and the references next to it from the same revision. Its operating contract:`,
    operatingContract(),
    `Look methods up in the [method index](${DOCS_URL}/reference/methods/) or the ` +
      `[Python API reference](${DOCS_URL}/api/unifi_controller_api/llms.txt) before writing requests, and confirm ` +
      `signatures in the installed package: these docs are built from a release and can be newer than the install.`,
  ].join('\n\n');
}

export const llmsOptionalLinks = [
  {
    label: 'Python API reference',
    url: `${DOCS_URL}/api/unifi_controller_api/llms.txt`,
    description: 'Every module, class, method and model, generated from the docstrings, as Markdown.',
  },
  {
    label: 'Agent skill',
    url: rawUrl(`${SKILL_DIR}/SKILL.md`),
    description: 'The full setup, safe-read and change-safety procedure, with references and a guarded example.',
  },
  {
    label: 'Official UniFi API',
    url: 'https://developer.ui.com/',
    description: "Ubiquiti's documented API-key API, to compare before choosing an integration.",
  },
];
