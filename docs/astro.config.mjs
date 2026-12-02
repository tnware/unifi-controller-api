// @ts-check
import { readFileSync } from 'node:fs';

import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import codeblocks, { linksValidatorExclude } from 'starlight-codeblocks';
import starlightLinksValidator from 'starlight-links-validator';
import starlightPydocs, { pydocsSidebarGroup } from 'starlight-pydocs';

const REPO = 'tnware/unifi-controller-api';
const BASE = '/unifi-controller-api';

/** Code themes shared by prose code blocks (Expressive Code) and API signatures (Shiki). */
const loadTheme = (name) => JSON.parse(readFileSync(new URL(`./src/themes/${name}.json`, import.meta.url), 'utf8'));
const darkCode = loadTheme('console-dark');
const lightCode = loadTheme('console-light');

export default defineConfig({
  site: 'https://tnware.github.io',
  base: BASE,
  trailingSlash: 'always',
  devToolbar: { enabled: false },
  vite: {
    // The changelog page reads ../CHANGELOG.md from the repository root.
    server: { fs: { allow: ['..'] } },
  },
  markdown: {
    shikiConfig: { themes: { light: lightCode, dark: darkCode } },
  },
  integrations: [
    starlight({
      title: 'unifi-controller-api',
      description:
        'An unofficial Python client for local UniFi Network controllers: sites, devices, clients, statistics and commands.',
      logo: { src: './src/assets/logo.svg', alt: 'unifi-controller-api' },
      favicon: '/favicon.svg',
      head: [
        { tag: 'meta', attrs: { name: 'theme-color', content: '#151619', media: '(prefers-color-scheme: dark)' } },
        { tag: 'meta', attrs: { name: 'theme-color', content: '#f4f5f7', media: '(prefers-color-scheme: light)' } },
      ],
      social: [{ icon: 'github', label: 'GitHub', href: `https://github.com/${REPO}` }],
      editLink: { baseUrl: `https://github.com/${REPO}/edit/main/docs/` },
      lastUpdated: true,
      credits: false,
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
      customCss: [
        '@fontsource-variable/archivo/wdth.css',
        '@fontsource/ibm-plex-mono/400.css',
        '@fontsource/ibm-plex-mono/500.css',
        './src/styles/theme.css',
        './src/styles/components.css',
        './src/styles/api-reference.css',
      ],
      components: {
        Hero: './src/components/overrides/Hero.astro',
        Footer: './src/components/overrides/Footer.astro',
      },
      expressiveCode: {
        themes: [darkCode, lightCode],
        useStarlightUiThemeColors: true,
        styleOverrides: {
          borderRadius: '6px',
          codeFontFamily: 'var(--__sl-font-mono)',
          uiFontFamily: 'var(--__sl-font)',
          frames: { shadowColor: 'transparent' },
        },
      },
      plugins: [
        // Must come before anything else that touches the Expressive Code options.
        codeblocks(),
        starlightPydocs({
          packages: [
            {
              name: 'unifi_controller_api',
              label: 'Python API',
              search: ['..'],
              docstringStyle: 'google',
              members: {
                // Document every object once, where it is defined. The package and
                // `models` re-export these names; links to the short import paths
                // still resolve to the defining module.
                exclude: [
                  'unifi_controller_api.UnifiController',
                  'unifi_controller_api.Unifi*',
                  'unifi_controller_api.LLDPEntry',
                  'unifi_controller_api.export_csv',
                  'unifi_controller_api.export_json',
                  'unifi_controller_api.to_dict_list',
                  'unifi_controller_api.models.Unifi*',
                  'unifi_controller_api.models.LLDPEntry',
                  'unifi_controller_api.export.T',
                  '**.logger',
                ],
              },
              sidebar: { collapsed: false },
            },
          ],
          inventories: ['python', { url: 'https://requests.readthedocs.io/en/latest/objects.inv' }],
          components: {
            SourceLink: './src/components/pydocs/SourceLink.astro',
          },
        }),
        starlightLinksValidator({
          errorOnInvalidHashes: true,
          // Generated API pages are injected routes the validator cannot see; links
          // into them are written with <Api>, which fails the build on unknown names.
          exclude: ({ link }) => linksValidatorExclude({ link }) || link.startsWith(`${BASE}/api/`),
        }),
      ],
      sidebar: [
        {
          label: 'Start here',
          items: [
            { slug: 'getting-started/installation' },
            { slug: 'getting-started/quick-start' },
            { slug: 'getting-started/connecting' },
          ],
        },
        {
          label: 'Guides',
          items: [
            { slug: 'guides/models-and-raw-data' },
            { slug: 'guides/sites-and-devices' },
            { slug: 'guides/clients' },
            { slug: 'guides/network-configuration' },
            { slug: 'guides/firewall-rules', badge: { text: 'writes', variant: 'caution' } },
            { slug: 'guides/statistics' },
            { slug: 'guides/device-commands', badge: { text: 'writes', variant: 'caution' } },
            { slug: 'guides/exporting' },
            { slug: 'guides/errors-and-logging' },
          ],
        },
        {
          label: 'Reference',
          items: [{ slug: 'reference/methods' }, pydocsSidebarGroup],
        },
        {
          label: 'Project',
          items: [{ slug: 'project/official-api' }, { slug: 'project/contributing' }, { slug: 'project/changelog' }],
        },
      ],
    }),
  ],
});
