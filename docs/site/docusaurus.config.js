// @ts-check
const {themes: prismThemes} = require('prism-react-renderer');

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'Arkhos File Vault',
  tagline: 'Multi-Cloud Envelope Encryption & Pre-Signed Storage Gateway for Client Applications',
  favicon: 'img/arkhos-icon-pixel.png',

  url: 'https://zarathon.github.io',
  baseUrl: process.env.DOCUSAURUS_BASE_URL || '/arkhos/',
  trailingSlash: false,

  organizationName: 'zarathon',
  projectName: 'arkhos',

  onBrokenLinks: 'throw',
  onBrokenMarkdownLinks: 'warn',

  i18n: {
    defaultLocale: 'en',
    locales: ['en', 'pt-BR'],
    localeConfigs: {
      en: {
        label: 'English',
        htmlLang: 'en-US',
      },
      'pt-BR': {
        label: 'Português (Brasil)',
        htmlLang: 'pt-BR',
      },
    },
  },

  markdown: {
    mermaid: true,
  },
  themes: ['@docusaurus/theme-mermaid'],

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          routeBasePath: '/',
          sidebarPath: require.resolve('./sidebars.js'),
        },
        blog: false,
        theme: {
          customCss: require.resolve('./src/css/custom.css'),
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      colorMode: {
        defaultMode: 'dark',
        disableSwitch: false,
        respectPrefersColorScheme: false,
      },
      navbar: {
        title: 'Arkhos Client Docs',
        logo: {
          alt: 'Arkhos Vault Logo',
          src: 'img/arkhos-icon-pixel.png',
        },
        items: [
          {
            type: 'docSidebar',
            sidebarId: 'clientSidebar',
            position: 'left',
            label: 'Client Guide',
          },
          {
            to: '/use-cases',
            label: 'Use Cases',
            position: 'left',
          },
          {
            to: '/api-reference',
            label: 'API Examples',
            position: 'left',
          },
          {
            to: '/go-sdk',
            label: 'Go SDK',
            position: 'left',
          },
          {
            to: '/deployment',
            label: 'K8s & Deployment',
            position: 'left',
          },
          {
            type: 'localeDropdown',
            position: 'right',
          },
          {
            href: 'https://github.com/zarathon/arkhos',
            label: 'GitHub',
            position: 'right',
          },
        ],
      },
      footer: {
        style: 'dark',
        links: [
          {
            title: 'Client Documentation',
            items: [
              {
                label: 'Overview & Quickstart',
                to: '/',
              },
              {
                label: 'Onboarding & Configuration',
                to: '/configuration',
              },
              {
                label: 'Client Use Cases',
                to: '/use-cases',
              },
            ],
          },
          {
            title: 'Developers & SDK',
            items: [
              {
                label: 'REST API Reference & cURL Examples',
                to: '/api-reference',
              },
              {
                label: 'Go Client SDK (pkg/arkhos)',
                to: '/go-sdk',
              },
            ],
          },
          {
            title: 'Open Source',
            items: [
              {
                label: 'GitHub Repository',
                href: 'https://github.com/zarathon/arkhos',
              },
            ],
          },
        ],
        copyright: `Copyright © ${new Date().getFullYear()} Arkhos Open Source Project. Licensed under Apache 2.0.`,
      },
      prism: {
        theme: prismThemes.github,
        darkTheme: prismThemes.dracula,
        additionalLanguages: ['bash', 'json', 'go'],
      },
    }),
};

module.exports = config;
