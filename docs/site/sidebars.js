// @ts-check

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  clientSidebar: [
    {
      type: 'doc',
      id: 'intro',
      label: 'Overview & Quickstart',
    },
    {
      type: 'doc',
      id: 'configuration',
      label: 'Client Onboarding & Configuration',
    },
    {
      type: 'doc',
      id: 'use-cases',
      label: 'Client Use Cases & Workflows',
    },
    {
      type: 'doc',
      id: 'api-reference',
      label: 'REST API Reference & Examples',
    },
    {
      type: 'doc',
      id: 'go-sdk',
      label: 'Go Client SDK & Demo App',
    },
    {
      type: 'doc',
      id: 'deployment',
      label: 'Installation & K8s Deployment',
    },
  ],
};

module.exports = sidebars;
