// @ts-check
import { satteri } from '@astrojs/markdown-satteri';
import sitemap from '@astrojs/sitemap';
import { defineConfig, fontProviders } from 'astro/config';
import { publicImageAttrs } from './src/plugins/public-image-attrs.mjs';

// https://astro.build/config
export default defineConfig({
  site: 'https://ryan-weil.github.io',
  integrations: [sitemap()],

  // URLs from the old Jekyll site. Each one becomes a small static page that
  // forwards visitors (and search engines) to the new location.
  redirects: {
    '/posts/AGENT-TESLA-1': '/research/agent-tesla-1/',
    '/posts/AGENT-TESLA-2': '/research/agent-tesla-2/',
    '/posts/LUMMA-STEALER': '/research/lumma-stealer/',
    '/about': '/',
    '/archives': '/research/',
    '/categories': '/research/',
    '/categories/malware': '/research/',
    '/tags': '/research/',
  },

  markdown: {
    processor: satteri({ hastPlugins: [publicImageAttrs()] }),
    shikiConfig: {
      themes: { light: 'github-light', dark: 'github-dark-dimmed' },
      defaultColor: false,
    },
  },

  fonts: [
    {
      provider: fontProviders.fontsource(),
      name: 'Inter',
      cssVariable: '--font-inter',
      weights: ['400 700'],
      styles: ['normal'],
      subsets: ['latin'],
      fallbacks: ['system-ui', 'sans-serif'],
    },
    {
      provider: fontProviders.fontsource(),
      name: 'JetBrains Mono',
      cssVariable: '--font-jetbrains-mono',
      weights: ['400 700'],
      styles: ['normal'],
      subsets: ['latin'],
      fallbacks: ['ui-monospace', 'monospace'],
    },
  ],
});
