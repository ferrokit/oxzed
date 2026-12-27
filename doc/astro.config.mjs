// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { satteri } from '@astrojs/markdown-satteri';
import baseLinks from './plugins/base-links.mjs';

// GitHub Pages serves a project page from https://<owner>.github.io/<repo>/.
// The defaults are the published location, so a local `npm run build` matches
// what CI produces; the deploy workflow overrides them with values derived
// from the repository, which keeps forks correct without editing this file.
const site = process.env.OXZED_SITE || 'https://aydev-fr.github.io';
const base = process.env.OXZED_BASE || '/oxzed';

// https://astro.build/config
export default defineConfig({
	site,
	base,
	markdown: {
		// Sätteri is Astro's default Markdown processor; naming it explicitly is
		// what lets the pipeline be extended. The pages link to each other with
		// root-absolute paths, and this keeps them working under `base`.
		// See plugins/base-links.mjs.
		processor: satteri({ hastPlugins: [baseLinks({ base })] }),
	},
	integrations: [
		starlight({
			title: 'oxzed',
			// The mark is the name: the padlock stands for the o.
			logo: { src: './src/assets/oxzed-logo.svg', alt: 'oxzed', replacesTitle: true },
			description:
				"Read and write .zed encrypted archives (Prim'X ZED!), and the format as the official client writes it.",
			defaultLocale: 'root',
			locales: {
				root: { label: 'English', lang: 'en' },
			},
			sidebar: [
				{ label: 'Quickstart', slug: 'quickstart' },
				{ label: 'Usage', slug: 'usage' },
				{
					label: 'The .zed format',
					items: [
						{ label: 'Overview', slug: 'format/overview' },
						{ label: 'OLEPS metadata', slug: 'format/metadata' },
						{ label: 'The _ctlfile', slug: 'format/ctlfile' },
						{ label: 'TLV structures', slug: 'format/tlv' },
						{ label: 'Content encryption', slug: 'format/encryption' },
						{ label: 'Access and keys', slug: 'format/access' },
						{ label: 'Integrity seals', slug: 'format/integrity' },
						{ label: 'Differences from the 2017 spec', slug: 'format/divergences' },
					],
				},
				{
					label: 'The official client',
					items: [
						{ label: 'ZED! FREE', slug: 'client/zed-free' },
						{ label: 'Validation method', slug: 'client/method' },
						{ label: 'The sandbox', slug: 'client/sandbox' },
					],
				},
				{ label: 'Sources', slug: 'sources' },
				{ label: 'Legal notice', slug: 'legal' },
			],
		}),
	],
});
