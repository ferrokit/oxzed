// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	integrations: [
		starlight({
			title: 'oxzed',
			description:
				"The .zed encrypted archive format (Prim'X ZED!), as observed on the 2025 client.",
			defaultLocale: 'root',
			locales: {
				root: { label: 'English', lang: 'en' },
			},
			sidebar: [
				{ label: 'Installation and usage', slug: 'usage' },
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
