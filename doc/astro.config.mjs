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
				// French pages live in src/content/docs/fr/, one per English page.
				// Their links to other pages start with /fr/.
				fr: { label: 'Français', lang: 'fr' },
			},
			sidebar: [
				{ label: 'Quickstart', translations: { fr: "Démarrage rapide" }, slug: 'quickstart' },
				{ label: 'Installation', slug: 'install' },
				{ label: 'Usage', translations: { fr: "Utilisation" }, slug: 'usage' },
				{ label: 'The library', translations: { fr: "La bibliothèque" }, slug: 'library' },
				{
					label: 'The .zed format', translations: { fr: "Le format .zed" },
					items: [
						{ label: 'Overview', translations: { fr: "Vue d'ensemble" }, slug: 'format/overview' },
						{ label: 'OLEPS metadata', translations: { fr: "Métadonnées OLEPS" }, slug: 'format/metadata' },
						{ label: 'The _ctlfile', translations: { fr: "Le _ctlfile" }, slug: 'format/ctlfile' },
						{ label: 'TLV structures', translations: { fr: "Structures TLV" }, slug: 'format/tlv' },
						{ label: 'Content encryption', translations: { fr: "Chiffrement du contenu" }, slug: 'format/encryption' },
						{ label: 'Access and keys', translations: { fr: "Accès et clés" }, slug: 'format/access' },
						{ label: 'Integrity seals', translations: { fr: "Sceaux d'intégrité" }, slug: 'format/integrity' },
						{ label: 'Differences from the 2017 spec', translations: { fr: "Écarts avec la spécification de 2017" }, slug: 'format/divergences' },
					],
				},
				{
					label: 'The official client', translations: { fr: "Le client officiel" },
					items: [
						{ label: 'ZED! FREE', slug: 'client/zed-free' },
						{ label: 'Validation method', translations: { fr: "Méthode de validation" }, slug: 'client/method' },
						{ label: 'The sandbox', translations: { fr: "Le bac à sable" }, slug: 'client/sandbox' },
					],
				},
				{ label: 'Roadmap', translations: { fr: "Feuille de route" }, slug: 'roadmap' },
				{ label: 'Sources', slug: 'sources' },
				{ label: 'Legal notice', translations: { fr: "Mentions légales" }, slug: 'legal' },
			],
		}),
	],
});
