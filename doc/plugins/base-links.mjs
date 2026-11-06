/**
 * Sätteri hast plugin: prefix root-absolute links and asset references with
 * the site's base path.
 *
 * The pages link to each other as `](/format/tlv/)`. Astro does not rewrite
 * those, so on a project page served from `/oxzed/` every one of them would
 * land outside the site. This visits the rendered anchors and images and
 * prefixes a root-absolute `href` or `src` with the base, which lets the
 * Markdown sources keep their plain root paths.
 *
 * Protocol-relative (`//host/x`) and already-prefixed paths are left alone.
 *
 * @param {{ base?: string }} options
 * @returns a plugin entry, or `null` when the site is served from the domain
 *   root and there is nothing to do (Sätteri skips `null` entries).
 */
export default function baseLinks({ base = '/' } = {}) {
	const prefix = base.replace(/\/+$/, '');
	if (!prefix) return null;

	/** @param {string} value */
	const rewrite = (value) => {
		if (!value.startsWith('/') || value.startsWith('//')) return value;
		if (value === prefix || value.startsWith(`${prefix}/`)) return value;
		return prefix + value;
	};

	return {
		name: 'oxzed-base-links',
		element: {
			filter: ['a', 'img'],
			visit(node, ctx) {
				const props = node.properties;
				if (!props) return;
				for (const key of ['href', 'src']) {
					const value = props[key];
					if (typeof value !== 'string') continue;
					const next = rewrite(value);
					if (next !== value) ctx.setProperty(node, key, next);
				}
			},
		},
	};
}
