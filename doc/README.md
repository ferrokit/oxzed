# oxzed documentation

[Starlight](https://starlight.astro.build) site describing the `.zed` format,
the official client and the sources.

```sh
npm install
npm run dev       # http://localhost:4321/oxzed/
npm run build     # static site in dist/
```

The site is published at <https://aydev-fr.github.io/oxzed/> by
`.github/workflows/pages.yml` on every push to `main`.

It is served from a sub-path, so `base` is `/oxzed` by default (override it
with `OXZED_BASE`, as the workflow does). Pages still link to each other with
plain root paths such as `](/format/tlv/)`; `plugins/base-links.mjs`, a Sätteri
hast plugin, prefixes those with the base at build time.

Component props and YAML frontmatter never reach that plugin, so the hero
actions and `<LinkCard>` in `src/content/docs/index.mdx` use relative links
instead. Starlight prefixes its own navigation and assets on its own.
