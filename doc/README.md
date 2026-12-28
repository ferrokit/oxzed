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

## Two languages

The site is in English, the default, and in French. An English page is
`src/content/docs/<page>.md`, served at `/oxzed/<page>/`; its French
translation is `src/content/docs/fr/<page>.md`, served at `/oxzed/fr/<page>/`.
A page without a translation is shown in English with a notice.

- English is the reference: change it first, then the French page.
- Links between French pages start with `/fr/`, as in `](/fr/format/tlv/)`.
- Commands, their output, error messages, tags and file names stay as the
  tool prints them, in both languages.
- The sidebar labels are translated in `astro.config.mjs`.

## Diagrams

No diagram drawn with characters: a diagram is an SVG file in
`src/assets/diagrams/`, one per language (`<name>.en.svg`, `<name>.fr.svg`),
referenced from the page as an image with a text alternative. Formulas,
hexadecimal dumps and command output stay in code blocks.

## Sources

Pages live in `src/content/docs/`.
