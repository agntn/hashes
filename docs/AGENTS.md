# docs/

Docus site for `@agntn/hashes` at hashes.agntn.dev. Markdown lives in `content/`. The playground is a Vue page that imports the library into the browser. Two routes answer at request time: `/mcp`, the Docus MCP server with every tool of `hashes mcp` beside its own `list-pages` and `get-page`, and `/.well-known/mcp/server-card.json`, its discovery card.

## Layout

```
docs/
├── DESIGN.md                      # the instruments this site owns and where it departs from the agntn design system
├── nuxt.config.ts                 # extends: ['docus'], cloudflare_module preset (Workers), @agntn/hashes and #tool-operations aliased to ../src
├── shiki-theme.ts                 # code block theme, every colour a --shiki-token-* variable from app.css
├── app/app.config.ts              # title, github, theme, the Nuxt UI variants in the instrument grammar
├── app/app.css                    # theme tokens, the shared `console-*` and `hero-*` grammar, `hashes-*` classes
├── app/components/                # Docus overrides: header, tabs, sidebar, table of contents, page links, surround, callout; icons are Lucide and token, brands simple-icons
├── app/components/content/        # MDC components (`::landing-home`, `::algorithm-facts`, `::algorithm-roster`), the landing instruments, Prose* overrides, HashesPlayground
├── app/components/OgImage/        # Docs.takumi and Landing.takumi override the Docus OG templates
├── app/assets/fonts.css           # @font-face for the TTFs served from public/fonts (site and OG images)
├── app/composables/               # useLandingHash (one clock for every live panel), useSubNavigation, useCopied, useRosterFlip
├── app/workers/search.ts          # hashes_digest_search off the main thread, for the playground
├── app/utils/                     # algorithms table (icons, blurbs, chains over the library's info()), tools (the agent tools' text), tokens, roster, formatting
├── app/pages/playground.vue       # playground, own route outside the docs layout, its own useSeo and OG image
├── server/api/__sitemap__/pages.ts # the Vue pages the Docus sitemap source cannot see
├── server/mcp/index.ts            # the Docus MCP handler at /mcp: the page tools, then every hash tool through `toToolkitTools`, introduced like `hashes mcp` by `src/server-info.ts`
├── server/plugins/server-card.ts  # puts the same tools and `serverInfo` on `/.well-known/mcp/server-card.json`
├── server/utils/hash-tools.ts     # `hashTools`, the capped list both of them serve
├── public/                        # fonts, favicon.svg and the icons and manifest cut from it
├── content/index.md               # landing
├── content/1.guide/               # getting started, hashing, HMAC and verify, KDFs, length extension, identify, search, CLI, agents, custom, playground
└── content/2.algorithms/          # overview, one page per algorithm in listing order
```

## Commands

```bash
pnpm install          # here or at the root, either one installs the whole workspace
pnpm dev              # http://localhost:3000
pnpm build            # Cloudflare Workers output in .output/, content routes prerendered
pnpm deploy           # build, then wrangler deploy to hashes.agntn.dev
pnpm exec nuxt prepare && pnpm exec vue-tsc --noEmit -p .nuxt/tsconfig.app.json   # type check, .vue files included
```

No `--extends docus` on these, whatever the Docus docs say: `nuxt.config.ts` already extends it, and on Nuxt 4.6 the flag stacks the layer's arrays twice, so `robots.txt` came out with two `User-agent: *` groups.

Deployment: Workers Builds with root directory `docs`. Its `pnpm install` there installs the whole workspace from the root lockfile, root `node_modules` included. Nitro preset `cloudflare_module`. Nuxt Content wants a D1 binding named `DB`. `wrangler.jsonc` carries it plus the `NUXT_SITE_URL` var. The database `agntn-hashes` lives in the EU jurisdiction, which is set at creation; the binding names it by id alone. Pull request previews get their own database, `agntn-hashes-preview`, also EU, through the `previews` block, so a preview build never writes to production. Workers Builds runs `wrangler preview` for a branch, and since Wrangler 4.147 it won't start without that block. A preview takes nothing from the top level, so a new binding goes into both or the preview runs without it. No KV binding. Nothing is fetched, so nothing is cached.

`@agntn/hashes` is an alias in `nuxt.config.ts` for `../src/index.ts`, and `#tool-operations` for `../src/tool-operations.ts`. Vite bundles the checkout's sources for the browser and Nitro gets the same alias for the prerender, so `dist/` is never touched. That works because nothing under `src/index.ts` or `src/tool-operations.ts` imports `node:*` or npm; the executors take only types from `@agntn/tools`. `src/mcp.ts` does import npm, see [MCP](#mcp). A bare import in `../src` resolves from the repo root upward, never from `docs/node_modules`, and it finds the root's copy there, on Workers Builds too. When `docs/` imports the same package itself, it takes the version from the same catalog entry and goes into `vite.resolve.dedupe`.

The library needs `Uint8Array` with native hex and base64 (`toHex`, `fromHex`, `fromBase64`), in the browser as on Node 26. A browser without them can't run the playground. TypeScript 5.9 from the `nuxt` catalog has no types for them yet, so the type check under Commands reports them in `../src`. Those lines are the library's, checked by the root `tsc`; count only errors under `app/`. The root runs TypeScript 7, which vue-tsc can't load, hence the second catalog.

`docs/` is a plain member of the root workspace, without hoisting, so it lists every package it imports, types included. `@nuxt/content`, `@nuxt/ui` and `shiki` sit in `devDependencies` only for `import type`; without the first two vue-tsc loses the Docus collection types and every page turns `never`.

Versions come from the `deps`, `dev` and `nuxt` catalogs in the root `pnpm-workspace.yaml`, and the overrides there (`vite` as `vite-plus-core`) apply here too.

## MCP

`server/utils/hash-tools.ts` imports `../src/mcp.ts` by path, like `src/server-info.ts`, and keeps `memoryCappedTools(WORKER_MEMORY)` as `hashTools`. `server/mcp/index.ts` hands it to `toToolkitTools` from `@agntn/tools/toolkit`, and `server/plugins/server-card.ts` to `serverCardHook`, so the discovery card lists exactly what `/mcp` serves. Without the plugin the card shows the two Docus page tools and not one hash. A tool added to `src/tools.ts` shows up here without an edit. It comes as `hashesTools` from `src/tools.ts`, never through `recordedTools` from `src/record.ts`: the worker keeps no hashes table and loads no `@agntn/databases` until edge hosts get a plan of their own. `HASHES_RECORD=0` in both `vars` blocks of `wrangler.jsonc` keeps the library's own `hash()` quiet there too, and `nuxt.config.ts` sets it for the prerender. `test/record.test.ts` fails the day one call here leaves a row. `tools` is a function that puts them after `getMcpTools({ event })`: an array replaces the toolkit's own pool, and `list-pages` and `get-page` would go with it. The adapter gives the toolkit a `z.looseObject({})` whose `toJSONSchema` returns the tool's own schema, so `tools/list` shows what `hashes mcp` lists, Zod waves any object through, and the library turns a bad one down in its own words, sanitized. A call with no `arguments` at all reads as `{}`, the way stdio does. `WORKER_MEMORY` caps a KDF at 64 MiB, since an isolate gets 128 MB and the tool limits allow 256 MiB, which failed on the preview with `Invalid typed array length`. `memoryCappedTools` wraps each tool's `execute` and answers with a result, not a `ToolInputError`, because the adapter's copy of `@agntn/tools` may not know the library's class. Every answer is the text `hashes mcp` gives. Progress would need `mcp: { sessions: { enabled: true } }`, and no hash tool reports any, so the handler stays stateless. `test/docs-mcp.test.ts` runs the card plugin against a stubbed `defineNitroPlugin`, loads the handler and calls the tools through an SDK v1 server with Zod and the adapter from `docs/node_modules`, which the one root install fills like any other. `tsc` sees two copies of `ToolDefinition` there, the root's and this one, and since `@agntn/tools` 0.2.4 they fit each other (agntn/tools#95), so `test/tsconfig.json` no longer needs `paths` to pretend there's only one.

`src/mcp.ts` is the one file the site loads that imports npm: `@agntn/tools` and `@modelcontextprotocol/server`. Both are dependencies here, from the same `deps` catalog entries as the root's, and listed in `vite.resolve.dedupe`. They run on the worker only, so they stay out of `optimizeDeps`.

On the `cloudflare_module` preset the toolkit hands its server to `createMcpHandler` from `agents`, which tells an SDK v1 server apart with `instanceof`. pnpm installs one copy of `@modelcontextprotocol/sdk` per `zod` peer it resolves, and two copies fail every request with "createMcpHandler received an unsupported server". The catalog pins the SDK and `zod` once for the whole workspace, so there's one copy and no `nitro.alias` forcing it. A second `.pnpm/@modelcontextprotocol+sdk@*` directory is the sign it split again.

The worker hashes whatever an MCP client sends it and keeps none of it. The pages still compute everything in the tab, which is what the footer promises.

## Live values

- Every number on the landing, in the rosters and on the algorithm pages comes from the library at render time. `ALGORITHMS` in `app/utils/algorithms.ts` maps `builtinAlgorithms` through `create(name).info()`. An algorithm added to the library shows up in the rosters and the registry grid by itself; its icon, blurb and the chains that use it need one line in `PRESENTATION`, which the type requires.
- `useLandingHash` hashes `hello world` and the same text with one bit flipped through every digest, for the avalanche panel, the file, the verdict and the tool call. The KDFs stay out of that walk, since each step would run their full cost in the page.
- Every text a tool would hand a model, in the `03 Full tool response` rows and the playground, comes from `src/tool-operations.ts` through the `#tool-operations` alias. The page runs the executors the MCP server runs, not a copy.
- The counts in prose (the headline, the OG image, the SEO description, the playground) come from `ALGORITHMS.length`, `HMAC_COUNT` and `FAMILIES` through `spellOut`. Frontmatter and `content/` can't call a function, so they never state a count. `::algorithm-roster` goes where a list would.
- The samples are deterministic, so SSR and the client agree and hydration doesn't flicker. Keep it that way. No `Math.random`, no clock inside a computed, and no KDF without a salt on a page: it would draw a new one on the client.
- `ownOptions` in `app/utils/algorithms.ts` is the library's `oneRoundOptions`: it leaves out `rounds` and `chain`, which every fixed digest takes, so the rosters, the registry tooltips and the OG chips show only what sets an algorithm apart. The playground reads `callOptions`, which keeps them, except in HMAC and Extend, which run one round and offer exactly what their errors name.
- `SAMPLE_OPTIONS` gives the KDF pages and the playground chips a fixed salt and a small cost. The real defaults (600000 PBKDF2 rounds, scrypt at N 16384) take seconds in a tab. `EXTEND_OPTIONS` gives the Extend sample what keeps the state whole, HAVAL's `bits: 256`.
- `HashesPlayground.vue` reads the deep link through a `watch(route.query)` registered in `onMounted` that fires once, the ciphers way. A prerendered page hydrates with an empty `route.query` and Nuxt restores the address only afterwards. Reading `window.location.search` in `onMounted` worked on `nuxt dev` and did nothing on the deployed worker. It writes state back with `router.replace` on every change and runs a call 250 ms after the form stops changing, so a KDF at its real cost blocks once, not on every key.
- Search is the one call that doesn't run in the page: it can hash for seconds, so `app/workers/search.ts` runs `hashDigestSearch` in a module worker and posts the running count, then the tool's text. A new call terminates a busy worker instead of queueing behind it. `vite.worker.format` is `es`, since the worker imports the library and an `iife` worker can't split chunks. Reka refuses `""` as a menu value, so the joiner menu keys each joiner by its JSON literal, and the family, category and algorithm menus of List key "every" as `*` through `everyModel`, while the call still reads `""`.
- A CLI line the playground prints with something the visitor typed goes through `commandLine` in `app/utils/format.ts`, so a new operation doesn't glue its own; only List, built from menus, skips it. A positional that starts with a dash would pass for a flag, so then the flags go first and `--` ends them. A lone `-` is stdin to the CLI, so that input arrives through `printf %s - |`. Algorithm options go through `optionFlags`, which spells them in kebab case like the CLI: `keyLength` is `--key-length`. `test/playground-cli.test.ts` runs those lines through `src/cli.ts` in `sh`.
- The playground catches `HashError` and shows the class name and the message. Anything else is a bug in the library and belongs there, not in a try/catch here.
- The FNV-1a file on the landing (`LandingCustom.vue`) is a literal. Its comment `e40c292c` was checked by running the file against the library; check it again if you touch it.

## SEO

- `seo.schema` in `app/app.config.ts` emits the landing JSON-LD: `WebSite`, the agntn `Organization` as publisher, and a free `SoftwareApplication` with `sameAs` on GitHub and npm.
- `server/api/__sitemap__/pages.ts` hands `@nuxtjs/sitemap` the Vue pages in `PAGES` through `sitemap.sources`, since the Docus source lists `content/` only; a new page under `app/pages/` goes there too.
- `public/favicon.svg` is the source, the PNGs and the `.ico` are cut from it with ImageMagick. Both MCP servers show `favicon.svg` and `icon-512.png` as their icons, so `test/mcp.test.ts` fails when either goes missing.

## OG images

- `app/components/OgImage/Docs.takumi.vue` and `Landing.takumi.vue` override the Docus templates and are rendered by Takumi at build time. Takumi has no CSS variables, so the theme colours are repeated there as literals. An algorithm page's card is built from its `info()`, not from the description.
- `app/assets/fonts.css` declares the Figtree and Fira Code TTFs in `public/fonts`, which is where nuxt-og-image reads them.
- A `: ` in a frontmatter description is a YAML mapping and the page vanishes from the prerender. Commas and a closing period are fine, the OG files are named by a hash.

## Constraints

- Text a visitor types into the playground is rendered as text, through interpolation or a `<pre>`. Never `v-html`, never evaluate.
- The sidebar takes a guide page's icon from `NAV_ICONS` in `app/composables/useSubNavigation.ts`, not from its frontmatter, so a new page goes there too.
- Every vector quoted in `content/` came out of the library in `src/`. Check a new one the same way, and against an outside reference where one exists.
- The site makes no network request for its own work and stays that way. The footer says so.
