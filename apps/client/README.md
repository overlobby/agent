# @overlobby/client

The screens of the host app: static React + Vite, embedded in the agent at build
time. The API and its security rules: [crates/agent](../../crates/agent/README.md),
"The app page".

```sh
pnpm --filter @overlobby/client dev      # prints http://localhost:5181/#ticket=…
curl -XPOST localhost:5181/__mock/ticket    # another link; each works once
curl -XPOST localhost:5181/__mock/scenario -d '{"scenario":"online"}'
```

The API there is `mock/`: scenarios in `mock/fixtures.ts`, other controls at the top
of `mock/api.ts`. `scripts/check-dist.mjs` fails the build if any of it ends up in
`dist/`. Against the real agent: build the client, then `overlobby-agent`, run it,
and `overlobby open`.

| Script | What it runs |
| --- | --- |
| `test` | Vitest, every screen in every scenario |
| `test:browser` | Playwright and axe against the mock. Screenshots go to `$CLIENT_SHOTS_DIR` |
| `test:agent` | The embedded app of the real binary against the fake PoP |

Install Chromium once with `pnpm exec playwright install chromium`.

## Rules

- Words are in `src/words.ts`, for a 12-year-old. Not "agent", "PoP", "tunnel",
  "mesh" or "RTT"; tests check. Errors say what happened and what to do.
- It is a desktop app with its own look: `src/styles.css`, and icons, colours and
  controls in `src/ui`.
- `--frame` is also the Windows title bar's colour: change it in
  `crates/app/src/window.rs` too.
- Pictures of games are our own drawings. Nothing loads from other sites.
- Add a city to `src/places.ts` before we open in it; until then its raw name shows.
- Keep the list in `components/ReportBug.tsx` true when
  `crates/agent/src/local/bugreport.rs` changes.
