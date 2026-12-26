# 11. Screens

Read this before steps 9, 18, 19, 20 and 21 of `../PLAN.md`. The look is in `../mockup/`. Sources and reasons are in
`../research/07-frontend.md`. Names and shapes come from `00-shapes.md`.

## 1. The look

**Light through glass.** The attacker is light that comes in from the left. Every setting is a pane of glass. An open setting
lets the light through and bends it. A closed one stops it, and its edge turns green. A check we couldn't make leaves a dotted
line. What the light reaches turns red. So the picture answers two questions by itself: does the light get to the data, and
where could I stop it? A dark room, one violet, a glass bar that floats at the top, a sheet that slides up from the bottom.
No sidebar, no wall of boxes, no scores.

**First the owner says yes to `../mockup/index.html`.** No screen gets built before that. Some things are not in the mockup
yet. Each of them gets a picture there and its own yes, before the step that builds it:

| Not in the mockup yet | Before step |
|---|---|
| "Set up read access", the first visit and the sign-in problems. The scan map without light. **Accepted on 2026-12-25** | 9 |
| Dotted light in the big map. Thin grey lines where no light arrives | 18 |
| Pages for servers that are open, shut, "might" and quiet. A way that runs through no server. Search and filter | 18 |
| The five states of a fix | 19 |
| Past scans, "Since your last scan" on its own page | 20 |
| Settings, AI text | 21 |

**Where the real app differs from the mockup, on purpose:**

| Mockup | App | Why |
|---|---|---|
| The light comes on while the scan runs | Panes appear without light. The light comes on at the end | Halfway, a path could still be wrong (`03-collector.md`, section 6) |
| Five rounds are listed from the start | Rounds are added as they happen. No percentage | Nobody knows beforehand how many rounds and calls it takes |
| Only the first server can be opened | Every server can | |
| 24 hex values and 24 see-through colours are written inside components | All colours live in `styles.css` | One place to change the look (section 4) |

## 2. The parts, and where they come from

Most of a frontend is solved. We take finished parts and write only what nobody else has: the light map, the light strip and
what stands in the sheet.

### 2.1 Packages

Installed together in one trial project, type-checked, built and tested on 2026-12-24 and 25. Only dagre wasn't tried. Pinned
exactly, no `^`. The yes to step 9 covers this list, except the last line.

| For | Package | Version | Licence | What it does here |
|---|---|---|---|---|
| Screens | react, react-dom | 19.3.1 | MIT | Also the soft change between pages (`<ViewTransition>`) |
| Build | vite, @vitejs/plugin-react | 8.4.6, 6.4.0 | MIT | Builds `web/`, live reload while we work |
| Types | typescript | 5.9.3 | Apache-2.0 | Not 7, because openapi-typescript accepts only 5 |
| | @types/react, @types/react-dom | 19.3.4, 19.3.0 | MIT | |
| Styling | tailwindcss, @tailwindcss/vite | 4.3.5 | MIT | Colours, type and spaces from one file |
| Behaviour | @base-ui/react | 1.10.0 | MIT | Select, tabs, switch, menu, dialog, sheet. Keyboard, focus and screen reader are solved there |
| Glass | @liqui-design/glass | 0.8.0 | MIT | Bends what is behind a pane. Frosted glass where a browser can't |
| Map | @xyflow/react | 13.1.0 | MIT | Places panes and lines, dragging, fitting. Panes and beams are drawn by us |
| Motion | motion | 15.0.3 | MIT | Light that runs along a line, panes that appear. Can be interrupted |
| Data | @tanstack/react-query | 5.108.9 | MIT | Loads, keeps and refreshes what the local API gives |
| Addresses | @tanstack/react-router | 1.171.0 | MIT | Every page, picked way and open sheet has a typed address |
| API calls | openapi-typescript, openapi-fetch | 7.13.0, 0.17.0 | MIT | Types made from the backend. A changed field breaks the build, not the page |
| Icons | lucide-react | 1.94.0 | ISC | |
| Fonts | @fontsource-variable/mona-sans, @fontsource/commit-mono | 5.3.1 | OFL | Served by our own app, never by a font service |
| Class names | clsx, tailwind-merge, class-variance-authority | 2.1.1, 3.7.0, 0.7.1 | MIT, MIT, Apache-2.0 | |
| Tests | vitest, jsdom | 5.1.2, 31.3.0 | MIT | Fast tests without a browser |
| | @testing-library/react, @testing-library/user-event | 16.3.3, 14.6.15 | MIT | Clicks and types like a person |
| Lint, format | @biomejs/biome | 2.6.12 | MIT or Apache-2.0 | One tool for both |
| Browser tests | @playwright/test, @axe-core/playwright | 1.66.1, 4.14.1 | Apache-2.0, MPL-2.0 | Real clicks in the Chrome that is installed (`channel: "chrome"`), so no browser download. The engines for Safari and Firefox would be one, and need their own yes |
| Wide maps, **not tried** | @dagrejs/dagre | 3.1.5 | MIT | Only if our own layout (section 7) turns out too weak |

### 2.2 What we found on the internet, and what we take from it

| Found | We use it for | How |
|---|---|---|
| [Liqui Design](https://liqui.design) | Glass, and the sheet that slides up | The glass is a package. The sheet (`drawer.tsx`) is copied into our code with its licence beside it. It is already in the mockup, so we take it from there. Fresh copy: `npx shadcn@4.24.1 add https://liqui.design/r/drawer.json` |
| [Base UI](https://base-ui.com) | How every control behaves | Package |
| [shadcn](https://ui.shadcn.com) | The tool that copies components into our code, and its `cn` helper. Its own drawer moved to Base UI too, so Vaul isn't needed | Tool only |
| [React Flow](https://reactflow.dev) | The light map | Package. It allows hiding its label. We name it on the Settings page with the other licences |
| [Motion](https://motion.dev) | Springs without bounce, light along a line | Package |
| Mona Sans, Commit Mono | Wide, calm headlines. IDs and code | Packages |
| [Lucide](https://lucide.dev) | Icons | Package |
| [Cleave](https://github.com/Piyush-4007/Cleave) | One idea carries the product. Show one path, not the whole graph. No sidebar | Idea only |
| [Linear](https://linear.app/now/linear-liquid-glass), [Aave](https://aave.com/design/building-glass-for-the-web), Apple | Glass only on what floats. Nothing bends behind long text | Rules in section 5 |
| Magic UI, motion-primitives, [Kinetics](https://kinetics.colorion.co) | Light that travels along a line, springy sheets and buttons | Ideas, own code |
| [Component Gallery](https://component.gallery) | How 95 design systems build an empty state, a table, a filter | Read before each new part |

Not used: elkjs (licence), React Bits and Animate UI (own licences: look, don't copy), liquidGL and ybouane (no clear licence),
Three.js and other 3D.

### 2.3 Skills for Claude Code

Already here: `frontend-design`, `modern-css`, `dataviz`. Worth adding before step 9:

| Skill | What it adds |
|---|---|
| `emilkowalski/skills` | Apple-like motion, and a review of animations |
| `vercel-labs/agent-skills@web-design-guidelines` | A checklist to run over a finished screen |
| `shadcn-ui/ui@shadcn` | Adding and changing copied components correctly |

**Installing a skill needs a yes from the owner each time**, because a skill can bring its own instructions and scripts:
`npx skills add <owner/repo@skill>`. The plan works without them.

## 3. The `web/` folder

The number in brackets is the build step that creates the file.

```text
web/
  package.json  package-lock.json   exact versions. npm only, one lock file (9)
  index.html  icon.svg              one root, dark, lang="en". No public/ folder (9)
  vite.config.ts  tsconfig.json  biome.json                              (9)

  src/
    main.tsx              starts the session, then draws the app (9)
    App.tsx               the room, the bar, and what to say while we aren't connected (9)
    router.tsx            every address, typed (9, 18, 20, 21)
    styles.css            the tokens. The only file with colour values (9)

    api/                  knows the backend, knows no screen
      openapi.json  types.ts   made from the backend, never edited by hand (9)
      client.ts           calls, and the three kinds of errors (9)
      session.ts          takes the one-time code out of the address, swaps it for a cookie, notices a lost connection (9)
      queries.ts          one function per API call: its key and how long it stays fresh (9, 18 to 21)
      events.ts           live scan events, joined into one state (9)

    parts/                small parts that know nothing about AWS
      Glass.tsx           Pane, GlassTheme (9)
      Bar.tsx             the floating bar (9)
      Button.tsx  Pick.tsx  Copy.tsx  Code.tsx  Icon.tsx                 (9)
      Segments.tsx                                                       (9)
      Toggle.tsx                                                         (19)
      Name.tsx            names that somebody else wrote (9)
      When.tsx            times (9)
      Problem.tsx  Empty.tsx  Notice.tsx                                 (9)
      Sheet.tsx           the sheet, made from Liqui Design's drawer, licence beside it (9)

    map/
      model.ts            panes, beams, light. Types only (18)
      build.ts            result in, map out. Pure, no React (18)
      words.ts            port names, words per kind of thing (9, 18)
      LightMap.tsx  MapPane.tsx  Beam.tsx                                (18)
      PathChain.tsx       one path from top to bottom, for narrow windows (18)
      LightStrip.tsx      one server at a glance (18)
      ScanMap.tsx         things that appear during a scan, without light (9)

    screens/
      Access.tsx          "Set up read access", for Start and "What we read" (9)
      start/              Start.tsx  FirstTime.tsx                       (9)
      scan/               Scan.tsx                                       (9)
      read/               Read.tsx                                       (9)
      servers/            Servers.tsx  ServerRow.tsx  headline.ts  find.ts   (18)
      server/             Server.tsx  WaysIn.tsx  Sheet.tsx  Proof.tsx   (18)
                          Fixes.tsx  FixPanel.tsx                        (19)
      scans/              Scans.tsx  Since.tsx                           (20)
      settings/           Settings.tsx  Forget.tsx                       (21)

  test/
    setup.ts              stand-ins for ResizeObserver and matchMedia, which jsdom lacks (9)
    saved/*.json          made-up results, written by the backend's own tests (18)
    browser/*.spec.ts     tests in a real browser: start, scan, servers, server, everywhere (9, 18 to 21)
```

- Tests stand beside the file they test: `build.ts`, `build.test.ts`.
- `parts` imports nothing of ours. `map` imports `parts` and the API types. `screens` may import everything. `api` imports
  nothing of ours.
- **No folder may be called `results`, `dist` or `build`.** `.gitignore` drops them without a word.
- `openapi.json` and `types.ts` are in git, so a changed shape shows up in the review. `npm run types:check` makes them again and
  compares (`10-api.md`, section 10).

| What | Command, in `web/` |
|---|---|
| Install | `npm ci --ignore-scripts` |
| Live server | `npm run dev`, beside `uv run cloudsentinel --dev`. The owner keeps it open. Nobody starts a second one to check something |
| Types from the backend | `npm run types`: `tools/make_types.py` writes `openapi.json`, openapi-typescript makes `types.ts` |
| All checks | `npm run check`: types, Biome, tests, side by side. Also called by `tools/check.py` |
| Build | `npm run build`, only when the backend needs new files |
| Browser tests | `npm run browser`: builds, then Playwright with axe. `tests/play_page.py` gives each test its own app on a saved account |
| Broken rules | `uv run python tools/break_web.py` |

`vite.config.ts` stands in `10-api.md`, section 9: built files go to `../src/cloudsentinel/web_dist`, Vite listens on
`127.0.0.1:5173` and hands `/api` to the app, and `assetsInlineLimit` is 0, because our content policy blocks fonts inside the CSS.
The mockup's own config packs everything into one file. Don't copy it.

Found out while trying the tools: Vitest needs `server.deps.inline: [/@liqui-design/]`, because the glass package imports a CSS file.
Biome needs `css.parser.tailwindDirectives: true`, and the rule `noNoninteractiveTabindex` off for boxes that scroll.

The backend sends `index.html` for every address outside `/api` and `/assets`, so a reload works on every page.

## 4. Design tokens

One place for colour, type, space and motion: `web/src/styles.css`. A test fails when any other file under `src/` holds a hex
value or `rgb(`. Copied from `../mockup/project/src/styles.css`:

```css
@import "@fontsource-variable/mona-sans/wdth.css";
@import "@fontsource/commit-mono/400.css";
@import "tailwindcss";
@import "@xyflow/react/dist/base.css";

@theme {
  --color-ink: #08080f;      /* the room */
  --color-haze: #11101c;     /* plain plates */
  --color-raise: #191728;    /* a step above a plate */
  --color-line: rgb(236 234 246 / 0.09);
  --color-text: #eceaf6;
  --color-muted: #a19eb8;
  --color-violet: #7b3aee;   /* the one thing to press */
  --color-beam: #d9ccff;     /* light */
  --color-ember: #ff6a92;    /* data the light reaches */
  --color-honey: #ffc26e;    /* we don't know */
  --color-fern: #62e0b8;     /* the light stops here */
  --font-sans: "Mona Sans Variable", ui-sans-serif, system-ui, sans-serif;
  --font-mono: "Commit Mono", ui-monospace, monospace;
  --ease-out: cubic-bezier(0.22, 1, 0.36, 1);
  --ease-sheet: cubic-bezier(0.32, 0.72, 0, 1);

  /* New: the mockup writes these inside its components. They move here in step 9. */
  --color-soft: #c4c0da;         /* second lines. Replaces five greys that look the same */
  --color-violet-up: #8b50f5;    /* main button under the pointer */
  --color-apricot: #ffb08a;      /* the word "High" */
  --color-ember-text: #ffb3c8;   /* words on an ember plate */
  --color-ember-plate: #2a1322;  /* data the light reaches */
  --color-ember-rest: #1c111c;   /* the same, while another way is picked */
  --color-honey-plate: #3a2c1c;  /* data the light may reach */
  --color-well: #0d0b18;         /* code, track of the tabs */
  --color-control: #141122;      /* selects */
  --color-popup: #17142a;        /* open menus */
  --color-edge: rgb(217 204 255 / 0.22);   /* edge of quiet buttons */
  --color-wash: rgb(123 58 238 / 0.2);     /* the picked row */

  --text-tiny: 0.8125rem;  --text-small: 0.875rem;  --text-lead: 1.0313rem;
  --text-title: 1.25rem;   --text-sheet: 1.5rem;
  --text-display: clamp(2.4rem, 5.4vw, 4.35rem);  --text-hero: clamp(3rem, 8.4vw, 6.6rem);
  --radius-door: 16px;  --radius-data: 18px;  --radius-pane: 22px;  --radius-bar: 26px;  --radius-sheet: 30px;
}

:root {                      /* the glass kit reads these */
  --lq-text: #eceaf6;                  --lq-text-dim: #b4b1c9;
  --lq-tint: rgb(28 24 48 / 0.6);      --lq-tint-deep: rgb(14 12 26 / 0.44);
  --lq-rim-hi: rgb(226 214 255 / 0.62); --lq-rim-lo: rgb(226 214 255 / 0.1);
  --lq-shadow: 0 28px 70px rgb(2 1 10 / 0.6), 0 4px 14px rgb(2 1 10 / 0.4);
  --lq-highlight: rgb(217 204 255 / 0.2);
  --lq-control: rgb(150 140 190 / 0.26); --lq-control-rim: rgb(226 214 255 / 0.24);
  --lq-accent: #7b3aee;  --lq-danger: #e0446f;  --lq-danger-text: #ff8fae;
  --lq-scrim: rgb(5 4 12 / 0.55);
}
```

The rest of that file is copied as it is: the room (three soft lights, brightest from the left), `.display`, `.heading`, `.mono`,
`.plate`, the four strokes of a beam, page changes in 260 ms, and the three `prefers-…` blocks. The map draws over its own edge, so
`#root` gets `overflow-x: clip`. With `hidden` on `body` the keyboard focus could shift the whole page (found by the browser tests).

| Style | Value |
|---|---|
| Body | 0.9375rem, line height 1.55, weight 420 |
| `.display` | width 116%, weight 580, letters -0.032em, line height 1.02, soft gradient from white to grey-violet |
| `.heading` | width 110%, weight 580 |
| `.mono` | Commit Mono, 0.8125em. IDs, commands, permissions |
| Focus | 2 px outline in `beam`, 3 px away |

**One meaning per colour.** Violet: press me. Beam: light. Ember: reached, or Critical. Apricot: High. Honey: we don't know.
Fern: stopped. Medium and Low are `soft` and `muted`, so honey never means "medium".

Contrast, calculated for these values (needed: 4.5 for words, 3 for lines):

| Words on `haze` | | On a violet button | |
|---|---|---|---|
| text 15.9, soft 10.7, muted 7.3 | fine | white on `violet` 5.7 | fine |
| beam 12.6, honey 11.8, fern 11.6, apricot 10.6, ember 6.9 | fine | white on `violet-up` 4.6 | just enough |
| **violet 3.3** | never for words | | |

## 5. Rules

### Glass

| Glass | Plain |
|---|---|
| The bar, the start bar, panes of the map, the sheet | Lists, tables, the fix panel, data panes, code, selects, tabs, switches |

1. Only what floats is glass. It always has something behind it.
2. Never glass on glass. Controls that stand on glass are solid.
3. Long text stands on a plain plate, or on glass that is frosted to 0.94 like the sheet.
4. At most 12 glass surfaces at once. If a map has more panes, those without light are plain plates.
5. Nothing may depend on the bending. Only Chrome, Edge and other Chromium browsers can do it. Safari and Firefox show frosted
   glass: blur, tint, bright edge. A browser without `backdrop-filter` gets a solid tint (`@supports not`).
6. `prefers-reduced-transparency`: solid panels. `prefers-contrast: more`: solid panels and strong lines.
7. Never dim a pane by making it see-through. That cuts it off from what is behind it. Dim its words.
8. Settings, from the mockup: light angle -72 (from the left), `dispersion` 0 (rainbow edges triple the drawing cost), `frost`
   0.42, `specular` 0.9, `blur` 1, `refraction` 92, `bezel` 18.

### Motion

1. A press answers within 100 ms: scale to 0.97.
2. Only `transform` and `opacity` move. Never blur, never the size of glass.
3. **Nothing moves for ever.** Light runs along a picked way three times, then rests.
4. The light arrives column by column, 160 ms apart. Light that is cut off runs out at the far end.
5. Everything can be interrupted. The last click wins.
6. Motion only when something changed. A reload shows the end state at once.
7. `prefers-reduced-motion`: nothing moves. The light is simply there, or not.

### Words

- Plain verbs, sentence case. No capitals for labels, no arrows on buttons, no dots or dashes between facts, no exclamation marks.
- A button says what happens: "Start scan", "Show the results", "Put it back".
- **Never "safe", "secure" or "unused".** We say what we checked, and what we didn't: "We found no way in", "No use seen in the
  last 90 days", "We can't tell whether something uses this".
- Every "no" stands beside what was not checked.
- "Way" on the screen, `Path` in the code. "Door" and "step" only in the code.
- A problem has two sentences: what happened, and what to do.
- Numbers up to twelve are words in headlines and digits everywhere else. Thousands get a comma.

## 6. The screens

### 6.1 Addresses

| Address | Screen | API calls | Step |
|---|---|---|---|
| `/` | Goes to the newest result, or to Start if there is none | `GET /api/accounts` | 9 |
| `/start` | Start | `GET /api/profiles`, `POST /api/check`, `POST /api/scans` | 9 |
| `/scan/{id}` | Scan | `GET /api/scans/{id}`, `…/events`, `POST …/stop` | 9 |
| `/a/{account}/{region}/read` | What we read | `GET /api/accounts/{account}/coverage?region=` | 9 |
| `/a/{account}/{region}` | Servers | `GET /api/accounts/{account}/result?region=&as_of=` | 18 |
| `/a/{account}/{region}/server/{id}` | One server. `{id}` is the instance ID | `GET /api/accounts/{account}/servers/{id}`, the short list from `…/result`, `GET /api/replies/{id}`, marks. Later `POST …/try` (19) and `…/explain` (21) | 18 |
| `/a/{account}/{region}/way/{path_key}` | A way that runs through no server. A way that is gone still opens and says what happened | `GET /api/accounts/{account}/paths/{path_key}` | 18 |
| `/a/{account}/scans` | Past scans | `GET /api/scans?account=` | 20 |
| `/settings` | Settings | `GET`, `PUT /api/settings`, `DELETE /api/accounts/{account}` | 21 |

What you look at is part of the address, so a reload shows the same: `?way=` the picked way, `?open=` the open sheet, `?try=`
the fixes you try, `?as_of=` an older scan, `?find=` and `?show=` for lists. **Opening a sheet adds a step to the browser's
history, so Back closes it.** Picking a way or trying a fix replaces the current step, so Back leaves the page and doesn't undo
ten clicks.

Until step 18 there is no result page. Then `/` and the end of a scan lead to "What we read".

### 6.2 On every page

**The bar** floats at the top: mark and name, then "Servers", "What we read", "Past scans" (20). On the right "acme-lab in
us-east-1, read 12 minutes ago", a gear for Settings (21) and "Scan again".

- The text on the right is a button. It opens a sheet, "What do you want to look at?", with every account and region that was
  scanned and when. No sidebar, no second row of tabs.
- While a scan runs, it says "Reading acme-lab in us-east-1" and leads to the Scan page. "Scan again" is gone.
- Older than a day: the time turns honey, "read 3 days ago".

**Notices** (`Result.notices`) stand under the headline, one quiet line each, with the next step if there is one. More than two:
"2 more notes".

| Kind | Text |
|---|---|
| Organization | "This account belongs to an organization. Its limits may block some of these steps. We couldn't read them." |
| Stopped | "This scan was stopped early, so it is not complete. What you see is proven, but there may be more." |
| Round limit | "Stopped after 6 rounds, there may be more." |
| Sign-in ended | "The sign-in ended during the scan. Sign in again and scan once more. It goes on where it stopped." |
| Changed meanwhile | "Things changed in AWS while we were reading. Scan again for a clear picture." |
| Old scan | "You are looking at the scan of 23 December, 14:05." Button "Show the newest" |

**Problems.** The backend writes the words: `Problem` with `what`, `do` and `command` (`10-api.md`, section 4). The page shows them where
they happened, with a copy button for the command. `code` only decides the place. What it looks like:

| What | Text |
|---|---|
| The app was closed (the page's own words) | "CloudSentinel isn't running. Start it again in the terminal." It tries again every few seconds |
| `locked`: the app was restarted, or a new link was opened | The page covers itself: "This page isn't connected any more. Press Enter in the terminal and open the new link." |
| `used_link` | "This link was already used. Press Enter in the terminal for a new one." |
| Cookies are blocked | "Your browser blocks cookies for this page." |
| `bug` | "Something broke on our side. Number ab12cd34, the details are in the log." Button "Try again" |
| `not_found` | "This isn't here any more. It may have gone with an old scan." Button "All servers" |
| `no_result` | "Nothing was scanned here yet. Start a scan." |
| Result of another version (`schema_version`) | "This scan was made by an older version. Scan again to see it here." |

**A newer result came in** while you look at one: a quiet line, "There is a newer result", with a button. The page never changes under
your hands.

**Waiting.** Nothing for the first 300 ms, because the data is on this computer. Then one line of text where the headline will be:
"Opening the result". No flashing grey boxes.

### 6.3 Start

**Shows.** "See how someone could get in". Under it: "Pick a place to start. CloudSentinel follows every connection from there, and
shows each way that leads to your data with the setting that proves it." Then one glass bar with three choices and a button, and a
beam that passes behind it. Below: "It reads settings only. It never opens your files, never reads the value of a secret and never
changes anything. Your AWS keys stay with the AWS tools on this computer."

| Choice | Entries |
|---|---|
| "AWS profile on this computer" | Name, and how it signs in: "`aws login`", "Identity Center", "Access keys", "Takes a role", "Another program", "From the terminal" |
| "Region" | Regions that are switched on. They come with the check, so this opens after the profile |
| "Start from" | "EC2 servers". "S3 buckets (next version)" and "IAM roles (next version)" can't be chosen yet |

**Nothing is chosen for the person.** Not the profile, not the region, not the service. "Scan again" fills in the profile and region
of the result on the screen. The service stays empty.

**Order.** Picking a profile sends `POST /api/check` with the profile's own region, or with us-east-1 if it has none. The answer brings the account, who
we are, the regions, and which services are ready. Then the line under the bar says "Account 1111 2222 3333, as role
CloudSentinelRead, in us-east-1", and "Start scan" wakes up. `POST /api/scans` leads to the Scan page.

| State | What you see |
|---|---|
| First time, no profile | "No AWS sign-in found on this computer. The AWS tools keep them, CloudSentinel never asks for keys." Then three steps: one command to sign in for each kind of account, "Set up read access", "Check again" |
| Looking for profiles | The select says "Looking for profiles" and stays shut |
| Asking AWS | "Asking AWS who this is" where the account line will be |
| This sign-in may not list regions (`regions` is null) | A text field instead of the list: "Type a region, like us-east-1" |
| Scanned before (`last_scan`) | "Last read on 23 December, 14:05", with "Show that result" |
| Something is missing | The button is grey, and its description says what: "Choose a service first" |
| A scan already runs (`scan_running`) | "A scan is running." The button says "Show it". One scan at a time |
| 40 profiles | The list scrolls. Typing jumps to a name |
| Long profile name | Cut in the middle in the bar, whole in the list |

Sign-in problems, as the backend words them (`03-collector.md`, section 2):

| Problem | Text | Next step |
|---|---|---|
| Root user | "This is the root user. Please use a read-only role." | "Set up read access" |
| Sign-in ended | "The sign-in for acme-lab has ended. Sign in again in the terminal." | `aws sso login --profile acme-lab`, copy, "Check again" |
| Half a profile | "The profile acme-lab has a key ID but no secret key." | `aws configure --profile acme-lab` |
| Wrong key | "AWS doesn't accept this key. It may be deleted or switched off." | "Choose another profile" |
| Code needed | "This profile needs a code from your device. Sign in once in the terminal." | The command |
| Clock | "Your computer's clock is off by 7 minutes. AWS refuses calls from a wrong clock." | "Set the clock, then check again" |
| No internet | "Can't reach AWS. Check your connection." | "Check again" |
| Region off | "eu-south-1 is switched off for this account." | Choose another one |

**"Set up read access"** is a sheet with three steps and a copy button each: the policy (115 permissions, folded), the role, the lines
for the AWS config file. Under it: "AWS's own SecurityAudit policy works too. It reads more than we need. Don't use ReadOnlyAccess,
it can open your files." The root user can't take a role, so for it the lines name another sign-in. If a profile `cloudsentinel` is
there already, the new one gets another name: two with the same name, and no AWS tool can read the file. The sheet is part of the
address (`/start?open=access`), so Back closes it. The policy text is `scanner-policy.json`, packed into the web files when they are built, so it can't
differ from the one we test.

### 6.4 Scan

**Shows.** "Following the connections", a "Stop scan" button, the things found so far, the rounds in words, and one line: "98 calls so
far, one refused. You can leave this page, the scan keeps going." "Show every call" opens a list.

| Event | What changes |
|---|---|
| `started` | "Reading acme-lab in us-east-1" |
| `round` | A new entry with the sentence from the backend: "Round 2. The role can read 2 buckets, so we look at them" |
| `reply` | The counter, and one line in the list: "policy of acme-legal-archive, refused" |
| `picture` | Panes appear: servers, roles, and the buckets that those roles may open. Thin grey lines, **no light**. At most six per column, then "294 more servers". On a phone a list, each thing under the one it belongs to |
| `waiting` | "AWS asked us to slow down. Going on in 4 seconds" |
| `settling` | "A second look. Reading some settings again, in case they changed meanwhile" (from step 17 on: "Checking everything behind a path once more") |
| `done` | The light comes on. "Done. Three ways found" counts every way in the account, also those without a server (step 9, before there are paths: "Done. We read 141 settings and missed three"). Button "Show the results" |
| `stopped` | "Stopped. This result is not complete." Button "Show what we have". With a `problem` if the sign-in ended on the way |
| `failed` | The problem and its next step. "Everything read so far is saved" |

| State | What you see |
|---|---|
| First second | "Signing in" |
| No servers | "No servers in us-east-1 so far. Still reading roles and load balancers" |
| Refused calls | The number in honey. It is not an error, the scan goes on |
| "Stop scan" was pressed | "Stopping. Finishing the calls that are on their way." The button can't be pressed twice |
| Reload, second tab | All events are played again at once, without motion |
| Connection lost, computer slept | "Lost the connection to CloudSentinel. Trying again." The browser goes on after the last event by itself. If it gives up, the page asks for the scan and opens a new stream |
| Tab in the background | It closes its stream and opens it again when you come back. The scan goes on |
| Sign-in ended | "The sign-in ended after 98 calls. Everything read so far is saved." With the command, and "Scan again" |
| 300 servers | Six panes per column, then "294 more servers". The list of calls keeps its last 200 lines, the rest is on "What we read" |

### 6.5 Servers

**Shows.** A headline, a second line, one row per server, and then what belongs to no server. The backend's order is kept. The browser
never sorts or judges.

| What the result holds | Headline |
|---|---|
| Servers with a way | "One server leads to your data", "Four servers lead to your data" |
| One of them reaches everything | "One server leads to your whole account" |
| None, but some "might" | "One server might lead to your data" |
| None, but ways without a server | "Your data is open without a server" |
| Only open ones | "Two servers are open, and we found nothing behind them" |
| Only shut or quiet ones | "We found no way in" |
| No server in the region | "No servers in us-east-1" |

Not complete: the headline starts with "So far:". The second line counts all ways, then says what is missing: "Three ways in all, and
one of them needs no server. A second server might lead there too: one check is missing. Three calls were refused, and each result
below says when that matters."

**A row:** the light strip, name and ID, `ServerView.title` in its colour, `ServerView.say`. Every row opens the server.

| `state` | Strip | Example |
|---|---|---|
| `path` | Light goes through to the data | **acme-payments-api-prod.** "Two ways to your data". "Open to the internet on three ports. Its role reads customer records and payment backups." |
| `possible` | Light turns into dots | **build-runner.** "One way, if we're missing something". "The way in is open. We couldn't read the key policy that protects the secret behind it." |
| `open` | Light gets in and finds nothing | **marketing-site.** "Open, nothing behind it". "Open to the internet on port 443. It has no role." |
| `closed` | Light stops at the door | **reporting-worker.** "Shut, with data behind it". "Its role reads the sales database. Only the missing route to the internet keeps people out." |
| `quiet` | No light | **queue-consumer.** "Nothing found". "No way in, and its role reaches one queue. CloudSentinel doesn't read SQS yet." (`ServerView.next`) |

Titles and sentences come from the backend (`07-path-engine.md`, section 12). If an open end belongs to a server, they say so: "Open. We
couldn't see everything behind it", "Nothing found so far".

**Under the list,** each part only if it has something:

- "Also found, not through a server": paths with `through_server` empty, such as "Straight to the payment backups". Paths with the same
  `group` are one row, "Through the role acme-deploy to 12 buckets". Open it to see all, important first.
- "Worth fixing": `Result.findings`. An open door with nothing behind it, for example.
- "Accepted by you": folded, with date and reason.
- "Since your last scan on Monday" (20), see 6.9.
- "Where we lost the trail": "In two places we couldn't follow a connection." Leads to "What we read".
- "Save a report": Markdown or JSON, from `GET …/export`.

| State | What you see |
|---|---|
| We found nothing | "We found no way in". "That covers the attack steps we know and the settings we could read. Three calls were refused." With a link to "What we read" |
| No servers | "No servers in us-east-1", and the regions where we saw some. Parts under the list still show |
| Never scanned (`no_result`) | "Nothing was scanned here yet. Start a scan." The button leads to Start, with profile and region filled in |
| Stopped or partial | The notice, and "So far:" |
| Many servers | Section 10 |

### 6.6 One server

**Shows,** from top to bottom: "All servers" (back), `ServerView.title` as the headline, `ServerView.say`, notices, the light map, then
two columns: "The ways in" on the left, "Try a fix before you make it" on the right (19).

| `state` | Map | Under it |
|---|---|---|
| `path` | Light runs to the data | Ways and fixes |
| `possible` | Light turns into dots after the pane we couldn't read | "What would settle this": the missing permission, with a copy button |
| `open` | Light reaches the server and ends there | "Worth closing if nobody needs it", and the fixes for the door |
| `closed` | Light stops at the doors. What is behind the server is grey | "What keeps it shut" (`shut_by` of each door) and "What's behind it" (`Behind`) |
| `quiet` | No map | "What we checked" and `next` |
| Not running | As above, and one line: "This server is stopped. All of this counts from the moment it starts again" | |

**A row in "The ways in":** `Path.title`, the severity word, and a second line made from the things on the way and the first
assumption. Only ways through this server stand here:

- "Through the server to customer records", Critical. "Internet, server, role, bucket. Holds if someone finds a way to log in to the server."
- "Through the server to the payment backups", Critical. "The same way in as the first one. The role can read this bucket too."

**Below it, "Also found, not through a server":** ways that need no server and end at data on this map. In the lab: "Straight to the
payment backups", Critical. "The bucket is open to everyone. No server needed, nothing assumed." So this page says two ways, and the
overview counts three. The map shows such a way too, with its own pane below the server. Otherwise the backups would look shut after
a trial, although everybody can still read them.

A click picks the way: its light runs, everything else goes dim. A second click lets go. Then the row also says how sure we are:
"Confirmed. Assumes someone finds a way to log in", or "Possible. We couldn't read the boundary of this role". The severity word opens
a small box with `likelihood`, `impact` and `reasons`. A way that rests on an old reading says so: "Last read on 23 December, today's
check was refused". Ways with the same `group` are one row: "Through the server to 12 buckets", "on 3 servers of the group acme-web".

**Marks** (API from step 17). In the sheet of a thing: "This is important to us", "Not important", "Public on purpose", "Holds audit
logs". On a picked way: "We accept this", with a reason. Accepted ways leave the counts, but they never vanish. They stand folded
under "Accepted by you", and come back when something about them changes: "You accepted this on 12 December. Since then port 3389 was
opened." A mark runs the rules again on the saved data, without AWS. Then the page loads the result again.

**An administrator** gets one way, not a hundred: "Through the server to the whole account". "Controls everything here, this includes 3
databases and 12 buckets."

| State | What you see |
|---|---|
| Nothing left through this server after a trial | The backend's own title, such as "Shut, with data behind it" |
| More than 8 ways | The first 8, then "Show 14 more" |
| Two servers with one name | The ID stands beside the name, always |
| Server is gone since the scan | The page still opens: "This was so on 23 December" |

### 6.7 The proof sheet

Slides up from the bottom when you press a pane, a way's step or a finding. One sheet at a time: another pane swaps the contents.
Back, Escape, a swipe down or a click beside it closes it.

| Part | From | Example |
|---|---|---|
| Title | What the step `gives` | "Getting into the server", "Taking over the server's role", "Reading customer records" |
| What happens | `Step.say` | "Anyone on the internet can open a connection to this server on ports 22, 8080 and 3306." |
| Assumption, in honey | `Step.assumes` | "We assume there is a stolen key, a weak login or a flaw in whatever listens there. A scan of settings can't see that." |
| "How we know" | `Step.checks` | One line per check: tick (yes), stop sign (no), question mark (couldn't check), and `Check.say` |
| "Show the setting" | `GET /api/replies/{id}?pointer=` | The exact piece of the saved reply, and "ec2 DescribeSecurityGroups, read 12 minutes ago" |
| "What we couldn't check" | `Check.missing` | "The key policy of alias/build-secrets. Reading it needs kms:GetKeyPolicy." Copy button |
| Leaves traces | `Step.changes`, `destructive` | "An attacker would have to change something here", "This would break something that runs" |
| More | `Step.learn_more` | Links to AWS's own pages |

Titles come from a small table in `map/words.ts`, by the name of the gained fact: `runs_code`, `holds`, `reads`. Unknown names fall back to
`Step.say`, so a new attack step never gives an empty title.

| State | What you see |
|---|---|
| Piece loads | The line opens at once, the code follows |
| Reply was cleaned up | "This reading isn't saved any more. The line above is what it said." |
| Proof without a reply | Only the sentence. No button |
| Piece is long | 40 lines, then "Show all". Above 200 KB: "Too long to show". Code scrolls inside its box, and the box takes the keyboard focus (`tabIndex={0}`), otherwise nobody can scroll it without a mouse |
| Several steps lead here | The one on the picked way first, then "Also reached in 2 other ways" |
| Shut door | "Why the load balancer is shut": what is missing, and "Opening port 80 would make this one more door" |

### 6.8 Try a fix

A plain plate, "Try a fix before you make it". One row per fix: `Fix.title`, "closes 1 of 2" in fern or "closes none" in honey, the note,
and a switch. The count is for the ways of this page. A fix that also helps elsewhere says so: "and three on other servers".

- "Close all three ports to the internet", closes 2 of 2. "Shuts the way in. Check first that you can still reach the server, for
  example with Session Manager."
- "Take customer records out of the role", closes 1 of 2. "The server could still read the backups."
- "Close port 22 (SSH)", closes none. "Ports 8080 and 3306 stay open, so the way in stays open."

On the page of "Straight to the payment backups": "Make the backups private", closes this way. "Deletes the one line in the bucket policy
that lets everyone in. The server can still read the backups through its role."

**Two fixes come first:** the best that "stops it now" and the best that "fixes the cause". Others follow. Those that only lower the
risk are folded: "3 more that lower the risk but close nothing".

**In the sheet,** the right half shows the fix that belongs to the pane:

| Part | From |
|---|---|
| Title, and where | `title`, `thing` |
| "Closes both ways through this server" | `closes`, `leaves` |
| "Opens a new way", in ember, first | `opens` |
| "Also changes 3 other servers that use this group" | `also_changes` |
| "Terraform seems to manage this. Change it there, or the next run puts it back" | `managed_by` |
| "No use seen in the last 90 days. A yearly job would not show up" | `use_seen` |
| Tabs "Command", "Terraform", "Undo" | `commands`, `terraform`. "Command" has three pieces: "Look first", "Make the change", "Check it". Each has its own copy button |
| Buttons | "Try it on the map" or "Put it back", "Copy command", "Open in AWS" (`links`), "Copy for a ticket" (`ticket`), "I made this change" |
| Last line | "CloudSentinel only reads. You make the change, then it checks again." |

No command (`commands` is empty): "There is no ready command for this one", and the reason from `note`. The tabs are gone.

**Five states of a fix**

| State | What the row says |
|---|---|
| Open | Nothing extra. If you said it is done and we still find it: "Still open. This is what we still see: port 22 is open to everyone." |
| Changed, not confirmed | "You said this is done. Scan again to check." It can take AWS a few minutes to show a change. "I made this change" sets the mark `i_fixed_it` |
| Confirmed closed | "Closed since 24 December. Port 22 is no longer open." Never "fixed by you": we don't know who did it |
| Can't confirm | "We couldn't read this setting in the last scan, so we can't say." In honey |
| Came back | "Open again since 24 December." With `managed_by`, if known: "Terraform may have put it back." |

Only a scan that *read the setting* can say "closed". A click never can.

### 6.9 What we read, and past scans

**What we read.** "We read 141 settings and missed three". "AWS refused three calls. Nothing we missed is counted as fine: each gap is
listed here with the result it affects."

| Part | Contents |
|---|---|
| "What we couldn't read" | What, what it means, the permission: "The key policy of alias/build-secrets." "build-runner stays at might. The key may stop the attacker." `kms:GetKeyPolicy` |
| "Copy the missing permissions" | One policy statement with all of them |
| Table | Read from, answered, missed (a busy AWS is no refusal, so the mockup's "Refused" became "Missed"). "S3 buckets", 38, 1. "Settings of 11 buckets. No file was opened or listed" |
| "Where we lost the trail" (18) | `Result.open_ends`: where, why, the permission |
| "What we didn't look at" | Regions and services: "Buckets in eu-west-1 were not read, no policy names them" |
| "What settings can't show" | Fixed text: flaws in software, stolen logins, what your programs do |

| Why it is missing | Text |
|---|---|
| Our role may not | "Add this permission" |
| The organization blocks it | "Your organization blocks this. Adding the permission won't help" |
| AWS was too busy | "AWS was too busy. Scan again" |
| Never tried | "Not tried, the scan was stopped before" |
| Older reading is used | "Last read on 23 December, today's check was refused" |
| Nothing is missing | "We read all 144 settings we asked for" |
| Almost everything refused | "AWS refused almost everything. This profile may not read this account." Button "Set up read access" |

**Past scans** (20). One row per scan: when, from where, how it ended, what it found. "24 December, 14:05. EC2 in us-east-1. 144 calls,
three refused. Three ways." A click shows that result (`?as_of=`) with the notice "You are looking at the scan of …". Trials are
off there: "Trials work on the newest scan."

| Status | Word |
|---|---|
| `running` | "Running now" |
| `done` | "Complete" |
| `partial` | "Not complete, the sign-in ended" |
| `stopped` | "Stopped early, not complete" |
| `failed` | "Failed", with the reason |
| `interrupted` | "Interrupted, the app was closed" |

**"Since your last scan on Monday"** comes from `Comparison` and stands on the Servers page:

| Kind (`07-path-engine.md`, section 14) | Sentence |
|---|---|
| `new` | "New. The way straight to the payment backups. Someone added a public line to the bucket policy." |
| `changed` | "Changed. The way through build-runner. Port 8080 is closed now, 22 is still open." |
| Gone, and read again | "Closed since 23 December. The way through old-bastion. The server is stopped." |
| Gone, our rules changed | "Not shown any more, because our rules changed. Your account didn't change here." |
| Not checked | "Not checked again. One way through build-runner. This time the key policy was refused." In honey, never as "closed" |
| `came_back` | "Open again. It was closed on 12 December." |
| `newly_visible` | "Seen for the first time. It may be old, we couldn't read this setting before." |
| `rule_change` | "It was there before. We didn't know this step yet." |
| First scan | The part is not there |
| Nothing changed | "Nothing changed in what we could read" |

### 6.10 Settings

Every setting from `00-shapes.md`, section 5, once. `GET /api/settings` gives value, default and meaning. The line under a setting is
that meaning, and the table shows the words we want there. A change is saved at once and says "Saved" beside it. If saving fails, the
old value comes back with the reason. Settings that change results (where attackers start, what is yours, assumptions) run the rules
again on the saved data. The others count from the next scan, and the page says so.

| Group | Setting | Label | Line under it |
|---|---|---|---|
| Where attackers start | `start_internet` | "From the internet" | "Anyone, without an AWS account" |
| | `start_anyone` | "From any AWS account" | "Some settings let every AWS customer in" |
| | `start_outsiders` | "From accounts you gave access to" | "Partners and tools that your policies name" |
| | `start_leaked_keys` | "If an access key leaks" | "Asks what each key could do. Gives many more ways" |
| What is yours | `own_accounts` | "Your other accounts" | "They don't count as outsiders" |
| | `own_addresses` | "Your own addresses" | "Offices and VPNs. A door that only they can use isn't open to the internet" |
| | `important_words` | "Words that mean important" | "A name with one of these moves up" |
| How far we look | `other_regions` | "Other regions" | "Only regions that a policy names" or "Every region that is switched on" |
| | `organization_check` | "Ask AWS about organization limits" | "For ways we found, AWS says whether your organization blocks them" |
| | `assumed_steps` | "Assumptions in one way" | "0 shows only what needs no assumption" |
| | `max_rounds` | "Rounds before we stop" | "A safety stop, not a depth" |
| How we read | `max_age_minutes` | "Use earlier readings for" | "0: every scan reads everything it needs again. More makes a second scan quicker, but it can miss what changed in between" |
| | `confirm_after_minutes` | "Read again before a way is shown, after" | |
| | `workers`, `max_rows` | "Calls at the same time", "Most entries per call" | |
| AI text | `ai_text` | "Explain ways with Claude" | "Each time you press the button, one path goes to Claude, made by Anthropic. Names are swapped for stand-ins such as server-1. No account numbers, addresses, policies or logins. About 6 cents each, paid by your Claude Console account." |
| | `ai_model` | "Model" | Four models, each with its price |
| | `ai_real_names` | "Send real names" | "Claude then reads the names of your servers and buckets, not stand-ins" |
| Saved data | `keep_scans` | "Scans to keep" | "Per account and region" |
| | | "Forget this account" | "Type 111122223333 to forget this account. Its scans, readings, marks and texts go from this computer. Nothing in AWS changes." Buttons "Forget it", "Keep it". Then: "Gone: 12 scans and 340 files" |

No key is ever typed into this page. Not signed in to Claude (`ai_signed_in`): "Run this in the terminal", `ant auth login`, copy.
At the bottom: the app's version, and the licences of the parts we use.

**"In plain words"** (21) stands under the list when a way is picked.

| Moment | What happens |
|---|---|
| The way is picked | `…/explain` with `{"write": false}`. This sends nothing to anybody. It gives the standard text, or an AI text that was saved before |
| "Explain with Claude" is pressed | `{"write": true}`. "Claude is writing" stands beside the button, the standard text stays readable |
| An AI text is shown | Under it: "Written by Claude Opus 5.6. The steps, the severity and the fixes were decided by code." Beside it "Show the standard text" and "Show what is sent" |
| The text was refused or failed | The standard text, and one line that says why (`why_standard`) |
| AI is off | The standard text. No button |

Texts are shown as plain text, never as HTML or Markdown.

## 7. From a result to the light map

The backend decides, the browser draws. `buildMap` is one pure function, so it can be tested without a browser.

```ts
// map/model.ts
export type Light = "through" | "unsure" | "stopped" | "none";

export interface MapPane {
  id: string;                          // "door:0:22", "thing:<id>", "gate:<id>", "more:<column>"
  kind: "door" | "gate" | "thing" | "data" | "more";
  column: number; row: number;
  title: string; small: string;        // "Port 22", "SSH, open to everyone"
  light: Light;                        // what happens to the light at this pane
  ways: string[];                      // variant_keys that use it
  spot: Spot;                          // which sheet it opens
}
export interface MapBeam {
  id: string; from: string | null; to: string;      // null: from the left edge
  light: Light; order: number;                      // lights up column by column
  ways: string[]; toData: boolean;                  // toData: turns red at its end
}
export interface MapModel { panes: MapPane[]; beams: MapBeam[]; columns: number; label: string }
export type Spot =
  | { kind: "door"; door: number }
  | { kind: "step"; way: string; step: number }
  | { kind: "more"; column: number };

// map/build.ts
export function buildMap(input: {
  server: ServerView | null;           // null: the page of a way that runs through no server
  ways: Path[];                        // the ways of this page, in the backend's order, worst first
  also: PathLine[];                    // ways without this server that end at data on this map
  trial: Trial | null;
  picked: string | null;               // variant_key
}): MapModel;
export function buildChain(way: Path, trial: Trial | null): ChainStep[];     // narrow windows
```

### How it is built

1. **Doors, first column.** One pane per port or range of each door: 22, 3306 and 8080 give three, because each can be closed alone. Title from `kind` and port
   ("Port 22", "Load balancer"), second line from `sources` ("SSH, open to everyone") or `shut_by` ("Closed on port 80").
2. **The server, second column.** Always there.
3. **Things behind it.** Take the ways in order, and their steps in order. A step's `target` stands one column right of its `source`. A
   thing gets a place once and keeps it, so two ways that go in a circle can't loop. A step from a thing to itself adds no pane. It
   stands in that thing's sheet. Ways with the same `group` get one pane for all their ends: "12 buckets".
4. **Data, last column.** A thing that ends a way and starts no step. For an administrator: "The whole account".
5. **Gates.** A way that needs no door, such as a bucket that is open to everyone (`also`), gets its own pane below the server. Title by
   kind of thing: "Bucket access", "Snapshot sharing", "Who may take this role". Second line: "Lets everyone read". The mockup says
   "Bucket policy". That is right there, but wrong for a bucket that an old access list opens.
6. **No way, but something behind** (`closed`): the entries of `ServerView.behind` stand right of the server, each with its `how`.
7. **Beams.** One line per pair of panes, however many ways use it. A line that would run backwards becomes an arc below the panes.
8. **Light,** from left to right. See the table.
9. **Rows.** In order of appearance, each column centred on the server, then one pass that moves a pane closer to its sources.
10. **Folding.** See the limits.

| The step says | Pane | Line behind it |
|---|---|---|
| allowed | Glass. "Open to everyone" | Four strokes of light |
| unknown | Dashed edge in honey. "We couldn't read this" | Dotted, honey, no glow |
| denied (a shut door, or closed by a trial) | Green bar on the left edge. "Closed" | Thin and grey |
| No light arrives | Grey words | Thin and grey |

- A data pane: ember bar and glow if light arrives, honey if dots arrive, grey if nothing does.
- If several lines reach one pane, the strongest light wins: through, then unsure, then stopped, then none.
- **The rule that matters most: a data pane is red exactly if a confirmed way that is still open ends there,** through this server or
  without it. It has its own test.
- A start that isn't the internet gets a small word at the left end: "Any AWS account", "Account 4444 5555 6666", "A leaked key".
- No colour stands alone. Every pane also says it in words.

### At most this much

| What | At most | Beyond that |
|---|---|---|
| Doors | 5 | 4, then "9 more closed ports" |
| Server and gates | 3 | Server, 1 gate, then "2 more" |
| Things in a middle column | 3 | 2, then "5 more roles" |
| Middle columns | 3 | The middle of a longer way becomes one pane, "3 more steps" |
| Data | 4 | 3, then "37 more buckets" |
| Panes together | 21 | |

- Closed things fold first, then unsure ones, then open ones from the end of the list. A folded pane shows the strongest light among
  what it hides. A click lists everything.
- **A picked way is never folded.** If it is wider than the window, the map can be dragged sideways.
- Zoom stays between 0.75 and 1.12, so words never get smaller than 11 px.
- The full list of ways and steps always stands under the map in words. The map never holds something that the list doesn't.

Sizes from the mockup: door 204 x 54, server and things 236 x 112, data 226 x 92, height of the map 448.

### Components

```ts
<LightMap model={MapModel} picked={string | null} onOpen={(spot: Spot) => void} />
<PathChain steps={ChainStep[]} onOpen={(spot: Spot) => void} />
<LightStrip state={ServerView["state"]} />
<ScanMap things={SeenThing[]} more={Record<string, number>} />     // same panes, never any light
<Sheet spot={Spot | null} ways={Path[]} fixes={Fix[]} tried={string[]} onTry={(id: string) => void} onClose={() => void} />
```

React Flow settings that worked in the mockup: no dragging of panes, no connecting, no selecting, no zoom by scrolling
(`zoomOnScroll={false}`, `preventScrolling={false}`), drag the background to move. Two invisible `<Handle>`s per pane, otherwise it
draws no lines. Panes are sorted by column and row, because that is also the order of the Tab key.

## 8. How a trial changes the map

1. A switch moves at once. The address gets `?try=`.
2. `POST …/try` with the region and all fixes that are on (at most 20). The browser never works out the light by itself.
3. Until the answer is there, the old light stays. After 300 ms the row says "Looking again".
4. **Panes come from the scan, light comes from the trial.** So nothing jumps or vanishes. A port that was open and isn't in the new
   `DoorView` any more turns green: "Closed by your change".
5. Quick clicks: only the answer to the last set of fixes counts. Answers are kept per set, so going back is instant.
6. `result_changed`: "There is a newer result. Load it to go on trying." The light of two scans never mixes.

| `Trial` | On the screen |
|---|---|
| `servers` | New headline, second line and doors, in the backend's words. Others that change: "Also changes reporting-worker" |
| `left` | Light stays on |
| `closed` | The way is crossed out and says "Closed". Its light stops at the step that broke |
| `opened` | First in the list, in ember: "This change opens a new way" |

The lab, tried on its server page:

| Fix | Headline | Light |
|---|---|---|
| None | "Two ways to your data" | Through three ports to both buckets. Through the gate to the backups |
| "Close all three ports to the internet" | "Shut, with data behind it" | Stops at three green doors. **The backups stay red**, because the gate still lets everyone in. One line says so: "Payment backups are still open without this server" |
| "Take customer records out of the role" | "One way to your data" | Reaches the role and goes on to the backups only |
| "Close port 22 (SSH)" | "Two ways to your data" | One green door, the rest as before |

As long as a trial is on: "This is a trial on our saved copy. Nothing in AWS has changed yet." and "Put everything back". If no light
reaches any data: "With these changes the light stops everywhere. Nothing in AWS has changed yet."

**Two fields carry this.**

| Field | Why it is there |
|---|---|
| `Trial.stops`: from `variant_key` to the first step that no longer works | `closed` says *that* a way is closed, not *where*. Say there is one way, and the fix takes the bucket away from the role. The light should still reach the role and stop there. The browser can't know that. The backend can: comparing two scans already walks along a path and finds the first "no" (07, section 14) |
| `variant_key` in the short path list (`PathLine`) | `Trial` speaks in variant keys. With only `path_key`, the gate wouldn't know whether the trial closed it |

## 9. Narrow windows, keyboard, screen reader

**Phone.** The app only listens on this computer, so a real phone can't open it today. The narrow layout is for small windows, for 200%
zoom, and for a hosted version later. It is tested at 390 px.

- Below 768 px the map becomes `PathChain`: one way from top to bottom, light from above. The list picks which one.
- One column. The sheet takes the whole width, the fix stands below the proof, the main button stays at the bottom.
- The bar shows icons, their names stay for screen readers.
- Everything you can press is at least 44 x 44 px on touch screens. Nothing needs a pointer that hovers.

**Keyboard**

| Key | Does |
|---|---|
| Tab | "Skip to the content", bar, "Skip the map", panes from left to right, ways, fixes |
| Enter, Space | Opens a pane's sheet, picks a way, flips a switch |
| Escape | Closes the sheet. Without a sheet: lets go of the picked way |
| Arrows | Inside selects, tabs and menus (Base UI does it) |
| `/` | Goes to "Find a server" |

The sheet takes the focus and gives it back to the pane that opened it. After a page change the focus goes to the headline, and the
window title changes: "acme-payments-api-prod, CloudSentinel".

**Screen reader**

- The map is a group with one sentence as its name: "Light gets through to customer records and payment backups". Each pane is a button:
  "Port 22, SSH, open to everyone". Beams are hidden from it, because the list under the map says the same.
- The strip is a picture with words: "Light stops at the door".
- A crossed-out way also says "Closed", since many readers don't read the line.
- Read aloud when they change: the headline (so also after a trial), and the current round of a scan. Never the list of calls.

**Not tested yet with any screen reader.** VoiceOver is part of step 18 and needs a person.

## 10. Many servers

| Problem | What we do |
|---|---|
| 40 equal servers in one group | One row: same `stable_id`, same `state`, same `title`. "web, 40 servers". One that differs keeps its own row |
| Hundreds of rows | Rows get `content-visibility: auto`. The browser draws only what is visible, but its own search and the Tab key still find every row |
| Thousands of rows | Each state shows 100 rows, then "Show the next 100" |
| Long lists of harmless rows | With more than 20 rows, shut and quiet servers start folded: "312 shut, with something behind them", "1,204 where we found nothing" |
| Finding one | From 8 servers on: "Find a server", by name, ID, address or role. Five filters with numbers, one per state. All in the browser, everything is already loaded |
| No match | "No server matches payments". Button "Show all" |

Search and filter are part of the address. The colours of the strip are defined once per page, not once per row. Test data: 5,000 made-up
servers. If that breaks a limit in section 13, `@tanstack/react-virtual` (MIT, not tried) is the next choice, after a yes.

## 11. Getting the data

**Start.** The link from the terminal carries the one-time code after the `#`. `main.tsx` takes it out of the address
(`history.replaceState`), sends it to `POST /api/session`, and only then draws the app.

| Data | Loaded again |
|---|---|
| Profiles | Each time Start opens, and on "Check again" |
| Accounts, scans | When a scan ends |
| Result, server, path, coverage | When the person loads the newer result, or a mark or setting changes. The key holds account, region and `as_of` |
| Piece of a reply, trial | Never. The same question always has the same answer |
| Settings | After a change |

- **Live events:** one `EventSource`, only on the Scan page, only while the tab is visible, closed at the end. A browser allows about six
  connections to one address for all tabs together, so a stream on every page could block the app. Other pages ask
  `GET /api/scans/{id}` every 3 seconds while a scan runs. The Scan page builds its state only from events, so playing them again from
  the first one always gives the same picture.
- **Errors** are always a `Problem`. A refused call is never tried again by itself. Only "the app doesn't answer" is, every few seconds.
- **The browser stores nothing.** No local storage, no database, no service worker, and the API sends `no-store`.
- **No outside address.** Fonts, icons and scripts come from the app. Links lead only to the AWS console and AWS's pages, in a new tab,
  without telling them where you came from (our addresses hold account numbers).
- **Names are written by strangers.** `Name.tsx` puts them in as text, never as HTML, makes control characters visible (they can turn text
  around), and cuts long ones in the middle: first 22 and last 10 characters. Copying gives the original. Biome forbids
  `dangerouslySetInnerHTML`.
- **Content policy:** `10-api.md`, section 8. It was tried with the built mockup in Chrome: six pages, nothing blocked. If a new effect
  needs more, the effect goes and the rule stays.

**Shapes the screens rely on**, all in 00 unless it says otherwise:

| Shape | What for |
|---|---|
| `Trial.stops`, `PathLine.variant_key` (10) | Where the light ends, section 8 |
| Event `picture` (03, section 6) | The map while a scan runs: things, and which belongs to which |
| `CallLine`, `Gap` in `Coverage` | "What we read" |
| `DoorView.ports`, a list of `PortView` | One pane per port. Port 22 may be open to an office and 8080 to everyone. It comes from `Door.ports` in 05 (`Piece`) |
| `DoorView.maybe` | "Perhaps also port 3389: we couldn't read the list of addresses" |

## 12. Tests

| What | With | Tried? |
|---|---|---|
| `buildMap`, headline, search, events, times | Vitest | Tool yes, the tests are new |
| Sheet, rows, switches, all states of each screen | Testing Library with jsdom | Yes, on the mockup's Start screen. The map isn't tested here, but through `buildMap` and in the real browser |
| Same words and counts as the backend | Vitest on `test/saved/*.json`, which the backend's tests write | No |
| Whole flows in a real browser, on made-up saved scans, never on AWS | Playwright with the installed Chrome | Yes, on six pages of the mockup at 1440 and 390 px |
| Accessibility rules (WCAG 2.2 AA) on every page and state | axe inside Playwright. It can't judge words on glass, so section 4 is calculated in a test | Yes, no problem found on those six pages |
| Pictures of every page, compared with the approved ones | Playwright | No |
| Types are fresh, no content policy error in the console | `10-api.md`, section 16 | Making the types and the policy: yes. These two tests: new |
| Safari, Firefox, VoiceOver, a slower computer | By hand | **No** |

**The browser tests run from the first screen on.** On the mockup they found two faults that nobody had seen: a page 74 px too wide, and
a command box that the keyboard couldn't scroll.

**Tests for `buildMap`,** each on the saved results and on 1,000 random ones:

- [ ] A data pane is red exactly if a confirmed way that is still open ends there.
- [ ] A way in `left` is lit from the left edge to its data. An unknown step never gives full light behind it.
- [ ] Every beam joins two panes that exist. No two panes overlap. Never more than 21 panes.
- [ ] The picked way is never folded.
- [ ] A trial moves no pane.
- [ ] Ways in a circle, a way of eight steps, 40 buckets, a server without a role: all end, all draw.
- [ ] The same input gives the same map.

**Tests for the rules:** no colour value outside `styles.css`. No rendered page holds "safe", "secure" or "unused". Every text that says
"no way in" stands on a page with a link to "What we read".

## 13. Speed limits

| What | Limit | Measured so far |
|---|---|---|
| Frames per second while light runs, double resolution | 55 | 60 to 61 on an Apple M4 in Chrome |
| Glass surfaces at once | 12 | 9 in the mockup |
| From click to page, data already loaded | 100 ms | No |
| `buildMap` | 20 ms | No |
| Servers page with 5,000 servers | 1 second to the first picture, 50 ms per typed letter | No |
| From switch to new light | 1 second, most of it in the backend | No |
| Web files, packed | 450 KB of code, 260 KB of fonts | Mockup: 310 KB and 250 KB |

If a slower computer doesn't reach 55, the glass goes first: fewer glass panes, then frosted instead of bending. Never the proof.

## 14. Edge cases

| Case | What happens |
|---|---|
| No name tag | The ID is the name |
| Name with 256 characters, emoji, right-to-left text | Cut in the middle, kept apart from the text around it (`<bdi>`), whole in the sheet |
| Server without a role | Server and doors only. "It has no role" |
| Server with two addresses | Doors carry the address in the second line |
| One bucket through two roles | One data pane, two beams |
| A way through two servers | Stands on the page of both. On the map of the first one, the second is a pane like any other thing |
| A secret that opens a database | The secret is a thing in the middle, the database is the data |
| New scan ends during a trial | The trial stays. "There is a newer result", with a button. The next switch gets `result_changed` |
| Link to a server that isn't in the newest result | "This isn't here any more", with "All servers". A way that is gone says what happened |
| Clock of this computer is behind | "just now", never "in 3 minutes" |
| Two tabs | Both work. A mark set in one shows in the other after a reload |
| Tab left open during an update of the app | A missing script file loads the page again, once |
| Clipboard refused | The text gets selected: "Press Command C" or "Press Control C" |
| No JavaScript | "CloudSentinel needs JavaScript." |
| Windows high contrast | Panes get a plain edge. Not tried |

## 15. Build steps

Each letter is one small piece with its own yes.

### Step 9. Web base with Start, Scan and "What we read"

9a folder, tokens, types from the backend, session, first browser test. 9b Start and "Set up read access". 9c Scan. 9d "What we read".

- [ ] The owner has said yes to the mockup and to the new pictures for this step.
- [ ] `npm run check` and `npm run types:check` are clean. No colour value outside `styles.css`.
- [ ] Playwright and axe find no problem on each page and state, at 1440 and 390 px.
- [ ] After opening the link, the one-time code is gone from the address and from the history.
- [ ] Every problem in 6.3 shows its text and its next step (made-up answers).
- [ ] On the first visit nothing is chosen.
- [ ] A saved list of events plays through the Scan page: rounds, slowing down, settling, done, stopped, failed. A reload in the middle
  shows the same. No light before `done`.
- [ ] Refused calls show their reason and the permission that is missing. (Which result they affect comes in step 18.)
- [ ] No request leaves this computer, nothing is stored in the browser. Checked in the browser's own tools.
- [ ] The built page has no content policy error in the console.
- [ ] The owner runs one real scan from the browser.

### Step 18. Server pages

18a `buildMap` with all its tests, no screen. 18b Servers page. 18c one server, map and proof sheet. 18d the other states, marks, many
servers, narrow windows, keyboard. 18e Safari, Firefox, VoiceOver.

- [ ] The test lab gives the same panes and the same light as the approved mockup: two ways on the server's page, one below it that needs
  no server, three in the overview, all Critical.
- [ ] All tests in section 12 for `buildMap` pass.
- [ ] Each of the five states has a page that matches its approved picture.
- [ ] Every line under "How we know" that has a saved reply opens it at the right place.
- [ ] "We couldn't read this" never looks like a yes or a no.
- [ ] Every page works with the keyboard alone, and the focus comes back after the sheet.
- [ ] Playwright and axe find no problem on any page and state.
- [ ] Accepted ways leave the counts and stay visible. A mark changes the result without a call to AWS.
- [ ] 390 px wide, 200% zoom, reduced motion, reduced transparency, high contrast: looked at.
- [ ] 5,000 servers stay within the limits of section 13.
- [ ] The owner has looked at Safari and Firefox and tried VoiceOver.

### Step 19. Fixes

19a switches and trial. 19b the fix in the sheet, with commands. 19c the five states.

- [ ] The table of the lab in section 8 comes out exactly.
- [ ] For all combinations of the lab's fixes, headline, counts and light equal the backend's trial.
- [ ] No pane moves during a trial. After quick clicks the last set wins.
- [ ] A fix that opens a new way says so first.
- [ ] "Copy" gives exactly the text on the screen.
- [ ] Every trial says that nothing in AWS has changed.
- [ ] Five saved stories lead to the five states. A click alone never gives "closed".

### Step 20. Comparing scans

20a "Since your last scan". 20b Past scans.

- [ ] One saved story for each kind of change, each with its own sentence.
- [ ] A way we couldn't check again is never shown as closed.
- [ ] An older scan can't be mistaken for the newest: notice, honey time, trials off.
- [ ] All six states of a scan have their word.

### Step 21. AI text and settings

21a Settings and "Forget this account". 21b "In plain words". The parts behind them: `09-ai-text.md`, `10-api.md`.

- [ ] Every setting from `00-shapes.md` is there once, with its default. A wrong value is refused with a sentence.
- [ ] Opening a page never sends anything to Claude. Only the button does, and only when AI text is on. Checked in the browser's network list.
- [ ] Before it is switched on, the page says what will be sent. "Show what is sent" shows exactly that.
- [ ] Every AI text carries its line. If the AI fails, the standard text and the reason are there.
- [ ] "Forget this account" only works after the number is typed. Afterwards nothing of that account is in any list.

## 16. Not sure yet

| Question | When we find out |
|---|---|
| Buckets (28) and identities (29) get the same rows, strips and pages, from `Result.buckets` and `Result.identities`. The overview then needs a switch between the three. Not drawn yet | A mockup before step 28 |
| How the glass looks in Safari and Firefox, how fast a slower computer is, what a screen reader says | Step 18 |
| Whether the columns of section 7 are enough for real accounts, or dagre is needed | First real scan after step 18 |
