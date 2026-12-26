# Frontend: what exists today, what we use, and why

Checked on 2026-12-24. Every package version below was installed together in one trial project and type-checked, built
and tested, unless it says "not tried".

## Short version

1. **Most of the frontend is solved.** We take finished parts for buttons, sheets, dialogs, menus, graph drawing, motion and
   glass. We write only what nobody else has: the light map, the light strip and the proof sheet's content.
2. **Glass kit: Liqui Design** (MIT). Real refraction in Chrome-family browsers, frosted glass elsewhere, on the same base
   (Base UI and Tailwind 4) that we'd pick anyway. Its drawer is the slide-up sheet.
3. **Glass needs restraint.** The good examples all say the same: use it for the few surfaces that float above content, never
   for text-heavy panels, never glass on glass.
4. **A look needs one idea.** Cleave has "find the path, make the cut". Ours is "light through glass": the attacker is light,
   open settings let it through, closed ones stop it.
5. The mockup in `../mockup/` proves the stack, the look and the speed.

## 1. What current products do

| Product | What it looks like | What we learn |
|---|---|---|
| [Cleave](https://github.com/Piyush-4007/Cleave) (MIT, [site](https://cleave-rho.vercel.app)) | App: near-black, one orange accent, faint graph-paper grid, sticky blurred top bar with tabs, no sidebar. The graph shows only the chosen path, left to right, the rest dimmed, the "minimum cut" as a dashed red line. Site: warm paper, black rounded panels, lime | One idea carried by the design itself. One accent. Show one path, not the whole graph. There is almost no glass in it |
| [Linear](https://linear.app/now/linear-liquid-glass) | Own glass: blur, a soft gradient, a bright edge, a soft shadow, and light that moves | They left refraction out of dense screens because it "can make dense professional interfaces harder to read". Solid outlines in high contrast mode |
| [Aave](https://aave.com/design/building-glass-for-the-web) | How they built glass for the web | How the bending works and what it costs |
| Apple's Liquid Glass | Controls float on glass above the content | Glass is for the control layer, content stays plain |

Rules that several of these share ([a good summary](https://dev.to/dimonb19a/liquid-glass-needs-a-ladder-394j)):

- One big glass surface beats a dozen small ones, for looks and for speed.
- Glass must have something behind it. On a flat background it's just a grey box.
- Text on glass needs a darker or more frosted plate. Check contrast against the worst thing that can sit behind it.
- Controls that carry a value (a select, a switch, a segmented control) are solid. Glass on glass looks muddy.

## 2. The browser fact behind "liquid"

Bending what is behind a surface needs `backdrop-filter: url(#svg-filter)`. Only Chromium browsers do that (Chrome, Edge,
Brave, Arc). Safari and Firefox ignore it ([WebKit bug](https://bugs.webkit.org/show_bug.cgi?id=313914)). They get frosted
glass: blur, tint and a bright edge. So the layout may never depend on refraction.

## 3. Glass kits compared

| Kit | Licence | How it works | Verdict |
|---|---|---|---|
| **[Liqui Design](https://liqui.design)** ([source](https://github.com/leefanv/liqui-design)) | MIT | 40 Base UI components as source files, installed through the shadcn tool. Kernel `@liqui-design/glass` 0.8.0 has no dependencies | **Chosen.** Same base as our stack, has the drawer, falls back to frost. The package was read through: no network, storage or `eval` calls |
| [bilalgursen/liquid-glass](https://github.com/bilalgursen/liquid-glass) | MIT | WebGL 2, so it bends in every browser | Good rules in its docs, but it brings its own second set of components |
| samasante/liquid-glass | MIT | SVG filter | Fine, fewer components |
| rdev/liquid-glass-react | MIT | SVG filter | Popular, no updates since mid 2025 |
| shuding, archisvaze, glassy-liquid, simple-liquid-glass | MIT | Small demos | For reading only |
| liquidGL, ybouane | Unclear or none | | Not used: no clear licence |

Using it: `npx shadcn@4.24.1 add https://liqui.design/r/drawer.json` copies the component into our code. Its settings:
`material` (auto, frost, clear), `finish` (classic, prism), `lightAngle`, `frost`, `refraction`, `bezel`, `blur`, `radius`,
`specular`, `dispersion`, `elevated`. A theme for all of them goes into `LiquiThemeProvider`. Colours come from `--lq-*`
variables. `dispersion` (rainbow edges) triples the drawing cost, so it stays off.

## 4. The parts we use

| Need | Package | Version | Licence |
|---|---|---|---|
| UI library | react, react-dom | 19.3.1 | MIT |
| Build | vite, @vitejs/plugin-react | 8.4.6, 6.4.0 | MIT |
| Types | typescript | **5.9.3** | Apache-2.0 |
| Styling | tailwindcss, @tailwindcss/vite | 4.3.5 | MIT |
| Behaviour of dialogs, menus, tabs, drawer | @base-ui/react | 1.10.0 | MIT |
| Glass | @liqui-design/glass | 0.8.0 | MIT |
| Map of a path | @xyflow/react | 13.1.0 | MIT |
| Motion | motion | 15.0.3 | MIT |
| Server data and caching | @tanstack/react-query | 5.108.9 | MIT |
| Pages and addresses | @tanstack/react-router | 1.172.1 | MIT |
| Icons | lucide-react | 1.96.0 | ISC |
| Fonts | @fontsource-variable/mona-sans, @fontsource/commit-mono | 5.3.1 | OFL |
| Class names | clsx, tailwind-merge, class-variance-authority | 2.1.1, 3.7.0, 0.7.1 | MIT, MIT, Apache-2.0 |
| Typed API calls | openapi-typescript, openapi-fetch | 7.13.0, 0.17.0 | MIT |
| Tests | vitest, @testing-library/react, @testing-library/user-event, jsdom | 5.1.2, 16.3.3, 14.6.15, 31.3.0 | MIT |
| Lint and format | @biomejs/biome | 2.6.12 | MIT or Apache-2.0 |
| Browser tests | @playwright/test, @axe-core/playwright | 1.66.1, 4.14.1 | Apache-2.0, MPL-2.0 |
| Layout for wide maps (not tried) | @dagrejs/dagre | 3.1.5 | MIT |

Why TypeScript 5 and not 7: `openapi-typescript` 7.13.0 accepts TypeScript 5 only. Look again when it has an update.

Page changes use React's own `<ViewTransition>`, stable since [React 19.3](https://react.dev/blog/2026/09/09/react-19-3). No
extra library needed.

**Left out on purpose:** elkjs (EPL licence), React Bits and Animate UI (their licences are not standard ones, so look but
don't copy), Vaul (Base UI's [drawer](https://base-ui.com/react/components/drawer) does the same, and
[shadcn moved to it](https://ui.shadcn.com/docs/components/base/drawer)), Three.js and other 3D.

**Good sources for ideas, all MIT:** Magic UI (light that travels along a line), motion-primitives, Cult UI, SmoothUI, Kibo
UI, [Kinetics](https://kinetics.colorion.co) for springy CSS, [Component Gallery](https://component.gallery) for how 95 design
systems solve one component.

## 5. Skills for Claude Code

Already on this machine: `frontend-design`, `modern-css`, `dataviz`.

| Skill | What it adds | Advice |
|---|---|---|
| `emilkowalski/skills` (MIT) | Apple-like motion, animation speed, a review of animations | Worth installing |
| `vercel-labs/agent-skills@web-design-guidelines` | A checklist run over finished screens | Worth installing |
| `shadcn-ui/ui@shadcn` (MIT) | Adding and changing shadcn components correctly | Worth installing |
| `leonxlnx/taste-skill` | Design taste | Skip: it installs a hook that runs a program after every reply |
| `pbakaus/impeccable` | Design commands | Skip: runs its own launcher |
| `ui-ux-pro-max` | Large style catalogue | Skip: gives the generic look we want to avoid |

Install only after the owner says yes: `npx skills add <owner/repo@skill>`. More at [skills.sh](https://skills.sh).

## 6. Rules for motion

- Press gives an answer within 100 ms: scale to 0.97.
- Springs without bounce. The sheet may bounce a little, but only after a flick.
- Everything can be interrupted, and things leave the way they came.
- Animate `transform` and `opacity` only. Never animate blur or size on glass.
- Menus grow out of the button that opened them.
- Nothing moves by itself for long: light runs three times after a path is picked, then rests. Movement behind glass makes the
  browser redraw every pane.
- `prefers-reduced-motion`: no movement, the light is simply there. `prefers-reduced-transparency`: solid panels.
  `prefers-contrast: more`: solid outlines.

## 7. What went wrong while building the mockup, so it doesn't happen twice

| Problem | Cause | Fix |
|---|---|---|
| No lines in the map | React Flow draws a line only between nodes that have a `<Handle>` | Invisible handles on both sides |
| A dimmed pane lost its glass | Opacity below 1 cuts an element off from what is behind it | Dim the words, not the pane |
| Square corners on the sheet's shadow | The panel clipped its own shadow | `overflow: visible` on the panel |
| Muddy selects and tabs | Glass on glass | Solid controls (`Flat.tsx`) |
| 57 instead of 60 frames per second | Endless movement behind glass | Light runs three times, then rests |
| Blank page when opened from disk | The build split the script, and `file://` can't load parts | One script file for the mockup only |
| Wrong phone screenshots | Headless Chrome has a minimum window width | Real phone emulation in `drive.mjs` |
| Page 74 pixels too wide on the two map screens. A mouse can't scroll it, but keyboard focus could shift it | The map draws over its own edge | `overflow-x: clip` on `#root`, not `hidden` on `body` |
| A command box in the sheet couldn't be scrolled by keyboard on a phone | A scrolling box needs focus | `tabIndex={0}` on it |

The last two were found by the browser tests below, not by looking. So those tests run from the first screen on.

## 8. Measured, and not measured

Measured: 60 to 61 frames per second on every mockup page at double resolution, Apple M4, Chrome. Mockup size 1.25 MB in one
file, fonts included.

The test tools were tried on 2026-12-25 on a copy of the mockup. All of them install together and work:

| Tool | What was tried | Needs |
|---|---|---|
| Vitest with Testing Library | Start screen: no service chosen, button off, choose EC2, start | `server.deps.inline: [/@liqui-design/]`, because the glass package imports a CSS file. Stand-ins for `ResizeObserver` and `matchMedia` |
| Playwright with axe | Six pages at 1440 and 390 pixels: no script error, not too wide, no WCAG 2.2 AA problem | `channel: "chrome"` uses the Chrome that is installed, so no browser download |
| openapi-typescript | Types made from a FastAPI description | TypeScript 5.9.3 |
| Biome | Lint and format | `css.parser.tailwindDirectives: true`. The rule `noNoninteractiveTabindex` off for scrolling command boxes |

Not measured: slower computers, Safari, Firefox, real screen readers. These are part of the UI steps in `../PLAN.md`.
