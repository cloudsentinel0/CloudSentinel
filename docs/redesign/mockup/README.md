# Mockup of the new look

Open `index.html` in a browser. It is one file and needs no server. The account in it is made up.
**The owner accepted the look on 2026-12-25** and may still ask for changes. Whatever isn't in here needs its own picture first.

## The idea

The attacker is light coming in from the left. Every setting is a pane of glass.

- An open setting lets the light through, and the glass bends it.
- A closed setting stops it. The pane's edge turns green.
- A check we couldn't make leaves a dotted line.
- What the light reaches turns red.

So the picture answers the question by itself: does the light get to the data, and where could I stop it? Trying a fix
makes the light stop on the spot. The numbers ("closes 2 of 3") come from the working model in `../reference`, and
`tools/truth.ts` compares all 64 combinations.

## Pages

| Address | What it shows | Picture |
|---|---|---|
| `#start` | Choose profile, region and service. No service is chosen for you. | `pictures/start.jpg` |
| `#start?state=none` | **New, not accepted yet.** First time, no sign-in found on this computer | `pictures/first-time.jpg` |
| `#start?state=ended`, `root`, `key` | **New, not accepted yet.** A problem with the sign-in, under the glass bar | `pictures/sign-in-ended.jpg`, `root-user.jpg` |
| `#start?state=none&sheet=access` | **New, not accepted yet.** "Set up read access" | `pictures/read-access.jpg` |
| `#scan` | The rounds of a scan. **New, not accepted yet:** the map without light, and as a list on a phone | `pictures/scan.jpg`, `phone-scan.jpg` |
| `#overview` | Every server, with a small strip that shows where the light stops | `pictures/servers.jpg` |
| `#server` | One server: map, ways in, fixes to try | `pictures/server.jpg`, `one-path.jpg`, `all-closed.jpg` |
| `#server?sheet=policy` | The sheet that slides up: proof, assumption, fix, undo | `pictures/sheet.jpg` |
| `#coverage` | What we read, what was refused, and which result that affects | `pictures/read.jpg` |

On a phone the map becomes one path from top to bottom (`pictures/phone-server.jpg`).

## Rebuild and check

```sh
cp -R project /tmp/mockup && cd /tmp/mockup        # build outside the repo, so no node_modules end up here
npm install --ignore-scripts
npm run types && npm run build
python3 tools/inline.py dist index-single.html
node tools/truth.ts                                 # fix counts against the working model
node tools/drive.mjs "$PWD/index-single.html" /tmp/shots phone     # also: clicks, light, pictures, sheet, speed
```

Run one part of `drive.mjs` per process. A tab in the background counts as hidden, and clicks and animations then behave
differently.

Measured on an Apple M4 in Chrome at double resolution: 60 to 61 frames per second on every page, also with the light
moving. Not measured: a slower computer, Safari, Firefox.

## What it is made of

React 19.3, Tailwind 4.3, Base UI 1.10, React Flow 13.1, Motion 15, the glass from Liqui Design 0.8 (its drawer is copied
unchanged into `project/src/components/ui/`, licence beside it), icons from Lucide, and the fonts Mona Sans and Commit Mono
(both OFL). All the code is under MIT, ISC or Apache-2.0. Reasons and alternatives: `../research/07-frontend.md`.
