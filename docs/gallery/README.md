# Devpost gallery images

Turns raw browser captures into 1500x1000 PNG gallery images (3:2, each well under 5 MB).

```sh
$HOME/.local/node24/bin/node docs/gallery/render.mjs
```

Run it from the repo root (any directory works). It needs Google Chrome in /Applications (or `CHROME=`, see below) and no npm packages. If the system Chrome hangs in headless mode, point `CHROME` at a chrome-headless-shell binary, for example `CHROME="$(cat ~/.local/video-tools/CHROME_PATH)"`. It takes about a minute.

- In: `raw/01-overview.jpg` ... `raw/08-mcp.jpg` (.png also works).
- Out: `out/00-cover.png` plus `out/01-overview.png` ... `out/08-mcp.png`, and `out/09-architecture.png`.
- Captions, crops and masks: `captions.json`. `crop` and `hide` use pixels of the raw capture. `hide` paints a rectangle over Jira chrome such as the floating Rovo button. Images with `"optional": true` (05b-findings-table) are only rendered when named.
- Layout and brand colours (from `site/style.css`): `template.html`.
- `09-architecture` is a drawn diagram, not a capture: its caption, egress line and footnote are under `architecture` in `captions.json`, and the boxes, labels and arrows are in the `architecture` branch of `template.html`. Each box is checked against `app/manifest.yml` and `app/src`; update it when the manifest changes (egress, modules, Rovo actions).

## Upload order

1. `00-cover.png`
2. `01-overview.png`
3. `02-plan.png`
4. `03-create-preview.png`
5. `04-pr-guard.png`
6. `05-finding-detail.png`
7. `06-snippet.png`
8. `07-rovo.png`
9. `08-mcp.png`
10. `09-architecture.png`

`05b-findings-table.png` is optional and not in the default set.

Other forms:

```sh
node docs/gallery/render.mjs 02-plan 00-cover           # only these images
node docs/gallery/render.mjs 05b-findings-table         # an optional image
node docs/gallery/render.mjs --placeholders <dir>       # use <dir>/<placeholder> where raw/ has no capture
node docs/gallery/render.mjs 09-architecture            # only the architecture diagram
CHROME=/path/to/chrome node docs/gallery/render.mjs     # another Chrome or Chromium
```

The script warns if a headline has more than 8 words or if any copy has an em or en dash, an emoji or the word "audited".
