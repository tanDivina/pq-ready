# Devpost gallery images

Turns raw browser captures into 1500x1000 PNG gallery images (3:2, each well under 5 MB).

```sh
$HOME/.local/node24/bin/node docs/gallery/render.mjs
```

Run it from the repo root (any directory works). It needs Google Chrome in /Applications and no npm packages. It takes about a minute.

- In: `raw/01-overview.jpg` ... `raw/08-mcp.jpg` (.png also works).
- Out: `out/00-cover.png` plus `out/01-overview.png` ... `out/08-mcp.png`.
- Captions, crops and masks: `captions.json`. `crop` and `hide` use pixels of the raw capture. `hide` paints a rectangle over Jira chrome such as the floating Rovo button. Images with `"optional": true` (05b-findings-table) are only rendered when named.
- Layout and brand colours (from `site/style.css`): `template.html`.

Other forms:

```sh
node docs/gallery/render.mjs 02-plan 00-cover           # only these images
node docs/gallery/render.mjs 05b-findings-table         # an optional image
node docs/gallery/render.mjs --placeholders <dir>       # use <dir>/<placeholder> where raw/ has no capture
CHROME=/path/to/chrome node docs/gallery/render.mjs     # another Chrome or Chromium
```

The script warns if a headline has more than 8 words or if any copy has an em or en dash, an emoji or the word "audited".
