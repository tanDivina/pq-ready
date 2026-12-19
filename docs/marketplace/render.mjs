#!/usr/bin/env node
// Renders the Atlassian Marketplace images into docs/marketplace/img/ from assets.json + template.html,
// reusing the raw captures in docs/gallery/raw. Same approach as docs/gallery/render.mjs.
//
//   CHROME="$(cat ~/.local/video-tools/CHROME_PATH)" $HOME/.local/node24/bin/node docs/marketplace/render.mjs

import { readFileSync, writeFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const RAW = join(HERE, "..", "gallery", "raw");
const OUT = join(HERE, "img");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
if (!existsSync(CHROME)) { console.error(`Chrome not found at ${CHROME}. Set CHROME=/path/to/chrome.`); process.exit(1); }

const cfg = JSON.parse(readFileSync(join(HERE, "assets.json"), "utf8"));
const template = readFileSync(join(HERE, "template.html"), "utf8");
mkdirSync(OUT, { recursive: true });

function checkCopy(where, text) {
  if (/[–—]/.test(text)) console.warn(`  copy warning: ${where} has an en or em dash`);
  if (/\p{Extended_Pictographic}/u.test(text)) console.warn(`  copy warning: ${where} has an emoji`);
  if (/\baudited\b/i.test(text)) console.warn(`  copy warning: ${where} says "audited"`);
}

function imageSize(file) {
  const b = readFileSync(file);
  if (b.readUInt32BE(0) === 0x89504e47) return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
  let i = 2;
  while (i < b.length) {
    if (b[i] !== 0xff) { i++; continue; }
    const m = b[i + 1];
    if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return { h: b.readUInt16BE(i + 5), w: b.readUInt16BE(i + 7) };
    i += 2 + b.readUInt16BE(i + 2);
  }
  throw new Error(`Cannot read size of ${file}`);
}

const profile = mkdtempSync(join(tmpdir(), "pq-mkt-chrome-"));
const work = mkdtempSync(join(tmpdir(), "pq-mkt-html-"));

function render(name, data, transparent = false) {
  const html = template.replace("/*SLIDE_DATA*/null", JSON.stringify(data).replace(/</g, "\\u003c"));
  const htmlPath = join(work, name + ".html");
  writeFileSync(htmlPath, html);
  const outPath = join(OUT, name + ".png");
  execFileSync(CHROME, [
    "--headless", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--no-default-browser-check",
    "--allow-file-access-from-files", `--user-data-dir=${profile}`, "--force-device-scale-factor=1",
    `--window-size=${data.w},${data.h}`, "--virtual-time-budget=4000",
    ...(transparent ? ["--default-background-color=00000000"] : []),
    `--screenshot=${outPath}`, pathToFileURL(htmlPath).href,
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const s = imageSize(outPath);
  const ok = s.w === data.w && s.h === data.h;
  console.log(`${ok ? "ok  " : "FAIL"} img/${name}.png  ${s.w}x${s.h}  ${(statSync(outPath).size / 1024).toFixed(0)} KB`);
  if (!ok) process.exitCode = 1;
}

try {
  for (const size of cfg.logos) render(`logo-${size}`, { type: "logo", w: size, h: size }, true);

  const b = cfg.banner;
  for (const k of ["title", "value", "tagline", "by", "band", "scoreNote"]) checkCopy(`banner.${k}`, b[k]);
  render(b.file, { type: "banner", w: 1120, h: 548, banner: b });

  for (const h of cfg.highlights) {
    for (const k of ["label", "headline", "subtext"]) checkCopy(`${h.file}.${k}`, h[k]);
    const frames = h.frames.map((f) => {
      const src = join(RAW, f.raw);
      const { w, h: nh } = imageSize(src);
      return { ...f, imageUrl: pathToFileURL(src).href, natW: w, natH: nh };
    });
    render(`${h.file}-1840x900`, { type: "highlight", w: 1840, h: 900, label: h.label, headline: h.headline, subtext: h.subtext, frames });
    const tsrc = join(RAW, h.thumbRaw);
    const ts = imageSize(tsrc);
    render(`${h.file}-cropped-580x330`, { type: "thumb", w: 580, h: 330, crop: h.thumb, imageUrl: pathToFileURL(tsrc).href, natW: ts.w, natH: ts.h, hide: h.thumbHide || [] });
  }
} finally {
  rmSync(profile, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
}
