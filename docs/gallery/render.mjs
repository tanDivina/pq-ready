#!/usr/bin/env node
// Renders the Devpost gallery: docs/gallery/raw/* + captions.json -> docs/gallery/out/*.png (1500x1000).
// Uses the installed Google Chrome in headless mode. No npm packages needed.
//
//   node docs/gallery/render.mjs                       all images that have a raw capture, plus the cover
//   node docs/gallery/render.mjs 02-plan 00-cover      only these (also how to render an "optional" image)
//   node docs/gallery/render.mjs --placeholders <dir>  use <dir>/<placeholder> where a raw capture is missing
//
// Set CHROME=/path/to/chrome to use another browser binary.

import { readFileSync, writeFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const RAW = join(HERE, "raw");
const OUT = join(HERE, "out");
const WIDTH = 1500, HEIGHT = 1000, MAX_BYTES = 5 * 1024 * 1024;
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

// ---- arguments ----
const args = process.argv.slice(2);
let placeholderDir = null;
const only = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--placeholders") placeholderDir = resolve(args[++i] || "");
  else only.push(args[i].replace(/\.(png|jpe?g)$/i, ""));
}
const wanted = (name) => only.length === 0 || only.includes(name);

if (!existsSync(CHROME)) {
  console.error(`Chrome not found at ${CHROME}. Set CHROME=/path/to/chrome.`);
  process.exit(1);
}

const config = JSON.parse(readFileSync(join(HERE, "captions.json"), "utf8"));
const template = readFileSync(join(HERE, "template.html"), "utf8");
mkdirSync(OUT, { recursive: true });

// ---- copy rules (house style) ----
function checkCopy(where, text) {
  const problems = [];
  if (/[–—]/.test(text)) problems.push("contains an en or em dash");
  if (/\p{Extended_Pictographic}/u.test(text)) problems.push("contains an emoji");
  if (/\baudited\b/i.test(text)) problems.push('contains "audited"');
  for (const p of problems) console.warn(`  copy warning: ${where} ${p}: "${text}"`);
}

// ---- image size from the file header (PNG or JPEG) ----
function imageSize(file) {
  const b = readFileSync(file);
  if (b.readUInt32BE(0) === 0x89504e47) return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
  if (b[0] === 0xff && b[1] === 0xd8) {
    let i = 2;
    while (i < b.length) {
      if (b[i] !== 0xff) { i++; continue; }
      const m = b[i + 1];
      if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) {
        return { h: b.readUInt16BE(i + 5), w: b.readUInt16BE(i + 7) };
      }
      i += 2 + b.readUInt16BE(i + 2);
    }
  }
  throw new Error(`Cannot read image size of ${file} (only PNG and JPEG are supported)`);
}

function findRaw(name) {
  for (const ext of [".png", ".jpg", ".jpeg", ".PNG", ".JPG", ".JPEG"]) {
    const p = join(RAW, name + ext);
    if (existsSync(p)) return p;
  }
  return null;
}

function clampCrop(crop, w, h) {
  if (!crop) return { x: 0, y: 0, w, h };
  const x = Math.max(0, Math.min(crop.x ?? 0, w - 1));
  const y = Math.max(0, Math.min(crop.y ?? 0, h - 1));
  return { x, y, w: Math.min(crop.w ?? w, w - x), h: Math.min(crop.h ?? h, h - y) };
}

// ---- render one slide with headless Chrome ----
const profile = mkdtempSync(join(tmpdir(), "pq-gallery-chrome-"));
const work = mkdtempSync(join(tmpdir(), "pq-gallery-html-"));

function render(name, data) {
  const html = template.replace("/*SLIDE_DATA*/null", JSON.stringify(data).replace(/</g, "\\u003c"));
  const htmlPath = join(work, name + ".html");
  writeFileSync(htmlPath, html);
  const outPath = join(OUT, name + ".png");
  execFileSync(CHROME, [
    "--headless",
    "--disable-gpu",
    "--hide-scrollbars",
    "--no-first-run",
    "--no-default-browser-check",
    "--allow-file-access-from-files",
    `--user-data-dir=${profile}`,
    "--force-device-scale-factor=1",
    `--window-size=${WIDTH},${HEIGHT}`,
    "--virtual-time-budget=4000",
    `--screenshot=${outPath}`,
    pathToFileURL(htmlPath).href,
  ], { stdio: ["ignore", "ignore", "pipe"] });

  const size = imageSize(outPath);
  const bytes = statSync(outPath).size;
  const ok = size.w === WIDTH && size.h === HEIGHT && bytes < MAX_BYTES;
  console.log(`${ok ? "ok  " : "FAIL"} out/${name}.png  ${size.w}x${size.h}  ${(bytes / 1024).toFixed(0)} KB`);
  if (!ok) process.exitCode = 1;
}

try {
  // Cover
  const cover = config.cover;
  if (cover && wanted(cover.file)) {
    for (const k of ["title", "value", "tagline", "band", "scoreNote"]) checkCopy(`cover.${k}`, String(cover[k] ?? ""));
    render(cover.file, { type: "cover", cover });
  }

  // Screenshot slides
  config.images.forEach((img) => {
    if (!wanted(img.file) || (img.optional && !only.includes(img.file))) return;
    let src = findRaw(img.file);
    let usingPlaceholder = false;
    if (!src && placeholderDir && img.placeholder) {
      const p = join(placeholderDir, img.placeholder);
      if (existsSync(p)) { src = p; usingPlaceholder = true; }
    }
    if (!src) {
      console.log(`skip out/${img.file}.png  (no raw/${img.file}.png or .jpg yet)`);
      return;
    }
    checkCopy(`${img.file}.headline`, img.headline);
    checkCopy(`${img.file}.subtext`, img.subtext);
    const words = img.headline.trim().split(/\s+/).length;
    if (words > 8) console.warn(`  copy warning: ${img.file}.headline has ${words} words (max 8)`);

    const { w, h } = imageSize(src);
    // Crops and masks are measured on the real captures, so they are not applied to placeholders
    // unless placeholderCrop is given.
    const crop = clampCrop(usingPlaceholder ? img.placeholderCrop : img.crop, w, h);
    const hide = usingPlaceholder ? [] : (img.hide ?? config.defaults?.hide ?? []);
    if (usingPlaceholder) console.log(`     ${img.file}: using placeholder ${img.placeholder}`);
    render(img.file, {
      type: "shot",
      label: img.label,
      headline: img.headline,
      subtext: img.subtext,
      imageUrl: pathToFileURL(src).href,
      natW: w,
      natH: h,
      crop,
      hide,
    });
  });

  // Architecture diagram (drawn in template.html, no raw capture needed)
  const arch = config.architecture;
  if (arch && wanted(arch.file)) {
    for (const k of ["headline", "subtext", "egress", "footRight"]) checkCopy(`${arch.file}.${k}`, String(arch[k] ?? ""));
    const words = arch.headline.trim().split(/\s+/).length;
    if (words > 8) console.warn(`  copy warning: ${arch.file}.headline has ${words} words (max 8)`);
    render(arch.file, { type: "architecture", arch });
  }
} finally {
  rmSync(profile, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
}
