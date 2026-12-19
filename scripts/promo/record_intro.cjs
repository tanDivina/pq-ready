#!/usr/bin/env node
// Renders intro.html frame by frame (same approach as the Lucienne video):
//   WORK/intro/cold.mp4     night cold open (3.6 s) with a soft chime as Don Tuco's reply lands
//   WORK/intro/overlay.mov  transparent layer (PNG in MOV) for the P1 clip, same length as the clip
//   WORK/intro/overlay2.mov the same for the P2 clip (sites Dorien built; needs WORK/intro/site-1..3.png)
// Usage: node record_intro.cjs [workdir] [cold,overlay,overlay2]
const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');
const puppeteer = require(process.env.PUPPETEER_CORE || (process.env.HOME + '/.local/video-tools/node_modules/puppeteer-core'));

const CHROME = process.env.CHROME || fs.readFileSync(process.env.HOME + '/.local/video-tools/CHROME_PATH', 'utf8').trim();
const FFMPEG = '/opt/homebrew/bin/ffmpeg';
const WORK = process.argv[2] || path.join(process.env.HOME, 'Desktop', 'PQReady_Video', 'promo_work');
const only = process.argv[3] ? process.argv[3].split(',') : null;
const ASSETS = path.join(__dirname, '..', '..', 'site', 'assets');
const clip = (b) => ['.mp4', '.mov', '.MOV'].map((e) => path.join(WORK, '..', 'personal', b + e)).find(fs.existsSync);
const P1 = clip('p1_open'), P2 = clip('p2_story');
const dur = (f) => parseFloat(execSync(`/opt/homebrew/bin/ffprobe -v error -show_entries format=duration -of csv=p=0 "${f}"`).toString());

const run = (args) => new Promise((res, rej) => {
  const p = spawn(FFMPEG, args); p.stderr.on('data', () => {});
  p.on('close', (c) => (c ? rej(new Error(`ffmpeg ${c}`)) : res()));
});

async function render(browser, scene, seconds, out, alpha, extra = '') {
  const page = await browser.newPage();
  await page.setViewport({ width: 1920, height: 1080, deviceScaleFactor: 1 });
  await page.goto('file://' + path.join(__dirname, 'intro.html') + `?scene=${scene}${extra}`, { waitUntil: 'networkidle0' });
  await page.waitForFunction(() => window.__ready === true);
  const enc = alpha ? ['-c:v', 'png', '-pix_fmt', 'rgba'] : ['-c:v', 'libx264', '-preset', 'fast', '-crf', '16', '-pix_fmt', 'yuv420p'];
  const ff = spawn(FFMPEG, ['-y', '-framerate', '30', '-f', 'image2pipe', '-vcodec', alpha ? 'png' : 'mjpeg', '-i', '-', ...enc, out]);
  ff.stderr.on('data', () => {});
  const closed = new Promise((r) => ff.on('close', r));
  const total = Math.round(seconds * 30);
  for (let i = 0; i < total; i++) {
    await page.evaluate((t) => window.seek(t), i / 30);
    const buf = alpha ? await page.screenshot({ type: 'png', omitBackground: true }) : await page.screenshot({ type: 'jpeg', quality: 94 });
    if (!ff.stdin.write(buf)) await new Promise((r) => ff.stdin.once('drain', r));
  }
  ff.stdin.end();
  await closed;
  await page.close();
  console.log(`✓ ${path.basename(out)} (${seconds.toFixed(2)}s, ${total} frames)`);
}

async function main() {
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'shell',
    args: ['--no-sandbox', '--disable-gpu', '--force-device-scale-factor=1', '--allow-file-access-from-files'] });
  const dir = path.join(WORK, 'intro');
  fs.mkdirSync(dir, { recursive: true });
  const A = (n) => dur(path.join(WORK, 'audio', n + '.mp3'));
  // Card scenes last lead + narration + tail, so the line is never cut.
  const cards = { cold: 0.3 + A('n01_cold') + 1.3, built: 0.3 + A('n11_built') + 1.4, close: 0.3 + A('n12_close') + 2.2 };
  for (const [scene, len] of Object.entries(cards)) {
    if (only && !only.includes(scene)) continue;
    // The cold story needs 11.4 s at s=1 (decrypted text fully in at 11.2); squeeze it to end 0.9 s before the card does.
    const s = scene === 'cold' ? `&s=${Math.max(1, 11.4 / (len - 0.9)).toFixed(3)}` : '';
    await render(browser, scene, len, path.join(dir, scene + '.mp4'), false, (process.env.TESTS ? `&tests=${process.env.TESTS}` : '') + s);
  }
  if ((!only || only.includes('overlay')) && P1) {
    const extra = `&a=${process.env.T2030 || 9}&b=${process.env.T2035 || 11.5}&end=${dur(P1)}`;
    await render(browser, 'overlay', dur(P1), path.join(dir, 'overlay.mov'), true, extra);
  }
  await browser.close();
}
main().catch((e) => { console.error(e); process.exit(1); });
