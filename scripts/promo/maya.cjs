#!/usr/bin/env node
// Lays the illustrated Maya (art/maya/maya1..4.png, Nano Banana 3, Dec 20 2026) over the composed demo
// at the narration lines that name her. Maya is an illustrative persona; the first caption says so.
// Times come from the segment files (seg/NN.mp4) plus whisper word times of each narration line.
// Usage: node maya.cjs [workdir] [in.mp4] [out.mp4]
//   compose_pq.cjs writes pq_ready_demo_base.mp4; this writes pq_ready_demo.mp4.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const FFMPEG = '/opt/homebrew/bin/ffmpeg', FFPROBE = '/opt/homebrew/bin/ffprobe';
const CHROME = process.env.CHROME || fs.readFileSync(process.env.HOME + '/.local/video-tools/CHROME_PATH', 'utf8').trim();
const WORK = process.argv[2] || path.join(process.env.HOME, 'Desktop', 'PQReady_Video', 'promo_work');
const ROOT = path.dirname(WORK);
const IN = process.argv[3] || path.join(ROOT, 'pq_ready_demo_base.mp4');
const OUT = process.argv[4] || path.join(ROOT, 'pq_ready_demo.mp4');
const ART = path.join(__dirname, '..', '..', 'art', 'maya');
const LEAD = 0.3;
const dur = (f) => parseFloat(execFileSync(FFPROBE, ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', f]).toString());

// Segment start times in the final video.
const segs = fs.readdirSync(path.join(WORK, 'seg')).filter((f) => /^\d+\.mp4$/.test(f)).sort();
const start = {}; let t = 0;
for (const f of segs) { start[f.slice(0, 2)] = t; t += dur(path.join(WORK, 'seg', f)); }
const total = t;

// Speech bubble (headless Chrome, transparent PNG).
const bubble = path.join(WORK, 'cards', 'maya_bubble.png');
fs.writeFileSync(bubble.replace('.png', '.html'), `<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;background:transparent;font-family:-apple-system,"Helvetica Neue",Helvetica,Arial,sans-serif}
.b{position:absolute;left:30px;top:10px;width:360px;padding:20px 24px;background:#fff;border:3px solid #14213d;border-radius:22px;
   font-size:32px;line-height:1.25;font-weight:600;color:#14213d;box-shadow:0 8px 24px rgba(20,33,61,.18)}
.b:after{content:"";position:absolute;left:180px;bottom:-22px;width:34px;height:34px;background:#fff;border-right:3px solid #14213d;
   border-bottom:3px solid #14213d;transform:rotate(45deg)}
</style></head><body><div class="b">What should we fix first this sprint?</div></body></html>`);
execFileSync(CHROME, ['--headless', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1', `--user-data-dir=${path.join(WORK, '.chrome')}`,
  '--default-background-color=00000000', '--window-size=450,190', `--screenshot=${bubble}`, 'file://' + bubble.replace('.png', '.html')], { stdio: 'ignore' });

// Appearances (flip: mirrored so she faces the content): image, height in px, left x, bottom y, from, to (seconds in the final video).
const S = (seg, w) => start[seg] + LEAD + w;
const shows = [
  { img: 'maya1.png', flip: true, h: 500, x: 1745, bottom: 1068, from: S('03', 0.0), to: S('03', 8.2) },          // "Meet Maya ... until 2030"
  { img: 'maya2.png', flip: true, h: 470, x: 1745, bottom: 1072, from: S('07', 6.6), to: S('07', 10.6) },          // "and Maya's plan falls behind"
  { img: 'maya3.png', h: 700, x: 1500, bottom: 1060, from: S('09', 0.0), to: S('09', 9.0) },           // "Maya asks the PQ Ready Rovo agent"
  { img: 'maya_bubble', w: 450, x: 1440, y: 175, from: S('09', 0.4), to: S('09', 9.0) },
  { img: 'maya4.png', flip: true, h: 760, x: 190, bottom: 1040, from: S('13', 0.0), to: Math.min(total, start['13'] + dur(path.join(WORK, 'seg', '13.mp4'))) - 0.05 }, // "Maya's team now has a plan"
];

const args = ['-hide_banner', '-loglevel', 'error', '-y', '-i', IN];
let fc = '', last = '0:v';
shows.forEach((s, i) => {
  const file = s.img === 'maya_bubble' ? bubble : path.join(ART, s.img);
  args.push('-loop', '1', '-t', total.toFixed(3), '-i', file);
  const scale = s.h ? `scale=-2:${s.h}:flags=lanczos` : `scale=${s.w}:-2`;
  const fadeOut = Math.max(s.from + 0.4, s.to - 0.3);
  fc += `[${i + 1}:v]${scale}${s.flip ? ',hflip' : ''},format=rgba,fade=in:st=${s.from.toFixed(3)}:d=0.3:alpha=1,fade=out:st=${fadeOut.toFixed(3)}:d=0.3:alpha=1[m${i}];`;
  // Slides up 50 px over 0.35 s as it fades in.
  const y = s.h ? `${s.bottom}-h` : `${s.y}`;
  const slide = `${y}+50*max(0\\,1-(t-${s.from.toFixed(3)})/0.35)`;
  fc += `[${last}][m${i}]overlay=x=${s.x}:y='${slide}':enable='between(t,${s.from.toFixed(3)},${s.to.toFixed(3)})'[v${i}];`;
  last = `v${i}`;
  console.log(`  ${s.img} ${s.from.toFixed(2)}s to ${s.to.toFixed(2)}s`);
});
fc = fc.replace(/;$/, '');
args.push('-filter_complex', fc, '-map', `[${last}]`, '-map', '0:a', '-c:v', 'libx264', '-preset', 'medium', '-crf', '18', '-pix_fmt', 'yuv420p', '-r', '30',
  '-c:a', 'copy', '-t', total.toFixed(3), OUT);
execFileSync(FFMPEG, args, { stdio: ['ignore', 'inherit', 'inherit'] });
console.log(`✅ ${OUT} (${dur(OUT).toFixed(1)}s)`);
