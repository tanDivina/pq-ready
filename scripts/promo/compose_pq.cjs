#!/usr/bin/env node
// Composes the PQ Ready Codegeist demo (1920x1080, 30 fps) from:
//   intro/cold.mp4, intro/built.mp4, intro/close.mp4 (record_intro.cjs), audio/*.mp3 (narration, v2 voice)
//   ../raw/<take>.mp4  full-screen captures of the live app (rec.sh), cut by EDIT below
//   ../personal/p1_open.(mov|mp4) Dorien on camera (slate with the script while missing)
// Every sped-up piece is labelled with its speed. No third-party music: a soft pad is generated here.
// Usage: node compose_pq.cjs [workdir] [out.mp4]   (then node maya.cjs adds the Maya overlays)
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const FFMPEG = '/opt/homebrew/bin/ffmpeg', FFPROBE = '/opt/homebrew/bin/ffprobe', MAGICK = '/opt/homebrew/bin/magick';
const CHROME = process.env.CHROME || fs.readFileSync(process.env.HOME + '/.local/video-tools/CHROME_PATH', 'utf8').trim();
const WORK = process.argv[2] || path.join(process.env.HOME, 'Desktop', 'PQReady_Video', 'promo_work');
const ROOT = path.dirname(WORK), RAW = path.join(ROOT, 'raw'), PERSONAL = path.join(ROOT, 'personal');
const OUT = process.argv[3] || path.join(ROOT, 'pq_ready_demo_base.mp4');
const SEG = path.join(WORK, 'seg'), PCS = path.join(WORK, 'pieces'), CARDS = path.join(WORK, 'cards');
for (const d of [SEG, PCS, CARDS]) fs.mkdirSync(d, { recursive: true });

const BG = '#eef1f5', INK = '#14213d', MUTED = '#5b6475', ACCENT = '#0b6e4f';
const LEAD = 0.3, TAIL = 0.7;
const BOX = { x: 40, y: 28, w: 1840, h: 860 };          // where the app footage sits
const V_OUT = ['-c:v', 'libx264', '-preset', 'medium', '-crf', '18', '-pix_fmt', 'yuv420p', '-r', '30'];
const A_OUT = ['-c:a', 'aac', '-b:a', '192k', '-ar', '48000', '-ac', '2'];
const ff = (args) => execFileSync(FFMPEG, ['-hide_banner', '-loglevel', 'error', '-y', ...args], { stdio: ['ignore', 'inherit', 'inherit'] });
const dur = (f) => parseFloat(execFileSync(FFPROBE, ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', f]).toString());
const A = (n) => path.join(WORK, 'audio', `${n}.mp3`);
const find = (base) => ['.mov', '.mp4', '.MOV', '.MP4'].map((e) => path.join(PERSONAL, base + e)).find(fs.existsSync);

// Crops of the 2940x1912 screen capture: below each app's top bar, so the browser chrome,
// the debugging banner and the extension's "working here" badge are never in frame.
const CROP = {
  jira: { x: 10, y: 566, w: 2920, h: 1338 },
  dev: { x: 10, y: 830, w: 2920, h: 1074 },   // also hides the project tab row of the Dev environment
  mcp: { x: 10, y: 548, w: 2920, h: 1356 },
  real: { x: 20, y: 830, w: 2880, h: 910 },  // full-height window, Dev tab row hidden
};

// ---- text cards (headless Chrome, transparent PNG) ----
function html2png(file, html, w, h) {
  const src = file.replace(/\.png$/, '.html');
  fs.writeFileSync(src, `<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;background:transparent;font-family:-apple-system,"Helvetica Neue",Helvetica,Arial,sans-serif}</style></head><body>${html}</body></html>`);
  execFileSync(CHROME, ['--headless', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1', `--user-data-dir=${path.join(WORK, '.chrome')}`,
    '--default-background-color=00000000', `--window-size=${w},${h}`, `--screenshot=${file}`, 'file://' + src], { stdio: 'ignore' });
  return file;
}
const esc = (t) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;');
function caption(name, main, sub) {
  return html2png(path.join(CARDS, `cap_${name}.png`),
    `<div style="width:1840px;height:150px;display:flex;flex-direction:column;justify-content:center">
       <div style="font-size:38px;font-weight:600;color:${INK};letter-spacing:-.01em">${esc(main)}</div>
       ${sub ? `<div style="font-size:24px;color:${MUTED};margin-top:10px">${esc(sub)}</div>` : ''}</div>`, 1840, 150);
}
function pill(k) {
  const f = path.join(CARDS, `speed_${String(k).replace('.', '_')}.png`);
  if (fs.existsSync(f)) return f;
  return html2png(f, `<div style="display:inline-block;padding:8px 16px;border-radius:999px;background:rgba(20,33,61,.86);color:#fff;font-size:24px;font-weight:600">shown ${k}x faster</div>`, 260, 50);
}

// ---- one piece of footage, composited on the 1920x1080 background ----
let pc = 0;
function piece(p) {
  const file = path.join(RAW, p.take + '.mp4');
  const c = p.r ? { x: p.r[0], y: p.r[1], w: p.r[2], h: p.r[3] } : CROP[p.crop || 'jira'];
  const k = p.k || 1;
  const out = path.join(PCS, `${String(++pc).padStart(3, '0')}_${p.take}.mp4`);
  const len = (p.b - p.a) / k;
  const inputs = ['-ss', String(p.a), '-to', String(p.b), '-i', file];
  let fc = `[0:v]crop=${c.w}:${c.h}:${c.x}:${c.y},scale=${BOX.w}:${BOX.h}:force_original_aspect_ratio=decrease:flags=lanczos,setsar=1,setpts=(PTS-STARTPTS)/${k},fps=30[app];` +
    `color=c=${BG}:s=1920x1080:r=30:d=${len.toFixed(3)}[bg];[bg][app]overlay=x=${BOX.x}+(${BOX.w}-w)/2:y=${BOX.y}+(${BOX.h}-h)/2:shortest=1[v0]`;
  let last = 'v0';
  if (k > 1.05) {
    inputs.push('-i', pill(k));
    fc += `;[${last}][1:v]overlay=x=W-w-${BOX.x + 18}:y=${BOX.y + 18}[v1]`; last = 'v1';
  }
  ff([...inputs, '-filter_complex', fc, '-map', `[${last}]`, '-an', ...V_OUT, '-t', len.toFixed(3), out]);
  return out;
}

// ---- segments ----
let n = 0;
const segs = [];
const next = () => path.join(SEG, `${String(++n).padStart(2, '0')}.mp4`);

function mixVoice(cues, firstInput, len) {
  if (!cues.length) return `anullsrc=r=48000:cl=stereo,atrim=0:${len.toFixed(3)}[aout]`;
  const parts = cues.map((c, i) => { const ms = Math.round(c.t * 1000); return `[${firstInput + i}:a]aformat=sample_rates=48000:channel_layouts=stereo,adelay=${ms}|${ms}[a${i}]`; });
  return [...parts, `${cues.map((_, i) => `[a${i}]`).join('')}amix=inputs=${cues.length}:normalize=0:dropout_transition=0,apad,atrim=0:${len.toFixed(3)}[aout]`].join(';');
}

// A scene of app footage: pieces back to back, a caption in the band, the narration line on top.
// The last frame is held if the line is longer than the footage.
function scene(name, line, pieces, cap) {
  const files = pieces.map(piece);
  const list = path.join(PCS, `${name}.txt`);
  fs.writeFileSync(list, files.map((f) => `file '${f}'`).join('\n'));
  const joined = path.join(PCS, `${name}_joined.mp4`);
  ff(['-f', 'concat', '-safe', '0', '-i', list, '-c', 'copy', joined]);
  const foot = dur(joined);
  const need = line ? LEAD + dur(A(line)) + TAIL : foot;
  const len = Math.max(foot, need);
  const capPng = cap ? caption(name, cap[0], cap[1]) : null;
  const out = next();
  const inputs = ['-i', joined, ...(capPng ? ['-i', capPng] : []), ...(line ? ['-i', A(line)] : [])];
  let fc = `[0:v]tpad=stop_mode=clone:stop_duration=${Math.max(0, len - foot + 0.1).toFixed(3)}[v0]`;
  let last = 'v0';
  if (capPng) { fc += `;[${last}][1:v]overlay=x=${BOX.x}:y=${BOX.y + BOX.h + 14}[v1]`; last = 'v1'; }
  fc += ';' + mixVoice(line ? [{ t: LEAD }] : [], capPng ? 2 : 1, len);
  ff([...inputs, '-filter_complex', fc, '-map', `[${last}]`, '-map', '[aout]', ...V_OUT, ...A_OUT, '-t', len.toFixed(3), out]);
  segs.push({ file: out, name });
  console.log(`✓ ${path.basename(out)} ${name} ${len.toFixed(1)}s (footage ${foot.toFixed(1)}s${line ? `, line ${dur(A(line)).toFixed(1)}s` : ''})`);
}

// A rendered card scene (silent mp4) with its narration line.
function cardScene(name, rel, line) {
  const v = path.join(WORK, rel); const len = dur(v); const out = next();
  ff(['-i', v, '-i', A(line), '-filter_complex', `[0:v]scale=1920:1080,setsar=1,fps=30,format=yuv420p[v];` + mixVoice([{ t: LEAD }], 1, len),
    '-map', '[v]', '-map', '[aout]', ...V_OUT, ...A_OUT, '-t', len.toFixed(3), out]);
  segs.push({ file: out, name }); console.log(`✓ ${path.basename(out)} ${name} ${len.toFixed(1)}s`);
}

// Dorien on camera: centred portrait clip, blurred copy behind, optional transparent overlay. Own sound.
function personal(base, label, script, seconds, overlay) {
  const f = find(base);
  const out = next();
  if (!f) {
    const png = html2png(path.join(CARDS, `slate_${base}.png`),
      `<div style="width:1920px;height:1080px;background:${BG};display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center">
        <div style="font-size:30px;letter-spacing:.18em;color:${ACCENT};font-weight:600">${esc(label.toUpperCase())}</div>
        <div style="width:1400px;margin-top:40px;font-size:50px;line-height:1.35;color:${INK};font-style:italic">${esc(script)}</div></div>`, 1920, 1080);
    ff(['-loop', '1', '-t', String(seconds), '-i', png, '-f', 'lavfi', '-t', String(seconds), '-i', 'anullsrc=r=48000:cl=stereo',
      '-filter_complex', '[0:v]scale=1920:1080,format=yuv420p[v]', '-map', '[v]', '-map', '1:a', ...V_OUT, ...A_OUT, '-t', String(seconds), out]);
    segs.push({ file: out, name: base }); console.log(`… ${path.basename(out)} SLATE ${label} ${seconds}s`); return;
  }
  const len = dur(f);
  const ov = overlay && fs.existsSync(path.join(WORK, overlay)) ? path.join(WORK, overlay) : null;
  const v = `[0:v]split[bg0][fg0];[bg0]scale=1920:-2,crop=1920:1080:0:(ih-1080)*0.55,boxblur=28:2,eq=brightness=-0.07:saturation=0.85[bg];` +
    `[fg0]scale=-2:1080:flags=lanczos[fg];[bg][fg]overlay=(W-w)/2:0` + (ov ? `[base];[base][1:v]overlay=0:0:eof_action=pass` : '') + `,setsar=1,fps=30,format=yuv420p[v]`;
  ff(['-i', f, ...(ov ? ['-i', ov] : []), '-filter_complex', `${v};[0:a]aformat=sample_rates=48000:channel_layouts=stereo,loudnorm=I=-16:TP=-1.5[aout]`,
    '-map', '[v]', '-map', '[aout]', ...V_OUT, ...A_OUT, '-t', len.toFixed(3), out]);
  segs.push({ file: out, name: base }); console.log(`✓ ${path.basename(out)} personal ${path.basename(f)} ${len.toFixed(1)}s${ov ? ' + overlay' : ''}`);
}

// ---------------- the edit ----------------
// Times are seconds into each raw take (read from per-second contact sheets).
fs.readdirSync(SEG).forEach((f) => fs.unlinkSync(path.join(SEG, f)));
fs.readdirSync(PCS).forEach((f) => fs.unlinkSync(path.join(PCS, f)));

cardScene('cold', 'intro/cold.mp4', 'n01_cold');
personal('p1_open', 'Your clip: the problem, about 22 s',
  "I'm Dorien. Quantum computers will break RSA and elliptic curves, the crypto in almost every codebase. NIST will deprecate it after 2030 and disallow it after 2035. And most teams can't even tell you where their RSA lives.", 22, 'intro/overlay.mov');

scene('s03_meet', 'n03_meet', [{ take: 'A2_scan_dev', crop: 'dev', a: 0.5, b: 15.5, r: [60, 830, 2100, 981] }],
  ['Maya, security lead at Harbor Pay (an illustrative persona and an invented company).', 'PQ Ready is a Forge app in Jira. Public repositories need no setup; private ones use one read-only token saved by a Jira admin.']);
scene('s04_scan', 'n04_scan', [{ take: 'A2_scan_dev', crop: 'dev', a: 15.5, b: 28, r: [60, 860, 2400, 1040] }],
  ['Real time: the whole scan takes about 9 seconds.', 'Forge queue consumer reads the commit as one archive. harbor-pay is an invented payments monorepo we wrote for this demo.']);
scene('s05_overview', 'n05_overview', [
  { take: 'A_scan', a: 0, b: 22, k: 2, r: [60, 960, 2000, 935] },
  { take: 'A_scan', a: 30, b: 42, k: 2, r: [80, 620, 2180, 1018] },
  { take: 'A_scan', a: 66, b: 78, k: 2, r: [100, 760, 2500, 1140] },
  { take: 'A_scan', a: 164, b: 180, k: 2, r: [250, 570, 2360, 1103] },
  { take: 'A_scan', a: 197, b: 209, k: 2, r: [700, 1000, 1900, 888] },
], ['The score shows its own math. Every finding links to its exact line.', 'Details for infra/nginx/harborpay.conf:11, then Open in Bitbucket lands on line 11.']);
scene('s06_plan', 'n06_plan', [
  { take: 'D_plan', a: 4, b: 20, k: 2, r: [60, 880, 2200, 1028] },
  { take: 'D_plan', a: 46, b: 51, r: [540, 900, 1960, 916] },
  { take: 'D_plan', a: 60, b: 80, k: 4, r: [540, 900, 1960, 916] },
  { take: 'D_plan', a: 80, b: 86, r: [60, 1140, 1640, 766] },
  { take: 'D_plan', a: 90, b: 98, k: 2, r: [60, 1140, 1640, 766] },
  { take: 'D_plan', a: 338, b: 346, k: 2, r: [40, 840, 2200, 1028] },
  { take: 'D_plan', a: 366, b: 374, k: 2, r: [100, 740, 2300, 1075] },
  { take: 'D_plan', a: 118, b: 122, r: [500, 700, 2420, 1131] },
  { take: 'D_plan', a: 128, b: 134, r: [60, 1140, 1640, 766] },
], ['1 epic per wave, 1 issue per change. Re-runs never duplicate.', 'Created as the clicking user in project PAY: 26 issues, then a second run reports 26 unchanged.']);
scene('s07_pr', 'n07_pr', [
  { take: 'B_pr_bitbucket', a: 1, b: 21, k: 2, r: [860, 960, 2000, 935] },
  { take: 'C_prguard', a: 4, b: 18, k: 1.5, r: [60, 620, 2400, 1121] },
  { take: 'C_prguard', a: 30, b: 44, k: 1.5, r: [60, 1040, 2660, 780] },
], ['Without a check, new RSA merges. The guard reads only what the pull request changes.', 'Pull request #1 adds RSA-4096 and RSA-OAEP in keys.ts. The guard is on demand in Jira; a Bitbucket merge check is planned.']);
scene('s08_snippet', 'n08_snippet', [
  { take: 'C_prguard', a: 56, b: 80, k: 3, r: [60, 600, 2400, 1121] },
  { take: 'C_prguard', a: 104, b: 110, r: [60, 900, 2000, 935] },
], ['Paste before you commit. Export the crypto inventory.', 'Snippet checks run in memory and store nothing. CBOM: CycloneDX 1.6, 28 components.']);
scene('s09_rovo', 'n09_rovo', [
  { take: 'E_rovo', a: 2, b: 20, k: 3, r: [1880, 620, 1040, 1000] },
  { take: 'E_rovo', a: 52, b: 64, k: 3, r: [1880, 620, 1040, 1000] },
  { take: 'E_rovo', a: 106, b: 118, k: 3, r: [1880, 620, 1040, 1000] },
  { take: 'E_rovo', a: 156, b: 164, k: 2, r: [1880, 620, 1040, 1000] },
], ['The PQ Ready Rovo agent answers from the same scan.', 'What should we fix first this sprint? Then: explain the ledger TLS one.']);
scene('s10_mcp', 'n10_mcp', [
  { take: 'F_mcp', crop: 'mcp', a: 16, b: 52, k: 8 },
  { take: 'F_mcp', crop: 'mcp', a: 75.5, b: 80.5 },
], ['rovo:mcp: the same 5 tools, for any MCP client.', 'Open-source MCP Inspector calling pq-list-findings (production, HNDL only) through Atlassian sign-in.']);
scene('s10b_real', 'n10b_real', [
  { take: 'G_realrepo', crop: 'real', a: 33, b: 46, r: [60, 870, 2200, 900] },
  { take: 'G_realrepo', crop: 'real', a: 60.5, b: 71, r: [60, 1150, 2400, 595] },
], ['Not a demo path: atlassian/atlassian-connect-express, a public repository we did not write.', 'Scanned live: 69 files, 7 findings, 84/100. Enum-style RS256 (AsymmetricAlgorithm.RS256) was a gap; we added the rule, and our test-repo results did not change.']);
cardScene('s11_built', 'intro/built.mp4', 'n11_built');
cardScene('s12_close', 'intro/close.mp4', 'n12_close');

// ---- join, then a soft self-made pad under the voice ----
const list = path.join(SEG, 'list.txt');
fs.writeFileSync(list, segs.map((s) => `file '${s.file}'`).join('\n'));
const joined = path.join(WORK, 'joined.mp4');
ff(['-f', 'concat', '-safe', '0', '-i', list, '-c', 'copy', joined]);
const T = dur(joined);
// A minor 9 pad: four slow sines with gentle tremolo, very low under the narration.
const pad = [220, 261.63, 329.63, 493.88].map((f, i) => `sin(2*PI*${f}*t)*(0.6+0.4*sin(2*PI*${(0.05 + i * 0.013).toFixed(3)}*t))`).join('+');
ff(['-i', joined, '-f', 'lavfi', '-t', T.toFixed(3), '-i', `aevalsrc='(${pad})/4':s=48000:c=stereo`,
  '-filter_complex', `[1:a]lowpass=f=1400,volume=-30dB,afade=t=in:d=2,afade=t=out:st=${(T - 3).toFixed(3)}:d=3[bed];` +
  `[0:a]asplit=2[voice][key];[bed][key]sidechaincompress=threshold=0.02:ratio=6:attack=40:release=700[ducked];` +
  `[voice][ducked]amix=inputs=2:normalize=0,loudnorm=I=-15:TP=-1.5:LRA=11[aout]`,
  '-map', '0:v', '-map', '[aout]', '-c:v', 'copy', ...A_OUT, '-movflags', '+faststart', OUT]);

let t = 0;
const chapters = segs.map((s) => { const c = `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, '0')} ${s.name}`; t += dur(s.file); return c; });
fs.writeFileSync(path.join(WORK, 'chapters.txt'), chapters.join('\n') + '\n');
console.log(`\n✅ ${OUT} (${dur(OUT).toFixed(1)}s, ${segs.length} segments)\n` + chapters.join('\n'));
