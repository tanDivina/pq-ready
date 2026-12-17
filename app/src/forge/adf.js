// Small Markdown to Atlassian Document Format converter for PlanItem descriptions.
// Supports what buildMigrationPlan emits: paragraphs, hard breaks (two trailing spaces), `- ` bullet
// lists, **bold**, `code`, bare https URLs, [text](url) links, # headings and ``` fenced code.

const INLINE = /(\*\*([^*]+)\*\*)|(`([^`]+)`)|(\[([^\]]+)\]\((https?:\/\/[^)\s]+)\))|(https?:\/\/[^\s,)]+)/g;

export function inline(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > last) out.push({ type: 'text', text: text.slice(last, m.index) });
    if (m[1]) out.push({ type: 'text', text: m[2], marks: [{ type: 'strong' }] });
    else if (m[3]) out.push({ type: 'text', text: m[4], marks: [{ type: 'code' }] });
    else if (m[5]) out.push({ type: 'text', text: m[6], marks: [{ type: 'link', attrs: { href: m[7] } }] });
    else if (m[8]) out.push({ type: 'text', text: m[8], marks: [{ type: 'link', attrs: { href: m[8] } }] });
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ type: 'text', text: text.slice(last) });
  return out.filter((n) => n.text);
}

function paragraph(lines) {
  const content = [];
  lines.forEach((l, i) => {
    const hard = / {2,}$/.test(l);
    content.push(...inline(l.replace(/\s+$/, '')));
    if (i < lines.length - 1) content.push(hard ? { type: 'hardBreak' } : { type: 'text', text: ' ' });
  });
  return { type: 'paragraph', content };
}

export function markdownToAdf(md) {
  const lines = String(md || '').replace(/\r\n/g, '\n').split('\n');
  const content = [];
  let para = [];
  let list = null;
  const flushPara = () => { if (para.length) content.push(paragraph(para)); para = []; };
  const flushList = () => { if (list) content.push(list); list = null; };
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/^```/.test(l)) {
      flushPara(); flushList();
      const lang = l.slice(3).trim();
      const body = [];
      for (i++; i < lines.length && !/^```/.test(lines[i]); i++) body.push(lines[i]);
      content.push({ type: 'codeBlock', attrs: lang ? { language: lang } : {}, content: body.length ? [{ type: 'text', text: body.join('\n') }] : [] });
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(l);
    if (h) { flushPara(); flushList(); content.push({ type: 'heading', attrs: { level: h[1].length }, content: inline(h[2]) }); continue; }
    const li = /^\s*[-*]\s+(.*)$/.exec(l);
    if (li) {
      flushPara();
      if (!list) list = { type: 'bulletList', content: [] };
      list.content.push({ type: 'listItem', content: [{ type: 'paragraph', content: inline(li[1]) }] });
      continue;
    }
    if (!l.trim()) { flushPara(); flushList(); continue; }
    flushList();
    para.push(l);
  }
  flushPara(); flushList();
  return { type: 'doc', version: 1, content: content.length ? content : [{ type: 'paragraph', content: [] }] };
}
