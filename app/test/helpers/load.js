import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');

/** Load a fixture directory as scanner input, with paths relative to that directory. */
export function loadRepo(name = 'repo') {
  const root = join(FIXTURES, name);
  const files = [];
  (function walk(d) {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else files.push({ path: relative(root, p), content: readFileSync(p, 'utf8') });
    }
  })(root);
  return files;
}

export function byKey(findings) {
  return new Map(findings.map((f) => [`${f.path}:${f.line}:${f.ruleId}`, f]));
}
