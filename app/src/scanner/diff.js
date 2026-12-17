// Compare two scans (base branch vs PR head). Matching ignores line numbers, so moving code
// does not show up as "new crypto". Fingerprint = ruleId + path + algorithm + normalized snippet,
// counted as a multiset so a second copy of the same line is still reported as added.
// A second pass pairs what is left by the same fingerprint without the path, so a file rename or
// move (same crypto line, new path) is neither "added" nor "removed" and cannot block a refactor.

export function fingerprint(f, { ignorePath = false } = {}) {
  const snip = String(f.snippet || '').replace(/\s+/g, ' ').trim().toLowerCase();
  return `${f.ruleId}|${ignorePath ? '' : f.path}|${f.algorithm}|${snip}`;
}

/** Drop pairs (one added, one removed) that share a path-free fingerprint: renamed or moved files. */
function dropMoves(added, removed) {
  const pool = new Map();
  for (const f of removed) {
    const k = fingerprint(f, { ignorePath: true });
    if (!pool.has(k)) pool.set(k, []);
    pool.get(k).push(f);
  }
  const moved = new Set();
  const keptAdded = [];
  for (const f of added) {
    const list = pool.get(fingerprint(f, { ignorePath: true }));
    if (list && list.length) moved.add(list.shift());
    else keptAdded.push(f);
  }
  return { added: keptAdded, removed: removed.filter((f) => !moved.has(f)) };
}

/**
 * @param {any[]} baseFindings
 * @param {any[]} headFindings
 * @returns {{added: any[], removed: any[]}}
 */
export function diffFindings(baseFindings = [], headFindings = []) {
  const baseCount = new Map();
  for (const f of baseFindings) baseCount.set(fingerprint(f), (baseCount.get(fingerprint(f)) || 0) + 1);
  const added = [];
  const headCount = new Map();
  for (const f of headFindings) {
    const k = fingerprint(f);
    headCount.set(k, (headCount.get(k) || 0) + 1);
    const left = baseCount.get(k) || 0;
    if (left > 0) baseCount.set(k, left - 1);
    else added.push(f);
  }
  const removed = [];
  for (const f of baseFindings) {
    const k = fingerprint(f);
    const left = headCount.get(k) || 0;
    if (left > 0) headCount.set(k, left - 1);
    else removed.push(f);
  }
  return dropMoves(added, removed);
}
