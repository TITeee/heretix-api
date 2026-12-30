/**
 * RPM version comparison algorithm.
 * Implements the same logic as rpm's C rpmvercmp():
 *   1. Split into segments of digits or letters (skip non-alnum separators)
 *   2. Digit segments compare numerically (strip leading zeros)
 *   3. Letter segments compare lexicographically
 *   4. Digit segment > letter segment (type mismatch)
 *   5. Longer string wins when one is exhausted
 *   6. "~" sorts before everything, the end of the string included, so a pre-release is older
 *      than its release ("11.0.0~rc.3" < "11.0.0")
 *   7. "^" sorts after the end of the string and before anything else ("1.0" < "1.0^git1" < "1.0.1")
 */
export function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;

  let i = 0;
  let j = 0;

  while (i < a.length || j < b.length) {
    // Skip separators
    while (i < a.length && !isAlnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < b.length && !isAlnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;

    if (a[i] === '~' || b[j] === '~') {
      if (a[i] !== '~') return 1;
      if (b[j] !== '~') return -1;
      i++;
      j++;
      continue;
    }
    if (a[i] === '^' || b[j] === '^') {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== '^') return 1;
      if (b[j] !== '^') return -1;
      i++;
      j++;
      continue;
    }

    if (i >= a.length || j >= b.length) break;

    const aIsDigit = isDigit(a[i]);

    // Collect segment of same type from a
    const segStartA = i;
    if (aIsDigit) {
      while (i < a.length && isDigit(a[i])) i++;
    } else {
      while (i < a.length && isAlpha(a[i])) i++;
    }
    const segA = a.slice(segStartA, i);

    // Collect segment of same type from b
    const segStartB = j;
    if (isDigit(b[segStartB])) {
      while (j < b.length && isDigit(b[j])) j++;
    } else {
      while (j < b.length && isAlpha(b[j])) j++;
    }
    const segB = b.slice(segStartB, j);

    // Type mismatch: digit > alpha
    if (aIsDigit && !isDigit(b[segStartB])) return 1;
    if (!aIsDigit && isDigit(b[segStartB])) return -1;

    if (aIsDigit) {
      // Numeric comparison: strip leading zeros then compare by length, then lexicographic
      const na = segA.replace(/^0+/, '') || '0';
      const nb = segB.replace(/^0+/, '') || '0';
      if (na.length !== nb.length) return na.length > nb.length ? 1 : -1;
      if (na > nb) return 1;
      if (na < nb) return -1;
    } else {
      if (segA > segB) return 1;
      if (segA < segB) return -1;
    }
  }

  // One or both exhausted
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

/**
 * Full RPM version comparison including epoch and release.
 * Format: [epoch:]version[-release]
 * Epoch defaults to 0. Compare epoch → version → release in order.
 */
export function compareRpmVersions(a: string, b: string): number {
  const pa = parseEvr(a);
  const pb = parseEvr(b);

  // Epoch comparison (numeric)
  if (pa.epoch !== pb.epoch) return pa.epoch > pb.epoch ? 1 : -1;

  const vCmp = rpmvercmp(pa.version, pb.version);
  if (vCmp !== 0) return vCmp;

  return rpmvercmp(pa.release, pb.release);
}

/**
 * The minor-release stream a RHEL-family build carries in its release, as
 * "el9_6" for "5.14.0-570.140.1.el9_6" (also "el8_10", "el10_0"); null for a
 * build with no minor tag -- a GA build ("-13.el9") or a module build
 * ("-1.module+el9.2.0+123+abc"), which says nothing about the stream.
 */
export function rpmReleaseStream(evr: string): string | null {
  return parseEvr(evr).release.match(/(?:^|\.)(el\d+_\d+)(?![0-9])/)?.[1] ?? null;
}

/**
 * An EVR with its epoch ("N:") removed, or the string as-is when it has
 * none. For comparing an installed build against a bare, epoch-less module
 * stream floor ("16.0", "8.1", ... -- AdvisoryAffectedProduct.versionStart
 * for a modular package, extracted from OVAL's "Module <name>:<stream> is
 * enabled" sibling criterion, which never carries an epoch of its own):
 * compareRpmVersions() treats a missing epoch as 0, so comparing an
 * epoch-bearing full EVR directly against that bare floor lets the epoch
 * alone decide the comparison regardless of the actual stream numbers
 * (confirmed live: an installed nodejs:16 build, epoch 1, numerically
 * "passes" the nodejs:18 stream's floor "18.0", epoch 0, only because
 * epoch 1 > epoch 0 -- the stream digits are never reached).
 */
export function stripRpmEpoch(evr: string): string {
  const i = evr.indexOf(':');
  return i === -1 ? evr : evr.slice(i + 1);
}

function parseEvr(s: string): { epoch: number; version: string; release: string } {
  let epoch = 0;
  let rest = s;

  const colonIdx = rest.indexOf(':');
  if (colonIdx !== -1) {
    epoch = parseInt(rest.slice(0, colonIdx), 10) || 0;
    rest = rest.slice(colonIdx + 1);
  }

  const dashIdx = rest.lastIndexOf('-');
  if (dashIdx !== -1) {
    return { epoch, version: rest.slice(0, dashIdx), release: rest.slice(dashIdx + 1) };
  }

  return { epoch, version: rest, release: '' };
}

function isDigit(c: string): boolean {
  return c >= '0' && c <= '9';
}

function isAlpha(c: string): boolean {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

function isAlnum(c: string): boolean {
  return isDigit(c) || isAlpha(c);
}
