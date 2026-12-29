import { compareRpmVersions, stripRpmEpoch } from '../../utils/rpm-version.js';
import { normalizeVersion } from '../../utils/version.js';
import { rpmFixApplies } from '../../utils/search-helpers.js';

/**
 * Shared helpers for the validate-*.ts accuracy scripts' boundary-value sweep mode.
 *
 * Each validate-*.ts script scrapes a vendor's official advisory page as Ground
 * Truth, then (in sweep mode, i.e. no version argument given) automatically
 * derives boundary versions from every advisory's version range — exactly at
 * the range edges and one patch step past them — queries the local search API
 * for each, and aggregates Precision/Recall/F1 across all of them. This is
 * what actually stresses off-by-one bugs in range comparisons; a single
 * hand-picked version (the old CLI-arg mode) mostly doesn't.
 */

/**
 * Fetch every page of a limit/offset-paginated endpoint. The search API caps
 * `limit` at 500 per request (see the zod schema in vulnerabilities.ts); a
 * single page silently truncates results for heavily-patched packages
 * (kernel, glibc, systemd, ...) that have 500+ applicable CVEs at low
 * versions, which showed up as a massive false-negative count during the
 * RHEL/Oracle Linux sweeps — a bug in this test harness, not the product.
 */
export async function queryAllPages<T>(
  fetchPage: (offset: number) => Promise<T[]>,
  pageSize: number,
  stopEarly?: (allSoFar: T[]) => boolean,
): Promise<T[]> {
  const all: T[] = [];
  let offset = 0;
  for (;;) {
    const page = await fetchPage(offset);
    all.push(...page);
    if (stopEarly && stopEarly(all)) break;
    if (page.length < pageSize) break;
    offset += pageSize;
  }
  return all;
}

/**
 * Shift a "major.minor.patch..." version string's patch component by delta.
 * Returns null if patch would go negative (the caller should just skip that
 * boundary point rather than invent a nonsensical version).
 */
export function bumpPatch(version: string, delta: 1 | -1): string | null {
  const m = version.match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  const patch = parseInt(m[3], 10) + delta;
  if (patch < 0) return null;
  return `${m[1]}.${m[2]}.${patch}`;
}

/**
 * Shift an RPM-style version/release string (e.g. "3.2.5-3.el9_7.2") by ±1 on
 * its trailing digit run, for boundary-testing compareRpmVersions() (see
 * src/utils/rpm-version.ts) rather than the semver-shaped bumpPatch() above.
 * "3.el9" -1 -> "3.el8"; "7.2" +1 -> "7.3". Returns null if there's no
 * trailing digit run, or shifting would go negative.
 */
export function bumpRpmVersion(version: string, delta: 1 | -1): string | null {
  const m = version.match(/^(.*?)(\d+)(\D*)$/);
  if (!m) return null;
  const n = parseInt(m[2], 10) + delta;
  if (n < 0) return null;
  return `${m[1]}${n}${m[3]}`;
}

/**
 * Run `fn` over `items` with at most `concurrency` in flight at once.
 * RHEL/Oracle Linux sweeps can have tens of thousands of boundary points —
 * fully sequential HTTP round-trips to the local API make that impractically
 * slow, so this bounds parallelism instead of firing everything at once
 * (which would just overwhelm the DB connection pool) or running one-by-one.
 */
export async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  async function worker() {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  return results;
}

export interface BoundaryPoint {
  product: string;
  version: string;
  reasons: string[];
}

/**
 * Cap the number of boundary points tested per product. Some packages (e.g.
 * Oracle Linux's kernel-uek family, ~19,700 AdvisoryAffectedProduct rows each)
 * have far more fixed-version entries than most; testing every single one
 * exercises the exact same comparison logic repeatedly while multiplying
 * cost, since searchAdvisoryRpm filters that many rows in JS per request —
 * during the Oracle Linux sweep this alone projected to 20+ hours. Sample
 * evenly across the product's own points instead of dropping its coverage
 * entirely or testing only its earliest/latest entries.
 */
export function capPointsPerProduct(points: Map<string, BoundaryPoint>, maxPerProduct: number): Map<string, BoundaryPoint> {
  const byProduct = new Map<string, BoundaryPoint[]>();
  for (const point of points.values()) {
    const list = byProduct.get(point.product);
    if (list) list.push(point);
    else byProduct.set(point.product, [point]);
  }

  const result = new Map<string, BoundaryPoint>();
  for (const list of byProduct.values()) {
    const step = Math.ceil(list.length / maxPerProduct);
    const sample = step <= 1 ? list : list.filter((_, i) => i % step === 0);
    for (const point of sample) {
      result.set(`${point.product} ${point.version}`, point);
    }
  }
  return result;
}

export interface RpmFixEntry {
  cveId: string;
  versionEnd: string;
  versionStart: string | null;
}

/**
 * Index RPM-vendor advisories (RHEL/Oracle Linux) by product name for O(1)
 * ground-truth lookups. The RHEL/Oracle Linux sweeps have tens of thousands of
 * boundary points; recomputing "which CVEs affect this product" by linearly
 * scanning every advisory on every single point (an O(points × advisories)
 * scan) is CPU-bound and blocks the event loop between awaits, which starves
 * the concurrent HTTP requests of any actual parallelism — building this
 * index once up front turns each lookup into O(1) instead.
 */
export function indexByProduct(
  advisories: { cveId?: string; affectedProducts: { product: string; versionStart?: string; versionEnd?: string }[] }[],
): Map<string, RpmFixEntry[]> {
  const index = new Map<string, RpmFixEntry[]>();
  for (const adv of advisories) {
    if (!adv.cveId) continue;
    for (const p of adv.affectedProducts) {
      if (!p.versionEnd) continue;
      const list = index.get(p.product);
      const entry = { cveId: adv.cveId, versionEnd: p.versionEnd, versionStart: p.versionStart ?? null };
      if (list) list.push(entry);
      else index.set(p.product, [entry]);
    }
  }
  return index;
}

/**
 * CVEs whose indexed RPM range for `product` covers `version`, replicating
 * matchesRpmVersionRange()'s (src/utils/search-helpers.ts) exact semantics:
 * version < versionEnd, AND (no versionStart OR version >= versionStart).
 *
 * The versionStart check matters as much as the versionEnd one: a DNF
 * module-stream entry (e.g. postgresql:18, versionStart="18.0") sets no
 * lower bound in the OVAL feed's own upper-bound-only criterion, but
 * RedHatFetcher/OracleLinuxFetcher derive one from the sibling "Module
 * <name>:<stream> is enabled" criterion (see collectCriteria() in both
 * fetchers) specifically so that querying an older, unrelated stream (e.g.
 * postgresql 13.7) doesn't numerically match a newer stream's fix. Ignoring
 * versionStart here would make ground truth share production's *old*
 * blind spot from before that fix existed -- and once production started
 * correctly excluding those older-stream queries, this function's old
 * unconditional-versionEnd-only check started flagging every one of those
 * correct exclusions as a false negative instead. Confirmed via a live
 * RHEL sweep: CVE-2026-6575's only affected-product entry is
 * postgresql:18 (versionStart="18.0"), yet the unguarded check expected it
 * to also match postgresql@13.7 -- a ground-truth bug, not a search bug.
 */
export function expectedCVEsRpm(product: string, version: string, index: Map<string, RpmFixEntry[]>): Set<string> {
  const result = new Set<string>();
  for (const e of index.get(product) ?? []) {
    // A module stream's fix does not reach a build installed outside any module
    // (rpmFixApplies(), search-helpers.ts): perl-Pod-Escapes 1:1.07-395.el8 is
    // not updated by the perl:5.30 stream's 1:1.07-396.module+el8... .
    if (!rpmFixApplies(e.versionEnd, version)) continue;
    if (compareRpmVersions(version, e.versionEnd) >= 0) continue;
    // versionStart is an epoch-less module-stream floor ("20.0"): compare it without the
    // query's epoch, as matchesRpmVersionRange() does, or nodejs 1:18.x passes nodejs:20's floor.
    if (e.versionStart && compareRpmVersions(stripRpmEpoch(version), e.versionStart) < 0) continue;
    result.add(e.cveId.toUpperCase());
  }
  return result;
}

/**
 * Collapse products that share byte-identical (cveId, versionStart, versionEnd)
 * fix histories into one representative before generating boundary points.
 *
 * RHEL/Oracle Linux kernel packaging ships dozens of sub-packages per kernel
 * variant (kernel-rt, kernel-rt-core, kernel-rt-devel, kernel-64k-*, ...) that
 * are always built and fixed together -- confirmed live that 99 distinct
 * "kernel*" product names exist under RHEL9 alone, together holding 58% of all
 * RHEL AdvisoryAffectedProduct rows, and that sibling sets checked (kernel-rt /
 * kernel-rt-core / kernel-rt-devel / kernel-rt-debug-core / kernel-rt-modules)
 * have identical versionEnd sets. Sweeping every sibling independently
 * multiplies boundary-point count (and the full-pagination HTTP cost per
 * point) by the sibling-group size for zero additional coverage, since
 * searchAdvisoryRpm() looks up strictly by (product, vendor) -- a sibling can
 * only differ in behavior if the product name string itself trips some
 * unrelated bug, not from the RPM version-comparison logic under test here.
 * Keeps the alphabetically-first name per group as the representative.
 */
export function dedupeSiblingProducts(index: Map<string, RpmFixEntry[]>): Map<string, RpmFixEntry[]> {
  const fingerprintOf = (entries: RpmFixEntry[]): string =>
    entries.map(e => `${e.cveId}|${e.versionStart ?? ''}|${e.versionEnd}`).sort().join('\n');

  const groupsByFingerprint = new Map<string, string[]>();
  for (const [product, entries] of index) {
    const fp = fingerprintOf(entries);
    const group = groupsByFingerprint.get(fp);
    if (group) group.push(product);
    else groupsByFingerprint.set(fp, [product]);
  }

  const deduped = new Map<string, RpmFixEntry[]>();
  let collapsed = 0;
  for (const group of groupsByFingerprint.values()) {
    group.sort();
    const representative = group[0];
    deduped.set(representative, index.get(representative)!);
    collapsed += group.length - 1;
  }

  console.log(
    `Deduplicated ${index.size} products to ${deduped.size} ` +
    `(collapsed ${collapsed} sibling packages sharing an identical fix history)`,
  );
  return deduped;
}

export interface GenericFixEntry {
  id: string;              // cveId, falling back to the advisory's own externalId
  introduced: string | null;
  exclusiveEnd: string | null; // versionEnd, falling back to versionFixed
  inclusiveEnd: string | null; // lastAffected — only meaningful when exclusiveEnd is absent
  exact: string[] | null;      // affectedVersions, when the advisory uses an exact list instead of a range
  lastAffected: string | null; // raw lastAffected -- the search endpoint consults it whenever the exclusive end does not encode
  patchAvailable: boolean | null;
}

/**
 * Index generic advisory-table fetchers (Fortinet, PAN, ...) by product name,
 * replicating importAdvisoryData()'s own effective-range precedence exactly:
 * `versionEnd ?? versionFixed` wins as the exclusive upper bound, and
 * `lastAffected` (inclusive) is only consulted when neither is present. Some
 * fetchers (Fortinet, PAN) populate both an inclusive lastAffected AND a
 * supplementary versionFixed for the same product entry — getting this
 * precedence wrong silently produces a "ground truth" that disagrees with
 * what the search endpoint actually does, not a real bug.
 */
export function indexGenericByProduct(
  advisories: {
    cveId?: string;
    externalId: string;
    affectedProducts: {
      product: string;
      versionStart?: string;
      versionEnd?: string;
      versionFixed?: string;
      lastAffected?: string;
      affectedVersions?: string[];
      patchAvailable?: boolean;
    }[];
  }[],
): Map<string, GenericFixEntry[]> {
  const index = new Map<string, GenericFixEntry[]>();
  for (const adv of advisories) {
    const id = adv.cveId ?? adv.externalId;
    for (const p of adv.affectedProducts) {
      const exclusiveEnd = p.versionEnd ?? p.versionFixed ?? null;
      const exact = p.affectedVersions && p.affectedVersions.length > 0 ? p.affectedVersions : null;
      const entry: GenericFixEntry = {
        id,
        introduced: p.versionStart ?? null,
        exclusiveEnd,
        inclusiveEnd: exclusiveEnd ? null : (p.lastAffected ?? null),
        exact,
        lastAffected: p.lastAffected ?? null,
        patchAvailable: p.patchAvailable ?? null,
      };
      // importAdvisoryData() trims product names ("Prisma Browser " in PAN's feed).
      const product = p.product.trim();
      const list = index.get(product);
      if (list) list.push(entry);
      else index.set(product, [entry]);
    }
  }
  return index;
}

/**
 * CVEs whose indexed range (or exact list) for `product` covers `version`,
 * decided by the same rules as searchAdvisory()'s SQL filter
 * (routes/vulnerabilities.ts), applied to the *encoded* bounds:
 *   - an exact-list hit always matches;
 *   - a range only applies when at least one of its bounds encodes -- a bound
 *     that does not encode (an ESXi build id, a date) is null in the Int
 *     columns, and a row whose bounds are all null is never range-matched;
 *   - a missing or unencodable lower bound is open, and so is the upper one
 *     unless lastAffected encodes;
 *   - patchAvailable false with no encodable bound and no exact list matches
 *     every version (UNFIXED_NO_RANGE_WHERE).
 * Reasoning on the raw strings instead (an unencodable bound treated as
 * "absent" rather than "null") made the sweep expect matches the endpoint
 * correctly does not return (Broadcom's ESXi build-id rows).
 *
 * `encode` must be the encoding the endpoint compares that source's rows with
 * -- normalizeVersion() for most, panVersionToInt() for PAN (see
 * src/utils/advisory-version.ts). `aliasesOf` must be the product-name
 * expansion the endpoint applies (expandProductAliases()), or rows filed
 * under another spelling of the same product ("vCenter Server" for a
 * "VMware vCenter" query) look like false positives.
 */
export function expectedIdsGeneric(
  product: string,
  version: string,
  index: Map<string, GenericFixEntry[]>,
  encode: (v: string) => bigint | null = normalizeVersion,
  aliasesOf: (product: string) => string[] = p => [p],
): Set<string> {
  const result = new Set<string>();
  const versionInt = encode(version);
  const entries = [...new Set(aliasesOf(product))].flatMap(name => index.get(name) ?? []);

  for (const e of entries) {
    if (e.exact && e.exact.includes(version)) {
      result.add(e.id.toUpperCase());
      continue;
    }
    const iv = e.introduced ? encode(e.introduced) : null;
    const ev = e.exclusiveEnd ? encode(e.exclusiveEnd) : null;
    const lv = e.lastAffected ? encode(e.lastAffected) : null;

    if (iv === null && ev === null && lv === null) {
      if (e.patchAvailable === false && !e.exact) result.add(e.id.toUpperCase());
      continue;
    }
    if (versionInt === null) continue;
    if (iv !== null && versionInt < iv) continue;
    if (ev !== null ? versionInt >= ev : (lv !== null && versionInt > lv)) continue;
    result.add(e.id.toUpperCase());
  }
  return result;
}

/**
 * Derive boundary points (range edges ±1 patch, or each exact-list entry) from
 * a generic advisory index. `below` lists the versions just under an exclusive
 * bound to probe (expected affected): one patch lower by default, PAN's
 * hotfix-aware neighbours for PAN (panVersionsBelow()).
 */
export function collectGenericBoundaryPoints(
  index: Map<string, GenericFixEntry[]>,
  below: (exclusiveEnd: string) => string[] = v => {
    const b = bumpPatch(v, -1);
    return b ? [b] : [];
  },
): Map<string, BoundaryPoint> {
  const points = new Map<string, BoundaryPoint>();
  const add = (product: string, version: string, reason: string) => {
    const key = `${product} ${version}`;
    const existing = points.get(key);
    if (existing) {
      existing.reasons.push(reason);
      return;
    }
    points.set(key, { product, version, reasons: [reason] });
  };

  for (const [product, entries] of index) {
    for (const e of entries) {
      if (e.exact) {
        for (const v of e.exact) add(product, v, `${e.id}: exact-list entry (expect affected)`);
        continue;
      }
      if (e.introduced) add(product, e.introduced, `${e.id}: introduced (expect affected)`);
      if (e.exclusiveEnd) {
        add(product, e.exclusiveEnd, `${e.id}: fixed exact (expect NOT affected)`);
        for (const before of below(e.exclusiveEnd)) add(product, before, `${e.id}: fixed-1 (expect affected)`);
      } else if (e.inclusiveEnd) {
        add(product, e.inclusiveEnd, `${e.id}: lastAffected exact (expect affected)`);
        const after = bumpPatch(e.inclusiveEnd, 1);
        if (after) add(product, after, `${e.id}: lastAffected+1 (expect NOT affected)`);
      }
    }
  }

  return points;
}

/**
 * Restrict actual results to IDs ground truth has some opinion about at all.
 * Kept as a defensive safety net against data-freshness skew between a
 * one-off ground-truth fetch and the DB's last scheduled import (e.g.
 * Fortinet before it gained full-archive scraping, or any fetcher revising
 * an already-published advisory between imports) — without this, an entry
 * ground truth simply doesn't know about would be miscounted as a false
 * positive even though the DB entry is entirely correct. This just makes
 * them "unknown" (neither penalized nor credited) instead.
 */
export function restrictToKnownIds(actual: Set<string>, knownIds: Set<string>): Set<string> {
  return new Set([...actual].filter(id => knownIds.has(id)));
}

/** Split actual results against an expected set into true/false positive/negative CVE-ID lists. */
export function diffSets(expected: Set<string>, actual: Set<string>): { tp: string[]; fp: string[]; fn: string[] } {
  const tp: string[] = [];
  const fp: string[] = [];
  for (const c of actual) (expected.has(c) ? tp : fp).push(c);
  const fn = [...expected].filter(c => !actual.has(c));
  return { tp, fp, fn };
}

/**
 * Restrict API search results to CVEs actually surfaced by the vendor's own
 * AdvisoryFetcher (`sources` includes targetSource), rather than the raw
 * multi-source endpoint result. Without this, precision numbers get polluted
 * by unrelated products that happen to share the same name in another source
 * (e.g. RHEL/Oracle Linux package their own "nginx" RPM with an entirely
 * different, RPM-EVR version namespace that numerically collides with
 * upstream nginx.org semver at low version numbers) — that's a real,
 * separately-documented cross-source ambiguity, not a bug in this fetcher.
 */
export function filterBySource<T extends { externalId: string; sources: string[] }>(
  allResults: T[],
  targetSource: string,
): Set<string> {
  return new Set(
    allResults
      .filter(r => r.sources.includes(targetSource))
      .map(r => r.externalId.toUpperCase()),
  );
}

export interface SweepEntry {
  version: string;
  reasons: string[]; // e.g. "CVE-2024-1: fixed-1 (expect affected)"
  tp: number;
  fp: number;
  fn: number;
  fpDetail: string[]; // "CVE-..." over-detected at this version
  fnDetail: string[]; // "CVE-..." missed at this version
  /** Why the version was not measured. It counts neither as passed nor as failed. */
  skipped?: string;
}

/** The entry of a version the API gave no complete answer for. */
export function skippedEntry(version: string, reasons: string[], why: string): SweepEntry {
  return { version, reasons, tp: 0, fp: 0, fn: 0, fpDetail: [], fnDetail: [], skipped: why };
}

export interface SweepAggregate {
  totalVersions: number; // measured ones only
  skippedCount: number;
  totalTP: number;
  totalFP: number;
  totalFN: number;
  precision: number;
  recall: number;
  f1: number;
  passCount: number;
  failCount: number;
}

export function aggregateSweep(all: SweepEntry[]): SweepAggregate {
  const entries = all.filter(e => e.skipped === undefined);
  let totalTP = 0, totalFP = 0, totalFN = 0, passCount = 0;
  for (const e of entries) {
    totalTP += e.tp;
    totalFP += e.fp;
    totalFN += e.fn;
    if (e.fp === 0 && e.fn === 0) passCount++;
  }
  const precision = totalTP + totalFP > 0 ? totalTP / (totalTP + totalFP) : 1;
  const recall    = totalTP + totalFN > 0 ? totalTP / (totalTP + totalFN) : 1;
  const f1        = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    totalVersions: entries.length,
    skippedCount: all.length - entries.length,
    totalTP,
    totalFP,
    totalFN,
    precision,
    recall,
    f1,
    passCount,
    failCount: entries.length - passCount,
  };
}

export function printSweepReport(
  productName: string,
  entries: SweepEntry[],
  agg: SweepAggregate,
  boundaryDescription = "derived from every advisory's range edges ±1 patch",
): void {
  const pct = (n: number) => `${(n * 100).toFixed(2)}%`;

  console.log('');
  console.log('====================================================');
  console.log(`  ${productName.toUpperCase()} BOUNDARY-VALUE ACCURACY SWEEP`);
  console.log('====================================================');
  console.log('');
  console.log(`Boundary versions tested: ${agg.totalVersions} (${boundaryDescription})`);
  console.log(`Per-version PASS (no FP/FN): ${agg.passCount}/${agg.totalVersions}`);
  if (agg.skippedCount > 0) {
    // The figures below say nothing about these, so the run is not a complete one.
    process.exitCode = 1;
    console.log(`NOT MEASURED (request failed): ${agg.skippedCount} of ${entries.length}`);
    for (const e of entries.filter(e => e.skipped !== undefined).slice(0, 10)) console.log(`  ${e.version}: ${e.skipped}`);
  }
  console.log('');
  console.log(`  True  Positives (TP): ${agg.totalTP}`);
  console.log(`  False Positives (FP): ${agg.totalFP}`);
  console.log(`  False Negatives (FN): ${agg.totalFN}`);
  console.log('');
  console.log(`  Precision : ${pct(agg.precision)}  (TP / (TP+FP))`);
  console.log(`  Recall    : ${pct(agg.recall)}  (TP / (TP+FN))`);
  console.log(`  F1 Score  : ${pct(agg.f1)}`);

  const failures = entries.filter(e => e.fp > 0 || e.fn > 0);
  if (failures.length > 0) {
    console.log('');
    console.log('----------------------------------------------------');
    console.log(`FAILED BOUNDARY CASES (${failures.length}):`);
    for (const e of failures) {
      console.log(`  [FAIL] version=${e.version}`);
      for (const r of e.reasons) console.log(`         ${r}`);
      for (const c of e.fpDetail) console.log(`         over-detected: ${c}`);
      for (const c of e.fnDetail) console.log(`         missed:        ${c}`);
    }
  } else {
    console.log('');
    console.log(agg.skippedCount > 0 || agg.totalVersions === 0
      ? `No failure among the ${agg.totalVersions} measured, but the sweep is INCOMPLETE.`
      : 'All boundary cases PASSED.');
  }

  console.log('====================================================');
  console.log('');
}
