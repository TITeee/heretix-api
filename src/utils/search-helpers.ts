/**
 * Pure search-time decision logic extracted from src/api/routes/vulnerabilities.ts
 * for unit testability. No DB dependency.
 */
import { compareDpkgVersions } from './dpkg-version.js';
import { compareRpmVersions, rpmReleaseStream, stripRpmEpoch } from './rpm-version.js';
import { compareGoVersions } from './go-version.js';
import { normalizeVersion } from './version.js';
import type { FixStatus } from './fix-status.js';

export type VulnerabilityResult = {
  id: string;               // Vulnerability master ID
  externalId: string;       // cveId or osvId
  source: string;           // backward compat: primary source ("nvd" | "osv" | "advisory" etc.)
  sources: string[];        // list of sources that matched (["nvd", "osv"] etc.)
  severity: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  summary: string | null;
  publishedAt: Date | null;
  approximateMatch: boolean;
  isKev: boolean;
  epssScore: number | null;
  epssPercentile: number | null;
  /** The day CISA added the CVE to its KEV catalog; null when it is not listed. */
  kevDateAdded: Date | null;
  /**
   * CISA's own answers for the CVE (Vulnrichment SSVC), verbatim: whether an
   * attack can be automated ("yes" / "no") and what it gives the attacker
   * ("partial" / "total"). null when CISA has not assessed the CVE. With isKev
   * they are what CISA's BOD 26-04 timelines need from the CVE side; whether the
   * asset is exposed, and so the timeline itself, is the client's to say.
   */
  ssvcAutomatable: string | null;
  ssvcTechnicalImpact: string | null;
  fixedVersion: string | null;
  /**
   * The distribution's own rating of this CVE for the matched package, when
   * the match came from a distro record that carries one -- today Ubuntu's
   * priority ("negligible" / "low" / "medium" / "high" / "critical"), verbatim.
   *
   * Deliberately separate from `severity`: severity is the CVE-wide rating
   * (NVD first), the same for every ecosystem, while a distro can judge the
   * same CVE differently for its own build -- NVD HIGH, Ubuntu "negligible"
   * -- which is exactly the signal a triage of that distro's packages needs.
   * null for every other match.
   */
  distroPriority: string | null;
  /**
   * Why the matched package has no fix, normalized across sources
   * (utils/fix-status.ts): affected / deferred / will_not_fix /
   * out_of_support / under_investigation. `affected` (with a null
   * fixStatusDetail) when the source tracks the package as unfixed but gives
   * no reason; null when the matching source does not track fix status at
   * all. The set may grow; treat an unknown value like `affected`.
   *
   * Can sit next to a fixedVersion: Red Hat's OVAL and VEX feeds sometimes
   * disagree about the same CVE and package, and dedup() keeps both.
   *
   * A different axis from distroPriority: "how much does this matter to the
   * distro" vs "will a fix come" -- Red Hat can rate a CVE moderate and still
   * not fix it, or defer it.
   */
  fixStatus: FixStatus | null;
  /** The source's own wording behind fixStatus, verbatim (e.g. "Will not fix"). */
  fixStatusDetail: string | null;
  /**
   * Every identifier this finding is reachable by, including externalId itself.
   *
   * externalId is not stable: it is the master's *preferred* id, recomputed on
   * every query as cveId ?? osvId ?? advisoryId. A vendor advisory or OSV record
   * assigned a CVE after it was first published keeps its own original id on its
   * source row but starts being reported here under the CVE, so a consumer keying
   * findings on externalId alone sees the old id vanish and an unrelated new one
   * appear. Carrying the source row's own id alongside lets it recognise the two
   * as one finding.
   */
  aliases: string[];
  /**
   * The Windows optional features (DISM names) any one of which the finding
   * needs on the server: set when the vendor files it under an optional
   * server role ("Role: DNS Server" → ["DNS-Server-Full-Role"]; see
   * config/windows-role-features.ts). A server with none of them installed
   * does not have the vulnerable code, although it is reported, since the
   * vendor lists the CVE under the OS product. Absent otherwise.
   */
  requiresFeatures?: string[];
  /**
   * The part of the product the vendor says the finding is in, verbatim --
   * MSRC's tag for Windows Server ("Role: DNS Server", "Windows Kernel").
   * Absent when the source gives none.
   */
  component?: string;
};

/** Collect the distinct, non-null identifiers a finding can be recognised by. */
export function buildAliases(
  master: { cveId?: string | null; osvId?: string | null; advisoryId?: string | null },
  sourceOwnId?: string | null,
): string[] {
  return [...new Set([master.cveId, master.osvId, master.advisoryId, sourceOwnId].filter((v): v is string => !!v))];
}

/**
 * How far a source's fixed version is trusted, lowest first: the vendor's or distribution's
 * own advisory, OSV (the package ecosystem's), the CNA's CVE record, then NVD's reading of it.
 */
function fixSourceRank(source: string): number {
  if (source === 'nvd') return 3;
  if (source === 'cna') return 2;
  if (source === 'osv') return 1;
  return 0;
}

/**
 * fixSourceRank() for AlmaLinux and Rocky Linux: the distribution's own records, which come from
 * OSV, before Red Hat's borrowed rows. Its own fix is the build its repositories offer; Red Hat's
 * carries Red Hat's build number, which they never will.
 */
export function borrowedFixSourceRank(source: string): number {
  return source === 'osv' ? -1 : fixSourceRank(source);
}

/** How many leading numbers two versions share ("9.4.5" and "9.4.6": 2). */
function sharedLeadingNumbers(a: string, b: string): number {
  const nums = (v: string) => v.match(/^\d+(?:\.\d+)*/)?.[0].split('.') ?? [];
  const x = nums(a), y = nums(b);
  let n = 0;
  while (n < x.length && n < y.length && x[n] === y[n]) n++;
  return n;
}

/**
 * The fixed version to report when several sources or rows name one for the same finding:
 * the most trusted source; then the fix on the installed version's own release line (9.4.6
 * for 9.4.5, not 10.0.2); then the nearest, lowest one; then the first. Two fixes from the
 * same source are ordered the source's way when `sourceOrders` has one: VMware's
 * "ESXi70U2e-19290878" and "ESXi70U3c-19193900" are no dotted numbers to `order`.
 */
function pickFix(
  candidates: Array<{ fix: string; source: string }>,
  installed: string | undefined,
  order: VersionOrder | undefined,
  sourceOrders: ReadonlyMap<string, VersionOrder> | undefined,
  sourceRank: (source: string) => number,
): string {
  let best = candidates[0];
  for (const c of candidates.slice(1)) {
    const rank = sourceRank(c.source) - sourceRank(best.source);
    if (rank !== 0) { if (rank < 0) best = c; continue; }
    if (installed) {
      const line = sharedLeadingNumbers(c.fix, installed) - sharedLeadingNumbers(best.fix, installed);
      if (line !== 0) { if (line > 0) best = c; continue; }
    }
    const by = (c.source === best.source && sourceOrders?.get(c.source)) || order;
    if (by && (by(c.fix, best.fix) ?? 0) < 0) best = c;
  }
  return best.fix;
}

/**
 * Deduplicate by master ID, merging sources and aliases. When more than one result names a
 * fixed version, pickFix() chooses it from all of them; `installed`, `order` and
 * `sourceOrders` let it prefer the installed version's release line and the nearest fix, and
 * `sourceRank` says which source is trusted first.
 */
export function dedup(
  items: VulnerabilityResult[],
  installed?: string,
  order?: VersionOrder,
  sourceOrders?: ReadonlyMap<string, VersionOrder>,
  sourceRank: (source: string) => number = fixSourceRank,
): VulnerabilityResult[] {
  const seen = new Map<string, VulnerabilityResult>();
  const fixes = new Map<string, Array<{ fix: string; source: string }>>();
  for (const item of items) {
    if (item.fixedVersion) {
      const list = fixes.get(item.id) ?? [];
      // sources[0] is the source this result came from; `source` is the master's kind ("nvd"
      // for anything with a CVE id).
      list.push({ fix: item.fixedVersion, source: item.sources[0] ?? item.source });
      fixes.set(item.id, list);
    }
    const existing = seen.get(item.id);
    if (existing) {
      for (const s of item.sources) {
        if (!existing.sources.includes(s)) existing.sources.push(s);
      }
      // Union rather than first-wins: each source contributes the id it knows this
      // finding by, and dropping the losers' would discard exactly the mapping a
      // consumer needs to follow a finding across a rename.
      for (const a of item.aliases) {
        if (!existing.aliases.includes(a)) existing.aliases.push(a);
      }
      if (!existing.distroPriority && item.distroPriority) {
        existing.distroPriority = item.distroPriority;
      }
      if (!existing.requiresFeatures && item.requiresFeatures) {
        existing.requiresFeatures = item.requiresFeatures;
      }
      if (!existing.component && item.component) {
        existing.component = item.component;
      }
      if (!existing.fixStatus && item.fixStatus) {
        existing.fixStatus = item.fixStatus;
        existing.fixStatusDetail = item.fixStatusDetail;
      }
    } else {
      seen.set(item.id, { ...item, sources: [...item.sources], aliases: [...item.aliases] });
    }
  }
  for (const [id, list] of fixes) {
    seen.get(id)!.fixedVersion = pickFix(list, installed, order, sourceOrders, sourceRank);
  }
  return [...seen.values()];
}

/**
 * Keep only results whose severity is in `severities`. Exact, case-sensitive
 * match against the value the API itself returns (CRITICAL/HIGH/MEDIUM/LOW,
 * plus NONE and INFORMATIONAL -- see utils/severity.ts) -- round-tripping a
 * value straight from a prior response is always guaranteed to work, the
 * same contract `ecosystem` already has (docs/api.md: "case-sensitive"). A result
 * with no severity at all never matches, since there's nothing to compare.
 *
 * Was accepted by the query schema and documented since the first release
 * but never actually wired up: reaching this function is the fix.
 */
export function filterBySeverity(
  items: VulnerabilityResult[],
  severities: string[] | undefined,
): VulnerabilityResult[] {
  if (!severities || severities.length === 0) return items;
  const wanted = new Set(severities);
  return items.filter(item => item.severity !== null && wanted.has(item.severity));
}

// ─── Batch response size budget ───────────────────────────────
//
// Fastify serializes a response with JSON.stringify, which throws
// `RangeError: Invalid string length` once the result exceeds V8's maximum
// string length (536,870,888 chars). That is a hard engine limit, not memory
// pressure, so no amount of configuration avoids it.
//
// The batch endpoint reached it on real data: 1,000 packages x 500 results
// came to 718MB, 134% of the limit, crashing at roughly 750 packages. The
// existing caps multiply past what can be serialized -- 1,000 packages
// (batchSearchSchema) x 500 results per package -- so this is a design
// arithmetic problem, not a pathological input.
//
// `summary` is what makes it big: measured at 1,062 bytes per result against
// 374 for every other field combined (74.9% of the payload); the KEV date and
// SSVC fields added since are up to 100 more. Capping just
// that field keeps the response shape byte-for-byte compatible, which matters
// because heretix-cli is distributed as a prebuilt binary -- a shape change
// would break every deployed copy until its users upgrade.
const RESPONSE_BUDGET_CHARS = 400_000_000; // ~75% of the V8 limit
const NON_SUMMARY_CHARS_PER_RESULT = 500;  // 374 + 100, rounded up
const LONGEST_SUMMARY_CHARS = 4_000;       // longest in the DB is 3,998

/**
 * The longest `summary` each result may carry for a response of `totalResults`
 * to stay inside the budget, or null when the batch is small enough that no
 * result needs shortening at all.
 *
 * Derived from the batch size rather than fixed, so an ordinary scan is
 * untouched and only a batch large enough to be at risk pays anything: at
 * 500,000 results (the 1,000 x 500 worst case) this allows 300 chars, while
 * at 50,000 it allows 7,500 -- more than any summary in the database.
 */
export function summaryBudgetChars(totalResults: number): number | null {
  if (totalResults <= 0) return null;
  const allowed = Math.floor(RESPONSE_BUDGET_CHARS / totalResults) - NON_SUMMARY_CHARS_PER_RESULT;
  if (allowed >= LONGEST_SUMMARY_CHARS) return null;
  return Math.max(allowed, 0);
}

/**
 * Shorten `summary` on the results that exceed `maxChars`, returning how many
 * were changed.
 *
 * Copies before writing: these objects can come straight out of
 * searchResultCache, and mutating them would poison the cache so that later,
 * smaller requests got the shortened text too.
 */
export function truncateSummaries(
  results: Array<{ vulnerabilities: VulnerabilityResult[] }>,
  maxChars: number,
): number {
  let truncated = 0;
  for (const result of results) {
    result.vulnerabilities = result.vulnerabilities.map(v => {
      if (v.summary === null || v.summary.length <= maxChars) return v;
      truncated++;
      return { ...v, summary: v.summary.slice(0, maxChars) };
    });
  }
  return truncated;
}

// How many results the batch endpoint returns per package, and in all.
//
// A package used to be cut at a flat 500 with nothing in the response to say
// so. That was enough for library packages, but an OS keyed by its build
// number is not: a Windows Server a few months behind on updates matches
// thousands of CVEs, and the ones dropped could be the critical ones, since
// clients sort after the cut.
//
// The per-package cap was 5,000, which an outdated kernel still exceeds: a
// RHEL 9.0 GA kernel-core matches about 9,100, an old Ubuntu 22.04 linux about
// 8,700, and every binary rpm built from the kernel matches the same set.
// 20,000 leaves twice that headroom; the total below is what actually bounds
// the response.
//
// The total keeps the batch inside what summaryBudgetChars() can still
// serialize: 500,000 results is the old worst case (1,000 x 500), which fits
// with summaries shortened to 300 chars. A package is never cut below the old
// 500, since 1,000 packages x 500 is within the total.
export const BATCH_RESULTS_PER_PACKAGE = 20_000;
export const BATCH_RESULTS_TOTAL = 500_000;
const BATCH_RESULTS_FLOOR = 500;

/**
 * The per-package cap for a batch whose packages matched `counts` results:
 * BATCH_RESULTS_PER_PACKAGE, lowered just enough that the capped counts add
 * up to no more than BATCH_RESULTS_TOTAL. Lowering it cuts only the largest
 * packages; the ones below the cap keep everything.
 */
export function batchResultCap(counts: number[]): number {
  const total = (cap: number) => counts.reduce((n, c) => n + Math.min(c, cap), 0);
  if (total(BATCH_RESULTS_PER_PACKAGE) <= BATCH_RESULTS_TOTAL) return BATCH_RESULTS_PER_PACKAGE;
  let lo = BATCH_RESULTS_FLOOR;
  let hi = BATCH_RESULTS_PER_PACKAGE;
  // The largest cap whose total fits; total() only grows with the cap.
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (total(mid) <= BATCH_RESULTS_TOTAL) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/**
 * A result's severity tier, 4 (critical) down to 0 (unrated): the severity
 * word when it has one, otherwise the CVSS score. The same rule heretix-management
 * uses for its badges, so a cut keeps what clients will show as most severe.
 * The word comes first because a source can rate a CVE "Critical" without a
 * score, or with a base score its own rating overrides.
 */
function severityTier(r: VulnerabilityResult): number {
  switch (r.severity?.toUpperCase()) {
    case 'CRITICAL': return 4;
    case 'HIGH': return 3;
    case 'MEDIUM': case 'MODERATE': return 2;
    case 'LOW': return 1;
  }
  const score = r.cvssScore ?? 0;
  if (score >= 9) return 4;
  if (score >= 7) return 3;
  if (score >= 4) return 2;
  return score > 0 ? 1 : 0;
}

/** The statuses with which a vendor says no fix is coming, or none it will name. */
const NO_FIX_COMING: ReadonlySet<string> = new Set(['deferred', 'will_not_fix', 'out_of_support']);
const VENDOR_SEVERE: ReadonlySet<string> = new Set(['critical', 'important', 'high']);

/**
 * Whether a caller that asked to leave out unfixed findings loses this one: there
 * is no fixed version, the vendor has deferred it, will not fix it or no longer
 * supports the product, and it is neither on CISA KEV nor rated Critical,
 * Important or High by the vendor or distribution.
 */
export function isLowPriorityUnfixed(r: Pick<VulnerabilityResult, 'fixedVersion' | 'fixStatus' | 'isKev' | 'distroPriority'>): boolean {
  return !r.fixedVersion
    && !!r.fixStatus && NO_FIX_COMING.has(r.fixStatus)
    && !r.isKev
    && !VENDOR_SEVERE.has(r.distroPriority?.toLowerCase() ?? '');
}

/**
 * `results` without the findings isLowPriorityUnfixed() leaves out, and the ids
 * those were known by. The caller needs the ids: a finding it already holds that
 * is merely absent would read as no longer reported. An id that a kept result also
 * answers to is not listed.
 */
export function excludeLowPriorityUnfixed(results: VulnerabilityResult[]): {
  kept: VulnerabilityResult[];
  excluded: number;
  excludedIds: string[];
} {
  const kept: VulnerabilityResult[] = [];
  const dropped: VulnerabilityResult[] = [];
  for (const r of results) (isLowPriorityUnfixed(r) ? dropped : kept).push(r);
  const idsOf = (r: VulnerabilityResult) => [r.externalId || r.id, ...r.aliases];
  const stillReported = new Set(kept.flatMap(idsOf));
  const excludedIds = [...new Set(dropped.flatMap(idsOf))].filter(id => !stillReported.has(id));
  return { kept, excluded: dropped.length, excludedIds };
}

/**
 * The `cap` results to keep out of `results`: all of them if they fit,
 * otherwise those that matter most -- known exploited first, then by severity
 * tier, CVSS and EPSS -- so a cut never drops a critical finding to keep a low
 * one.
 */
export function keepMostSevere(results: VulnerabilityResult[], cap: number): VulnerabilityResult[] {
  if (results.length <= cap) return results;
  return [...results]
    .sort((a, b) =>
      Number(b.isKev) - Number(a.isKev) ||
      severityTier(b) - severityTier(a) ||
      (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
      (b.epssScore ?? -1) - (a.epssScore ?? -1))
    .slice(0, cap);
}

/**
 * The results of a search, newest published first and those with no date last: the
 * order heretix-management shows a search in. A search is paged from this order, so a
 * cut keeps the newest. Before, the results came in the order of their sources (OSV,
 * NVD, the vendor advisories, then the CVE Records), and a cut dropped the CVEs only the
 * CVE Records knew yet, which are the newest ones. Equal dates keep their order.
 */
export function newestFirst(results: VulnerabilityResult[]): VulnerabilityResult[] {
  const time = (r: VulnerabilityResult) => (r.publishedAt ? new Date(r.publishedAt).getTime() : null);
  return [...results].sort((a, b) => {
    const x = time(a);
    const y = time(b);
    if (x === y) return 0;
    if (x === null) return 1;
    if (y === null) return -1;
    return y - x;
  });
}

// ─── Version Range Filter Conditions ─────────────────────────

export function versionRangeWhere(versionInt: bigint) {
  return {
    AND: [
      {
        OR: [
          { introducedInt: { lte: versionInt } },
          { introducedInt: null },
        ],
      },
      {
        OR: [
          { fixedInt: { gt: versionInt } },
          {
            fixedInt: null,
            OR: [
              { lastAffectedInt: null },
              { lastAffectedInt: { gte: versionInt } },
            ],
          },
        ],
      },
    ],
  };
}

// ─── Ecosystem Classification ─────────────────────────────────

// Prefixes for distro-specific ecosystems.
// These use dpkg/apk version strings and require a different matching strategy
// (exact match against the versions list) instead of upstream semver range comparison.
// 'Oracle Linux:' is heretix-cli's current, version-qualified form (restored
// 2026-09-01 — see rpmAdvisoryVendor() below for why the version matters).
// 'oracle-linux' (bare) is kept alongside it for the legacy, version-less form
// heretix-cli sent from 2026 until then — without it, that form would route
// through searchAdvisoryRpm() (correct) but also searchNVD() (unlike every
// other RPM distro here, which skips NVD once isDistro is true), reintroducing
// name-collision noise.
// 'Rocky Linux:' (not 'Rocky:' -- OSV's own ecosystem string is "Rocky Linux:8",
// confirmed against a live OSV entry; the old 'Rocky:' value here never matched
// anything). No dedicated OVAL fetcher exists for it, so it's covered purely
// through OSV like AlmaLinux, not through a RPM_ECOSYSTEM_VENDOR entry.
// 'CentOS' has no entry here: OSV has no CentOS ecosystem at all (confirmed via
// its published ecosystem list and a live 404), and there's no dedicated fetcher
// either, so a 'CentOS:' prefix here would only ever suppress a genuine NVD
// centos-vendor CPE match for nothing in return.
export const DISTRO_ECOSYSTEM_PREFIXES = ['Ubuntu:', 'Debian:', 'Alpine:', 'AlmaLinux:', 'Rocky Linux:', 'Red Hat:', 'Oracle Linux:', 'oracle-linux'];

export function isDistroEcosystem(eco: string): boolean {
  return DISTRO_ECOSYSTEM_PREFIXES.some(p => eco.startsWith(p));
}

// Distro ecosystems whose OSV entries frequently publish only a continuous
// introduced/fixed range with no enumerated `versions` list at all (most
// Debian entries; a smaller fraction of Ubuntu/Alpine ones) — exact-match
// against affectedVersions alone silently matches nothing for those rows.
// These ecosystems' version format is close enough to dpkg's for
// compareDpkgVersions() to serve as a range-comparison fallback.
const DPKG_STYLE_DISTRO_PREFIXES = ['Ubuntu:', 'Debian:', 'Alpine:'];

export function isDpkgStyleDistro(eco: string): boolean {
  return DPKG_STYLE_DISTRO_PREFIXES.some(p => eco.startsWith(p));
}

// RPM-based distros whose OSV entries have the same "range-only, no enumerated
// versions list" shape as the dpkg-style ones above (confirmed against live
// data: every AlmaLinux:9 row has affectedVersions=[] and only
// introducedVersion/fixedVersion) -- exact-match-only search-time filtering
// silently returns nothing for these ecosystems. 'Red Hat:' is included even
// though it currently has no OSV data at all (its vulnerabilities come from
// the dedicated OVAL fetcher via searchAdvisoryRpm instead) because
// searchOSV() runs unconditionally regardless of ecosystem, so this would
// resurface the instant OSV data for it exists.
const RPM_STYLE_DISTRO_PREFIXES = ['AlmaLinux:', 'Rocky Linux:', 'Red Hat:'];

export function isRpmStyleOsvDistro(eco: string): boolean {
  return RPM_STYLE_DISTRO_PREFIXES.some(p => eco.startsWith(p));
}

// Language package ecosystems (npm, PyPI, Go, etc.) are fully covered by OSV.
// NVD and Advisory tables contain OS/C-library entries that share package names
// with language packages (e.g. C bzip2 vs npm bzip2), causing false positives.
const LANGUAGE_ECOSYSTEMS = new Set([
  'npm', 'PyPI', 'Go', 'Packagist', 'crates.io', 'RubyGems', 'NuGet', 'Maven',
]);

export function isLanguageEcosystem(eco: string): boolean {
  return LANGUAGE_ECOSYSTEMS.has(eco);
}

// Not a real ecosystem: heretix-management sends this sentinel when a package
// was registered from, or is being searched through, its curated vendor-advisory
// lists. Everything reached that way already has a dedicated advisory fetcher
// behind it, so the intent is "vendor advisories only".
//
// Until now that intent held only by accident -- searchOSV() and searchNVD()
// filter on `ecosystem startsWith "advisory"`, which nothing in either table
// matches, and searchAdvisory() ignores the ecosystem entirely. Any new source
// that likewise ignores it (searchCna does) would silently break the intent, so
// the sentinel is named and checked explicitly here instead.
const ADVISORY_ONLY_ECOSYSTEM = 'advisory';

export function isAdvisoryOnlyEcosystem(eco: string): boolean {
  return eco === ADVISORY_ONLY_ECOSYSTEM;
}

// Not a real ecosystem either: heretix-cli sends this for a product it found outside any
// package manager (Node.js or Python built from source under /usr/local), named as its
// catalog entry ("Node.js", "Python"). Such a product is searched in NVD and the CVE records
// by its name alone. Sent as an ecosystem it would match nothing in NVD (searchNVD() filters
// on it), and OSV and the vendor advisories know these products under other meanings (npm's
// "node" package), so neither is asked.
const PRODUCT_ECOSYSTEM = 'product';

export function isProductEcosystem(eco: string | undefined): boolean {
  return eco === PRODUCT_ECOSYSTEM;
}

/**
 * Version filter for CnaAffectedProduct, mirroring searchAdvisory()'s.
 *
 * Two branches, and the guard on the first one is the important part:
 *
 *  - Range: only applied to rows that actually carry a bound. Without that
 *    guard every null-fallback inside it resolves to true for a row with no
 *    bounds at all, matching every version queried. cna-fetcher.ts rejects
 *    such rows at ingest (validate:cna reports 0), so this is defence in depth.
 *  - Exact: equality against affectedVersions. This is the branch that matters
 *    most in practice -- 94.5% of the network/appliance vendor rows this data
 *    is here for declare a single firmware version rather than a range, and
 *    equality sidesteps normalizeVersion() entirely.
 *
 * versionEnd is an exclusive upper bound, lastAffected an inclusive one.
 * There is no CNA equivalent of Advisory's patchAvailable / module-stream
 * handling, so neither is carried over.
 */
export function cnaVersionWhere(versionInt: bigint | null, version: string | undefined): object {
  if (versionInt !== null) {
    return {
      OR: [
        {
          AND: [
            {
              OR: [
                { versionStartInt: { not: null } },
                { versionEndInt: { not: null } },
                { lastAffectedInt: { not: null } },
              ],
            },
            { OR: [{ versionStartInt: { lte: versionInt } }, { versionStartInt: null }] },
            {
              OR: [
                { versionEndInt: { gt: versionInt } },
                {
                  versionEndInt: null,
                  OR: [{ lastAffectedInt: null }, { lastAffectedInt: { gte: versionInt } }],
                },
              ],
            },
          ],
        },
        { affectedVersions: { has: version } },
      ],
    };
  }
  // A version that normalizeVersion() could not encode can still match a row
  // exactly -- appliance firmware strings ("1.02", "4.1.2cu.5241_B20210927")
  // routinely fail to encode but are what the asset actually reports.
  if (version !== undefined) return { affectedVersions: { has: version } };
  return {};
}

// Normalize ecosystem names from heretix-cli internal names to OSV ecosystem names
const ECOSYSTEM_ALIASES: Record<string, string> = {
  'composer': 'Packagist',
  // heretix's own ecosystem (utils/wordpress.ts), matched by its exact name everywhere else.
  'wordpress': 'WordPress',
};

export function normalizeEcosystem(eco: string | undefined): string | undefined {
  if (!eco) return eco;
  return ECOSYSTEM_ALIASES[eco.toLowerCase()] ?? eco;
}

/**
 * The name a package is stored under in its ecosystem. PyPI treats "Flask_SQLAlchemy",
 * "flask.sqlalchemy" and "flask-sqlalchemy" as one project, and OSV writes every PyPI name
 * in the normalized form (PEP 503: lower case, each run of "-", "_" and "." as one "-").
 * An installed package reports the name its author chose ("Jinja2", "PyYAML",
 * "typing_extensions"), which an exact lookup would never find. Every other ecosystem's
 * name is returned as it is.
 */
export function canonicalPackageName(packageName: string, ecosystem: string | undefined): string {
  return ecosystem === 'PyPI' ? packageName.toLowerCase().replace(/[-_.]+/g, '-') : packageName;
}

// RPM-based distro ecosystems that have vendor advisory data, routed to the
// exact rpmvercmp comparison (searchAdvisoryRpm) instead of the lossy BigInt
// approximation used elsewhere (see AdvisoryAffectedProduct.versionEnd — this
// reads that same string column directly, no precomputed/backfilled data needed).
// Maps ecosystem prefix (colon-suffixed major version, e.g. "Red Hat:9") →
// AdvisoryAffectedProduct.vendor *base* — searchAdvisoryRpm() looks up by
// (product, vendor) alone, so the base by itself would compare an installed
// package against every OS major release's fix versions at once. An RHEL10 or
// OL10 fix numerically higher than an installed RHEL9/OL9 version then reads
// as "not yet fixed" even when the correct release's advisory is long
// satisfied (found 2026-09-01 comparing Oracle Linux 9 results against
// Trivy — roughly a third of an OL9 image's packages false-positived this
// way). rpmAdvisoryVendor() below appends the ecosystem's own major version to
// this base, and RedHatFetcher/OracleLinuxFetcher write that same
// "<base>-<major>" form into every row's vendor column, so the lookup only
// ever sees rows from the matching release.
// AlmaLinux and Rocky Linux publish only fixed CVEs themselves (confirmed
// 2026-11-26: neither errata.almalinux.org nor errata.rockylinux.org carries
// an unfixed/deferred/will-not-fix status at all) -- an unfixed CVE on either
// is invisible unless borrowed from somewhere else. Both are binary rebuilds
// of the matching RHEL major, so Red Hat's own OVAL/VEX rows ('red-hat-X',
// the same ones RHEL itself searches) are routed here as a best-effort proxy,
// not a vendor-published status for AlmaLinux/Rocky itself -- disclose that
// in the UI wherever a result's source is 'red-hat'/'advisory-redhat-vex' on
// one of these two ecosystems. Measured agreement against each distro's own
// OSV-published fixed versions (pnpm validate:almalinux-redhat, 2026-11-26):
// ordinary (non-modular) packages, AlmaLinux 8 97%, 9 90%, 10 90%, Rocky 8
// 88%, 9 91%, 10 92%. Modular packages (php, nodejs, ... — RHEL 8/9 AppStream
// only, dropped in RHEL 10) need the dedicated matching below (see
// matchesBorrowedModuleBuild()'s comment): agreement 78-87%, coverage lower
// (46-87%) since AlmaLinux/Rocky sometimes ship a fix in an earlier point
// release than any Red Hat row shares a module stream tag with (same
// phenomenon as the non-modular point-release gap below, just per module
// stream instead of per package) -- that case returns no row at all rather
// than a wrong one, so it costs coverage, not a false "still unfixed".
const RPM_ECOSYSTEM_VENDOR: Record<string, string> = {
  'Red Hat': 'red-hat',
  'Oracle Linux': 'oracle-linux',
  'AlmaLinux': 'red-hat',
  'Rocky Linux': 'red-hat',
};

// Ecosystems whose rpmAdvisoryVendor() routing borrows another vendor's rows
// rather than searching that vendor's own data (see RPM_ECOSYSTEM_VENDOR's
// comment above) -- used only to gate the module-build matching below, never
// to change native Red Hat/Oracle Linux matching.
const BORROWED_RPM_ECOSYSTEM_PREFIXES = ['AlmaLinux:', 'Rocky Linux:'];

// AlmaLinux/Rocky's own module-build version strings ("...-1.module_el9.2.0
// +24+9207bbc0") -- checked against the ecosystem rather than the vendor row,
// since the decision is "does this query need the module-aware matcher
// below", before any row is fetched.
const MODULE_BUILD_PATTERN = /\.module[_+]el\d/i;

/** AlmaLinux and Rocky Linux: the ecosystems that borrow Red Hat's rows (see RPM_ECOSYSTEM_VENDOR). */
export function isBorrowedRpmEcosystem(ecosystem: string | undefined): boolean {
  return !!ecosystem && BORROWED_RPM_ECOSYSTEM_PREFIXES.some(p => ecosystem.startsWith(p));
}

export function isBorrowedRedHatModuleBuild(ecosystem: string | undefined, version: string | undefined): boolean {
  if (!ecosystem || !version) return false;
  return BORROWED_RPM_ECOSYSTEM_PREFIXES.some(p => ecosystem.startsWith(p)) && MODULE_BUILD_PATTERN.test(version);
}

// The module stream tag ("el9.2.0") a module-build EVR carries, regardless
// of which separator (AlmaLinux's "module_el9.2.0" vs Red Hat's own
// "module+el9.2.0") or trailing EUS marker (".z") it uses. null for a
// non-module build.
const MODULE_STREAM_TAG = /\.module[_+](el\d+(?:\.\d+)*)/i;

export function moduleStreamTag(evr: string | null | undefined): string | null {
  if (!evr) return null;
  return evr.match(MODULE_STREAM_TAG)?.[1]?.toLowerCase() ?? null;
}

// The vendor-specific build+hash trailer after a module stream tag
// ("+24+9207bbc0") -- AlmaLinux and Red Hat (and Rocky) each assign their
// own independent counter here, numerically meaningless across vendors, so
// it is dropped (along with an EUS ".z" marker, functionally the same fix
// republished) before any borrowed-module comparison. Never applied to a
// native Red Hat/Oracle Linux query: those compare Red Hat's own numbers
// against Red Hat's own rows, where the trailer IS meaningful.
//
// A rebuild number after the hash (Red Hat's ".4", ".6") orders rebuilds of one
// package, and in RHEL 8.10's module streams it is often the only part a security
// fix changes. Whether it can be compared depends on who numbered it: AlmaLinux
// carries Red Hat's over ("...module_el8.10.0+4110+4a319788.6" is Red Hat's .6,
// "....1.alma" its .1), Rocky counts its own (httpd ".8" against Red Hat's ".13"),
// and a vendor's own rows always share its numbering. `keepRebuild` keeps it; without
// it the number is dropped with the trailer, which can miss a rebuild but never
// invents one (measured 2026-12-01 with validate-almalinux-redhat: keeping it for
// AlmaLinux agrees on 764 more fixes and on none fewer; keeping it for Rocky
// disagrees on 72).
const MODULE_BUILD_TRAILER = /\.module[_+](el\d+(?:\.\d+)*)(?:\.[a-z])?\+\d+\+[0-9a-f]+((?:\.\d+)*)(?:\.[a-z]+)?$/i;

export function normalizeBorrowedModuleBuild(evr: string, keepRebuild = false): string {
  const m = evr.match(MODULE_BUILD_TRAILER);
  if (!m) return evr;
  return evr.slice(0, m.index) + `.module+${m[1]}${keepRebuild ? (m[2] ?? '') : ''}`;
}

/**
 * Whether a borrowed Red Hat module build's rebuild number can be compared with the
 * query's (see MODULE_BUILD_TRAILER's comment): AlmaLinux's carry Red Hat's, Rocky's do not.
 */
export function keepsRedHatRebuild(ecosystem: string | undefined): boolean {
  return !!ecosystem && ecosystem.startsWith('AlmaLinux:');
}

// "postgresql:15" in "Important: postgresql:15 security update".
const MODULE_STREAM_NAME = /(?:^|\s)[A-Za-z0-9][\w.+-]*:([\w.-]+)(?=\s|$)/g;
const NUMERIC_STREAM = /^\d+(\.\d+)*$/;

/**
 * The label of the module stream an AlmaLinux / Rocky Linux advisory is for, from its summary
 * ("Important: postgresql:15 security update" -> "15"). Null when it names none, or several.
 */
export function moduleStreamLabel(summary: string | null | undefined): string | null {
  if (!summary) return null;
  const labels = new Set([...summary.matchAll(MODULE_STREAM_NAME)].map((m) => m[1]));
  return labels.size === 1 ? [...labels][0] : null;
}

// npm is built with nodejs and carries that version in its release: "1:10.2.4-1.18.19.1.1.module_el9..."
// is the npm 10.2.4 of nodejs 18.19.1, and the stream is the one of nodejs.
const PARENT_VERSION_RELEASE = /-\d+\.(\d+\.\d+\.\d+)\.\d+\.module[_+]/i;

/** Whether a build is of a stream labelled with a version: php "8.1.27-1..." is of "8.1", not of "8.10". */
export function versionHasStreamLabel(evr: string, label: string): boolean {
  if (!NUMERIC_STREAM.test(label)) return false;
  const version = evr.match(PARENT_VERSION_RELEASE)?.[1] ?? evr.slice(evr.indexOf(':') + 1).split('-')[0];
  return version === label || version.startsWith(`${label}.`);
}

/**
 * The module stream an installed build is of, as far as its version tells: a stream's label,
 * or `{ label: null }` when it is of none of the streams the advisories name.
 */
export type InstalledModuleStream = { label: string | null };

type StreamRow = { fixedVersion: string | null; vulnerability: { summary: string | null } };

/** The stream of a fix that is a module build, when its advisory names it. */
function fixStreamLabel(row: StreamRow): string | null {
  return isModuleBuild(row.fixedVersion) ? moduleStreamLabel(row.vulnerability.summary) : null;
}

/**
 * Tells the module stream of an installed build from its version. An RPM's version string does
 * not name its stream, but for most packages the two correspond: every php of the stream php:8.1
 * is 8.1.x. That is taken as known only when it holds for every fix of the package the advisories
 * name a stream for. podman (container-tools:rhel8) or most perl modules fail it, and get null: unknown, with every stream's fixes compared as before.
 *
 * Checked by leaving each advisory out in turn and asking for its own fixes' stream (2026-12-29):
 * wrong for 2 of the 6,815 fixes of AlmaLinux and Rocky Linux 8 and 9 it gave an answer for.
 */
export function inferModuleStream(rows: StreamRow[], version: string): InstalledModuleStream | null {
  const labels = new Set<string>();
  for (const row of rows) {
    const label = fixStreamLabel(row);
    if (label === null) continue;
    if (!versionHasStreamLabel(row.fixedVersion!, label)) return null;
    labels.add(label);
  }
  if (labels.size === 0) return null;
  const own = [...labels].filter((label) => versionHasStreamLabel(version, label));
  return own.length > 1 ? null : { label: own[0] ?? null };
}

/** Whether a fix is for another module stream than the installed build's: not an update the build can get. */
export function isOtherStreamFix(row: StreamRow, stream: InstalledModuleStream): boolean {
  const label = fixStreamLabel(row);
  return label !== null && label !== stream.label;
}

/** Whether an EVR is a DNF module build ("...module+el8.10.0+...", "...module_el8.6.0+..."). */
export function isModuleBuild(evr: string | null | undefined): boolean {
  return !!evr && MODULE_BUILD_PATTERN.test(evr);
}

/**
 * Whether a fix bound can apply to an installed build at all: a fix shipped as a module
 * build is the fix for that module stream, and a package installed outside any module
 * (no module tag in its release) is not updated by it. Enabling the stream would replace
 * the package, which is a change of configuration, not a security update. Red Hat and
 * AlmaLinux list a stream's packages under the plain package name (perl-Pod-Escapes in
 * the perl:5.30 and 5.32 streams beside the non-modular perl 5.26), and their releases
 * ("1.07-396.module+el8...") order above the non-modular one ("1.07-395.el8"), so without
 * this every such advisory reads as an update the host is missing.
 */
export function moduleFixApplies(fix: string | null | undefined, installed: string): boolean {
  return !isModuleBuild(fix) || !isPlainDistroBuild(installed);
}

/** Whether an EVR is an Oracle UEK (Unbreakable Enterprise Kernel) build: "5.15.0-100.76.15.el8uek". */
export function isUekBuild(evr: string | null | undefined): boolean {
  return !!evr && /uek/i.test(evr);
}

/**
 * Whether a fix bound can apply to an installed build, with regard to the kernel line: Oracle's
 * UEK is a second kernel with its own versions ("5.15.0-100.76.15.el8uek"), and its advisories list
 * packages that the stock (Red Hat compatible) kernel ships under the same name too (bpftool on
 * Oracle Linux 8 and 9, perf and python-perf on 7). A UEK fix is the fix for a UEK build only: a
 * stock bpftool "4.18.0-553.198.1.el8_10" compares below every UEK fix, so without this a fully
 * updated host reads as missing thousands of them. The other way too: a stock fix does not reach
 * a UEK build (UEK R1's "2.6.32-300.el6uek" is below the stock "2.6.32-754.el6").
 * A bare version ("18.2", a package entered by hand) says nothing about its kernel line and keeps
 * the plain comparison.
 */
export function uekFixApplies(fix: string | null | undefined, installed: string): boolean {
  if (!fix || !DISTRO_RELEASE_PATTERN.test(installed)) return true;
  if (isUekBuild(fix)) return isUekBuild(installed);
  return !isUekBuild(installed) || !DISTRO_RELEASE_PATTERN.test(fix);
}

/** moduleFixApplies() and uekFixApplies(): the fix is the one for this build's module stream and kernel line. */
export function rpmFixApplies(fix: string | null | undefined, installed: string): boolean {
  return moduleFixApplies(fix, installed) && uekFixApplies(fix, installed);
}

// Only a build whose release shows the distribution ("-395.el8", "-5.2.el8_10") is known
// to be installed outside any module; a bare version ("18.2", a package entered by hand)
// says nothing either way and keeps the plain comparison.
const DISTRO_RELEASE_PATTERN = /-[^-]*\.el\d/i;

function isPlainDistroBuild(evr: string): boolean {
  return DISTRO_RELEASE_PATTERN.test(evr) && !isModuleBuild(evr);
}

/** Like compareRpmVersions(), normalizing both sides' module-build trailer first (see above). */
export function compareBorrowedModuleBuild(a: string, b: string, keepRebuild = false): number {
  return compareRpmVersions(normalizeBorrowedModuleBuild(a, keepRebuild), normalizeBorrowedModuleBuild(b, keepRebuild));
}

/**
 * The fixed version to report from a borrowed Red Hat row: a module build without Red Hat's own
 * build number and hash ("4:4.9.4-40.module+el8.10.0+25615+6af25571" is "4:4.9.4-40.module+el8.10.0").
 * AlmaLinux and Rocky Linux number their builds themselves, and lower, so a client that compares
 * what their repositories offer with Red Hat's number never finds the fix there. Without it, the
 * distribution's build of the same release sorts above the bound. When only the rebuild number
 * after the hash (`keepRebuild`) puts the fix above the installed build, the fix is left whole:
 * that number cannot stand without the rest.
 */
export function borrowedModuleFix(fix: string, installed: string, keepRebuild = false): string {
  const bare = normalizeBorrowedModuleBuild(fix);
  return keepRebuild && compareRpmVersions(bare, normalizeBorrowedModuleBuild(installed)) <= 0 ? fix : bare;
}

// What a module build was made from: version and release, the hash of the module's source, and the
// rebuild number. The point release and the build counter are left out.
const MODULE_BUILD_SOURCE = /^(?:0:)?(.+)\.module[_+]el\d+(?:\.\d+)*(?:\.[a-z])?\+\d+\+([0-9a-f]+)((?:\.\d+)*)(?:\.[a-z]+)?$/i;

/**
 * Orders two builds of AlmaLinux's or Rocky Linux's own, the installed one and one its advisory
 * names: compareBorrowedModuleBuild(), except that two builds of the same version and release from
 * the same module source are equal whatever point release each is tagged with. An advisory for a
 * module lists every package of it, rebuilt or not: ALSA-2026:117816 fixes perl-HTTP-Date and also
 * names perl-Mozilla-CA "20160104-7.module_el8.6.0+3221+ed912d05", which no repository offers,
 * beside the installed "20160104-7.module_el8.5.0+2812+ed912d05".
 */
export function compareOwnModuleBuild(a: string, b: string): number {
  const x = a.match(MODULE_BUILD_SOURCE), y = b.match(MODULE_BUILD_SOURCE);
  if (x && y && x[1] === y[1] && x[2].toLowerCase() === y[2].toLowerCase() && x[3] === y[3]) return 0;
  return compareBorrowedModuleBuild(a, b, true);
}

/**
 * Like matchesRpmVersionRange(), for a borrowed AlmaLinux/Rocky module-build
 * query: Red Hat republishes several parallel module streams under the same
 * package name in one point release (nodejs:14/16/18, ...), and only a row
 * whose OWN versionEnd carries the query's exact module stream tag is even a
 * candidate -- versionStart's floor alone cannot be trusted to rule the
 * others out here, since this query additionally needs the vendor-build
 * trailer normalized out before any digit is compared (see
 * normalizeBorrowedModuleBuild()'s comment). An unconditional "confirmed
 * unfixed" row (no versionEnd) makes no per-stream claim at all, so it
 * applies regardless of stream, same as matchesRpmVersionRange().
 *
 * The tag names a point release, not a stream, so the tag alone also hides every fix the
 * stream got in a later point release: php 8.1.14 of el9.2.0 is missing the fix in 8.1.27
 * of el9.4.0. With the installed stream's label known (inferModuleStream()), a row is judged
 * by that instead: a fix whose version is of the same stream, from the same point release or
 * a later one. An earlier one's is an extended-support backport, not an update for this build.
 */
export function matchesBorrowedModuleBuild(
  row: { versionStart: string | null; versionEnd: string | null; patchAvailable?: boolean | null },
  version: string,
  keepRebuild = false,
  streamLabel: string | null = null,
): boolean {
  if (!row.versionEnd) return row.patchAvailable === false;
  const fixTag = moduleStreamTag(row.versionEnd);
  const ownTag = moduleStreamTag(version);
  if (streamLabel !== null && fixTag && ownTag) {
    if (!versionHasStreamLabel(row.versionEnd, streamLabel) || compareRpmVersions(fixTag, ownTag) < 0) return false;
  } else if (fixTag !== ownTag) return false;
  return matchesRpmVersionRange(
    { ...row, versionEnd: normalizeBorrowedModuleBuild(row.versionEnd, keepRebuild) },
    normalizeBorrowedModuleBuild(version, keepRebuild),
  );
}

export function rpmAdvisoryVendor(ecosystem: string): string | null {
  for (const [prefix, vendorBase] of Object.entries(RPM_ECOSYSTEM_VENDOR)) {
    if (ecosystem.startsWith(prefix + ':')) {
      const major = ecosystem.slice(prefix.length + 1);
      return major ? `${vendorBase}-${major}` : vendorBase;
    }
  }
  // Legacy bare "oracle-linux" — what heretix-cli sent from 2026 until
  // 2026-09-01, before this file's vendor values carried a version at all.
  // Kept matching the bare vendor rows written under that same old scheme
  // (including rows OracleLinuxFetcher's extractOsMajorVersion() couldn't
  // parse a release from), rather than losing them outright; a client still
  // sending this form gets back the same lossy, version-blind matching it
  // always did, not zero results.
  if (ecosystem === 'oracle-linux') return 'oracle-linux';
  return null;
}

// AdvisoryAffectedProduct.vendor values owned exclusively by the RPM-specific
// search path (searchAdvisoryRpm(), routed via rpmAdvisoryVendor() above) --
// RedHatFetcher/OracleLinuxFetcher (OVAL) and RedHatVexFetcher all write rows
// under generic package names (php, sed, expat, ...) that collide heavily
// with unrelated language/container ecosystems, and RedHatVexFetcher's
// "confirmed unfixed" entries match unconditionally regardless of version
// (see matchesRpmVersionRange() below) -- leaking through the vendor-blind
// searchAdvisory() fallback risks a false "vulnerable, unfixed" hit for any
// package sharing that name anywhere (confirmed live: package=php&ecosystem=bitnami
// surfaced RHEL9's unfixed CVE-2023-0568 for a completely unrelated container image).
export const RPM_ADVISORY_VENDOR_PREFIXES = [...new Set(Object.values(RPM_ECOSYSTEM_VENDOR))];

export function isRpmAdvisoryVendor(vendor: string): boolean {
  return RPM_ADVISORY_VENDOR_PREFIXES.some(p => vendor === p || vendor.startsWith(`${p}-`));
}

// ─── Version-range predicates ────────────────────────────────
// Applied in application code rather than SQL because both compare version
// strings with distro-specific ordering rules (dpkg / rpmvercmp) that the
// precomputed BigInt columns can't express.

/**
 * Most Debian OSV entries (and a smaller fraction of Ubuntu/Alpine ones)
 * publish only a continuous introduced/fixed range with no enumerated
 * `versions` list at all — exact-match against affectedVersions alone
 * silently matches nothing for those rows, regardless of what version is
 * queried. Fall back to dpkg-style range comparison using the raw
 * introduced/fixed/lastAffected strings when the enumerated list doesn't
 * contain (or doesn't exist for) the queried version.
 */
export function matchesDpkgStyleVersion(
  row: { affectedVersions: string[]; introducedVersion: string | null; fixedVersion: string | null; lastAffectedVersion: string | null },
  version: string,
): boolean {
  if (row.affectedVersions.includes(version)) return true;

  const hasRange = row.introducedVersion !== null || row.fixedVersion !== null || row.lastAffectedVersion !== null;
  if (!hasRange) return false;

  // A range whose start is not below its own end matches nothing, whichever version is asked
  // about. Some Alpine records carry one (openssl introduced 3.4.0, fixed 3.3.7-r1 in v3.21),
  // where the start was taken from the upstream CVE and does not fit the release's branch. The
  // distro still names the fix, so the start is treated as unknown and the fix bounds the range.
  const startsAboveEnd = !!row.introducedVersion && !!row.fixedVersion
    && compareDpkgVersions(row.introducedVersion, row.fixedVersion) >= 0;

  if (row.introducedVersion && !startsAboveEnd && compareDpkgVersions(version, row.introducedVersion) < 0) return false;
  if (row.fixedVersion && compareDpkgVersions(version, row.fixedVersion) >= 0) return false;
  if (row.lastAffectedVersion && compareDpkgVersions(version, row.lastAffectedVersion) > 0) return false;

  return true;
}

/**
 * Same shape as matchesDpkgStyleVersion() (enumerated `versions` list first,
 * then a continuous introduced/fixed/lastAffected range), but for RPM-based
 * OSV ecosystems (AlmaLinux, Rocky Linux, Red Hat) -- uses compareRpmVersions()
 * (rpmvercmp) rather than compareDpkgVersions() (dpkg's verrevcmp), since the
 * two algorithms disagree on things like "+" and a missing revision and can't be
 * substituted for each other. Distinct from matchesRpmVersionRange() below,
 * which compares against AdvisoryAffectedProduct's versionStart/versionEnd
 * shape (a single exclusive upper bound), not OSV's three-field range.
 */
export function matchesRpmStyleOsvVersion(
  row: { affectedVersions: string[]; introducedVersion: string | null; fixedVersion: string | null; lastAffectedVersion: string | null },
  version: string,
  moduleAware = false,
): boolean {
  if (row.affectedVersions.includes(version)) return true;

  const hasRange = row.introducedVersion !== null || row.fixedVersion !== null || row.lastAffectedVersion !== null;
  if (!hasRange) return false;
  // A module stream's fix does not reach a package installed outside any module (see moduleFixApplies()),
  // nor a UEK fix a stock-kernel build (see uekFixApplies()).
  if (!rpmFixApplies(row.fixedVersion ?? row.lastAffectedVersion, version)) return false;

  // AlmaLinux/Rocky module builds: the build counter and hash differ between builds of one
  // stream's contexts, so they are dropped before comparing, as for the borrowed Red Hat
  // rows (normalizeBorrowedModuleBuild()). The rebuild number is the vendor's own on both
  // sides here, so it is kept, and two builds of one source are equal (compareOwnModuleBuild()).
  const cmp = moduleAware ? compareOwnModuleBuild : compareRpmVersions;
  if (row.introducedVersion && cmp(version, row.introducedVersion) < 0) return false;
  if (row.fixedVersion && cmp(version, row.fixedVersion) >= 0) return false;
  if (row.lastAffectedVersion && cmp(version, row.lastAffectedVersion) > 0) return false;

  return true;
}

/**
 * An advisory can list one package with several fixed versions as separate ranges
 * (AlmaLinux lists both the Alma rebuild "-4.el8.alma" and the original "-4.el8").
 * A version at or past any one of them is fixed, so a row that matched is dropped
 * when a sibling row of the same vulnerability and package is fixed for this version.
 */
export function dropRowsFixedBySibling<R extends { vulnerabilityId: string; packageName: string; fixedVersion: string | null }>(
  matched: R[],
  all: R[],
  version: string,
  cmp: (a: string, b: string) => number | null,
): R[] {
  const fixed = new Set<string>();
  for (const r of all) {
    if (!r.fixedVersion) continue;
    const c = cmp(version, r.fixedVersion);
    if (c !== null && c >= 0) fixed.add(`${r.vulnerabilityId}\u001f${r.packageName}`);
  }
  if (fixed.size === 0) return matched;
  return matched.filter(r => !fixed.has(`${r.vulnerabilityId}\u001f${r.packageName}`));
}

/**
 * The upstream version line of an RPM build: the first two parts of its version, without
 * epoch or release ("2:1.33.15-2.module_el8..." -> "1.33", "1-82.module..." -> "1").
 */
export function rpmVersionLine(evr: string): string {
  const withoutEpoch = evr.includes(':') ? evr.slice(evr.indexOf(':') + 1) : evr;
  const version = withoutEpoch.split('-')[0];
  return version.split('.').slice(0, 2).join('.');
}

/**
 * The vulnerabilities (master ids and CVE ids) that the distribution's own records, AlmaLinux's or
 * Rocky Linux's, call fixed for this build: a record of this package whose fix applies to it
 * (rpmFixApplies()) and that it has reached. Red Hat's rows, borrowed for what these
 * distributions do not publish, are not applied to these: the distribution's own statement
 * about its own package comes first. A Red Hat VEX "affected" with no fix (CVE-2026-98276,
 * which AlmaLinux fixed itself in ALSA-2026:A026) or one read for the wrong module stream
 * (CVE-2024-24786, buildah) otherwise raised a finding the distribution says is fixed.
 *
 * For a module build the fix must also be of its upstream version line (rpmVersionLine()):
 * module streams of one package sit side by side (php 7.4, 8.0, 8.2), and a fix of one stream
 * says nothing about a newer one. Where the installed stream is known (inferModuleStream()) and
 * the advisory names its own, those decide instead: nodejs 20.11 and 20.19 are one stream.
 */
export function distroFixedIds<R extends { fixedVersion: string | null; vulnerability: { masterVulnId: string | null; cveIds: string[]; summary: string | null } }>(
  rows: R[],
  version: string,
  moduleAware: boolean,
  stream: InstalledModuleStream | null = null,
): Set<string> {
  const fixed = new Set<string>();
  const cmp = moduleAware ? compareOwnModuleBuild : compareRpmVersions;
  for (const r of rows) {
    if (!r.fixedVersion) continue;
    if (!rpmFixApplies(r.fixedVersion, version)) continue;
    if (isModuleBuild(version)) {
      const sameStream = stream && fixStreamLabel(r) !== null
        ? !isOtherStreamFix(r, stream)
        : rpmVersionLine(r.fixedVersion) === rpmVersionLine(version);
      if (!sameStream) continue;
    }
    if (cmp(version, r.fixedVersion) < 0) continue;
    if (r.vulnerability.masterVulnId) fixed.add(r.vulnerability.masterVulnId);
    for (const cve of r.vulnerability.cveIds) fixed.add(cve);
  }
  return fixed;
}

/**
 * A borrowed Red Hat VEX statement that the package is unfixed (affected, deferred, will not
 * fix, ...): the only Red Hat results distroFixedIds() may set aside. A Red Hat row with a
 * fix (an RHSA, or a RHEL 10 VEX fix) is not one.
 */
export function isBorrowedUnfixedStatement(r: Pick<VulnerabilityResult, 'sources' | 'fixStatus'>): boolean {
  return r.sources[0] === 'red-hat-vex' && !!r.fixStatus;
}

/**
 * Go module order (compareGoVersions), falling back to normalizeVersion() for a
 * bound that is not a Go module version: a few OSV Go records carry one ("1.13",
 * "9.6.0b1"), and those rows matched by the encoding until now. Null when neither
 * can order the two.
 */
export function compareGoOrEncoded(a: string, b: string): number | null {
  const go = compareGoVersions(a, b);
  if (go !== null) return go;
  const x = normalizeVersion(a);
  const y = normalizeVersion(b);
  if (x === null || y === null) return null;
  return x > y ? 1 : x < y ? -1 : 0;
}

/**
 * Same shape as matchesRpmStyleOsvVersion(), for OSV's Go ranges: the *Int
 * columns put every pseudo-version of a release on one value (see
 * go-version.ts), so these are compared as Go versions instead. A bound that
 * cannot be compared at all does not exclude the version, as a null *Int did not.
 */
export function matchesGoVersion(
  row: { affectedVersions: string[]; introducedVersion: string | null; fixedVersion: string | null; lastAffectedVersion: string | null },
  version: string,
): boolean {
  if (row.affectedVersions.includes(version)) return true;

  const hasRange = row.introducedVersion !== null || row.fixedVersion !== null || row.lastAffectedVersion !== null;
  if (!hasRange) return false;

  const cmp = (bound: string) => compareGoOrEncoded(version, bound);
  if (row.introducedVersion && (cmp(row.introducedVersion) ?? 0) < 0) return false;
  if (row.fixedVersion && (cmp(row.fixedVersion) ?? -1) >= 0) return false;
  if (row.lastAffectedVersion && (cmp(row.lastAffectedVersion) ?? 0) > 0) return false;

  return true;
}

/**
 * Row predicate for RPM-based distro advisories (searchAdvisoryRpm).
 *
 * `versionEnd` comes from OVAL's "<package> is earlier than <version>" and is
 * therefore an *exclusive* upper bound — the named build is the patched one.
 * A row with no upper bound never matches by default, since there is nothing
 * to compare — *unless* `patchAvailable === false`, RedHatVexFetcher's
 * explicit signal (from Red Hat's own CSAF VEX "known_affected, not fixed"
 * data) that this is a confirmed-unfixed row, not merely one a fetcher failed
 * to extract a range for. Only that explicit signal is trusted to mean
 * "matches unconditionally" — a row with `patchAvailable: null` (unknown) and
 * no range still falls through to the conservative default below, since an
 * ordinary parse gap saying "always vulnerable" would be its own, worse kind
 * of false positive.
 *
 * `versionStart`, when present, is an inclusive floor. OVAL's own upper-bound
 * criterion never carries one, but a sibling "Module <name>:N is enabled"
 * criterion does (see RedHatFetcher/OracleLinuxFetcher's collectCriteria) —
 * extracting that major version as the floor is what stops a newer DNF
 * module stream's fix from numerically swallowing a query against an older,
 * unrelated stream.
 */
export function matchesRpmVersionRange(
  row: {
    versionStart: string | null;
    versionEnd: string | null;
    patchAvailable?: boolean | null;
    streamFixes?: string[] | null;
  },
  version: string,
): boolean {
  if (!row.versionEnd) return row.patchAvailable === false;
  if (!rpmFixApplies(row.versionEnd, version)) return false;
  // A build tagged with its minor-release stream ("el9_8") is judged against
  // that stream's own fix, not the newest one across streams: a fix that only
  // an older stream (EUS, E4S, ...) received does not reach it, and a build
  // past every recorded fix can still sit in a stream that has none.
  if (row.streamFixes?.length) {
    const stream = rpmReleaseStream(version);
    if (stream) {
      const fix = row.streamFixes.find(f => rpmReleaseStream(f) === stream);
      return fix === undefined || compareRpmVersions(version, fix) < 0;
    }
  }
  if (compareRpmVersions(version, row.versionEnd) >= 0) return false;
  // versionStart is a bare, epoch-less module-stream floor (see
  // stripRpmEpoch()'s comment) -- strip the query's own epoch before this
  // comparison alone, or an epoch-bearing package (nodejs, npm, ...) in one
  // module stream numerically "passes" a sibling stream's floor on epoch
  // alone, before its actual version digits are ever compared (confirmed
  // live 2026-11-26: an installed nodejs:16 build read as unfixed by
  // nodejs:18's row, whose newer fix the 16 stream never needs).
  if (row.versionStart && compareRpmVersions(stripRpmEpoch(version), row.versionStart) < 0) return false;
  return true;
}

/** Orders two versions, or says it cannot (null). */
export type VersionOrder = (a: string, b: string) => number | null;

const PLAIN_VERSION_RE = /^\d+(\.\d+)*$/;

/**
 * Order by an integer encoding (normalizeVersion(), encodeAdvisoryVersion()). The encoding
 * folds versions together (a component past its slot is clamped, and what follows the
 * third or fourth number is mostly dropped), so equal codes for different strings are
 * "cannot tell".
 *
 * `plainOnly` limits it to dotted numbers. A suffix means different things to different
 * vendors, and normalizeVersion() reads most as a pre-release: SonicWall's build
 * 7.0.1-R1456 would sort below 7.0.1, Magento's patch 2.4.7-p3 below 2.4.7.
 */
export function orderByEncoding(encode: (v: string) => bigint | null, plainOnly = false): VersionOrder {
  return (a, b) => {
    if (plainOnly && (!PLAIN_VERSION_RE.test(a) || !PLAIN_VERSION_RE.test(b))) return null;
    const x = encode(a), y = encode(b);
    if (x === null || y === null || (x === y && a !== b)) return null;
    return x > y ? 1 : x < y ? -1 : 0;
  };
}

/**
 * The fixed version to report for an installed version, or null when it is no update for
 * it. An update is a newer build, so a fix at or below the installed version cannot be the
 * one to install, whichever source named it: an older release line's fix (SonicWall 6.2.7.10
 * on 6.5.2.2), or a row that lists the installed version as affected past its own fix.
 * Dropped only when `order` is sure; with no installed version the fix is kept.
 */
export function fixAboveInstalled(fixed: string | null, installed: string | undefined, order: VersionOrder): string | null {
  if (!fixed || !installed) return fixed;
  if (fixed === installed) return null;
  const c = order(fixed, installed);
  return c !== null && c <= 0 ? null : fixed;
}

/**
 * The lowercase patterns a typed prefix is matched under when suggesting product
 * names, against lower(name): as typed, and with its spaces as "_" or "-" (NVD's
 * CPE products are lowercase with underscores, "connect_secure"; a CNA product
 * reads "Connect Secure"; "big-ip_..." mixes both). Case is not a variant: the
 * match is on lower(name), which the suggestions' expression indexes serve.
 */
export function suggestPrefixVariants(q: string): string[] {
  const lower = q.trim().toLowerCase();
  if (!lower) return [];
  return [...new Set([lower, lower.replace(/\s+/g, '_'), lower.replace(/\s+/g, '-')])];
}

/**
 * The spellings a typed prefix is tried under against a CPE vendor ("ivanti",
 * "paloaltonetworks", "palo_alto_networks"), which is always lowercase: a
 * space is dropped, or becomes "_" or "-".
 */
export function suggestVendorVariants(q: string): string[] {
  const lower = q.trim().toLowerCase();
  if (!lower) return [];
  return [...new Set([lower, lower.replace(/\s+/g, ''), lower.replace(/\s+/g, '_'), lower.replace(/\s+/g, '-')])];
}

/** Escapes LIKE's wildcards so a typed "_" or "%" matches itself. */
export function escapeLikePattern(s: string): string {
  return s.replace(/[\\%_]/g, '\\$&');
}
