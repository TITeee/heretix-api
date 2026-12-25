import axios from 'axios';
import type { AdvisoryFetcher, NormalizedAdvisory } from './advisory-fetcher.js';
import { logger } from '../utils/logger.js';
import { MICROSOFT_VENDOR } from '../utils/advisory-version.js';
import { microsoftVersionToInt, parseMicrosoftVersion } from '../utils/microsoft-version.js';
import { severityFromCvssScore } from '../utils/severity.js';
import { WINDOWS_SERVER_BUILDS } from '../config/support-policy.js';

// Windows Server security updates from the MSRC Security Update Guide, read
// from its CVRF API: one document per month, listing every CVE released or
// revised in it, the products it affects, and for each product the update
// (KB) that fixes it and the OS build that update brings ("FixedBuild").
//
// Windows is serviced by monthly cumulative updates that raise only the last
// number of the build (the UBR), so whether a server has a fix is a question
// of its build number: Windows Server 2022 at 10.0.20348.5761 has every fix
// whose FixedBuild is 10.0.20348.5761 or lower. That is what this stores, as
// the exclusive end of the affected range of each product.
//
// The same documents list the .NET Framework on each Windows Server release
// ("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025"). Its updates
// are cumulative too, and their FixedBuild is the file version they bring, one
// per runtime ("2.0.50727.9192 AND 4.8.9366.0": CLR 2.0 for 3.5, then 4.x), so a
// server's .NET is decided by the highest file version of its installed runtime
// the same way. Each such product is stored per .NET release, one name for each
// ("Microsoft .NET Framework 4.8.1 on Windows Server 2025" with 4.8.9366.0, and
// "... 3.5 ..." with 2.0.50727.9192), since a server reports the release it runs.
//
// MSRC also publishes CSAF documents. The CVRF documents were chosen because
// they cover every Windows Server CVE of a month (CSAF advisories miss one or
// two a month, and CSAF VEX only goes back to September 2026), and they
// carry Microsoft's per-product severity, which CSAF VEX does not.
const UPDATES_URL = 'https://api.msrc.microsoft.com/cvrf/v3.0/updates';
const documentUrl = (id: string) => `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${id}`;

// The CVRF documents give a FixedBuild only from March 2021; before that they
// name the KB but not the build it brings, which cannot be compared with a
// server's build number.
const FIRST_DOCUMENT_WITH_FIXED_BUILD = { year: 2021, month: 3 };

// A daily run re-reads the documents revised in this window. MSRC revises
// older months as well as the current one (four documents on 2026-10-15).
const RECENT_WINDOW_DAYS = 7;

const HTTP = {
  // A month's document reaches 25MB.
  timeout: 300_000,
  headers: { Accept: 'application/json', 'User-Agent': 'heretix-api/1.0' },
};

// CVRF Threat types and Remediation types used below.
const THREAT_IMPACT = 0;
const THREAT_EXPLOIT_STATUS = 1;
const THREAT_SEVERITY = 3;
const REMEDIATION_VENDOR_FIX = 2;
// The CVRF Note type MSRC uses for the affected component ("Role: DNS Server").
const NOTE_TAG = 7;
// A regular cumulative update. Hotpatch updates ("SecurityHotpatchUpdate") are
// a separate servicing track with lower build numbers (10.0.20348.3745 against
// the regular 10.0.20348.3807 in June 2025); using one as the bound would
// leave every regular build between the two marked as fixed.
const REGULAR_UPDATE = 'Security Update';

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

// Microsoft's own rating, in rank order (Security Update Severity Rating System).
const MSRC_SEVERITY_RANK: Record<string, number> = { low: 1, moderate: 2, important: 3, critical: 4 };

// ─── CVRF types (the parts read here) ──────────────────────────

interface CvrfText { Value?: string }

interface CvrfVulnerability {
  CVE?: string;
  Title?: CvrfText;
  Notes?: Array<{ Type?: number; Value?: string }>;
  RevisionHistory?: Array<{ Date?: string }>;
  Threats?: Array<{ Type?: number; Description?: CvrfText; ProductID?: string[] }>;
  CVSSScoreSets?: Array<{ BaseScore?: number; Vector?: string; ProductID?: string[] }>;
  Remediations?: Array<{
    Type?: number;
    SubType?: string;
    Description?: CvrfText;
    URL?: string;
    FixedBuild?: string;
    Supercedence?: string;
    ProductID?: string[];
  }>;
}

export interface CvrfDocument {
  DocumentTracking?: { InitialReleaseDate?: string; CurrentReleaseDate?: string };
  ProductTree?: { FullProductName?: Array<{ ProductID?: string; Value?: string }> };
  Vulnerability?: CvrfVulnerability[];
}

interface CvrfUpdate {
  ID?: string;
  CurrentReleaseDate?: string;
}

// ─── Products ──────────────────────────────────────────────────

/**
 * The Windows Server products imported, by the name MSRC gives them, with the
 * build their updates carry. A Server Core installation is a product of its own
 * in MSRC, so each release appears twice.
 */
export function windowsServerProducts(): Map<string, number> {
  const products = new Map<string, number>();
  for (const [release, build] of Object.entries(WINDOWS_SERVER_BUILDS)) {
    products.set(`Windows Server ${release}`, build);
    products.set(`Windows Server ${release} (Server Core installation)`, build);
  }
  return products;
}

const DOTNET_PRODUCT = /^Microsoft \.NET Framework (.+) on Windows Server (\d{4})$/;

/**
 * The .NET Framework products one MSRC product stands for, one per release
 * it lists, each with the major version of its runtime's file versions: 2 for
 * 3.5 (CLR 2.0, "2.0.50727.9192"), 4 for 4.x ("4.8.9366.0"). Empty for any other
 * product, or a Windows Server release that is not imported.
 *
 *   "Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2019"
 *   -> 3.5, 4.6.2, 4.7, 4.7.1 and 4.7.2 on Windows Server 2019
 */
export function dotNetFrameworkProducts(name: string): Array<{ product: string; runtimeMajor: number }> {
  const m = name.match(DOTNET_PRODUCT);
  if (!m || !(m[2] in WINDOWS_SERVER_BUILDS)) return [];
  const products: Array<{ product: string; runtimeMajor: number }> = [];
  for (const part of m[1].split(' AND ')) {
    for (const release of part.split('/').map(r => r.trim())) {
      const runtimeMajor = release === '3.5' ? 2 : release.startsWith('4.') ? 4 : 0;
      if (runtimeMajor) products.push({ product: `Microsoft .NET Framework ${release} on Windows Server ${m[2]}`, runtimeMajor });
    }
  }
  return products;
}

/** One imported product an MSRC product stands for, and how a fix's FixedBuild bounds it. */
interface ProductTarget {
  product: string;
  /** The build that bounds this product in a FixedBuild, or null when it names none that fits. */
  buildOf(fixedBuild: string): string | null;
  /** What the build is, for the advisory's solution text. */
  buildKind: 'OS build' | 'file version';
  /**
   * The first build of the line a fix's build belongs to, when the product is several lines
   * of one name (an Exchange cumulative update). Such a fix bounds only its own line.
   */
  startOf?(fixedBuild: string): string | null;
  /** How the solution text names that line ("2022 CU"), when its start does not say. */
  labelOf?(fixedBuild: string): string | null;
}

/** The product every SQL Server release is imported as: heretix-cli reports it under this name. */
export const SQL_SERVER_PRODUCT = 'Microsoft SQL Server';

// The major version of each SQL Server release's builds ("16.0.4335.5" is 2022).
const SQL_SERVER_MAJOR: Record<string, number> = { '2016': 13, '2017': 14, '2019': 15, '2022': 16, '2025': 17 };

const SQL_SERVER_PRODUCT_NAME = /^Microsoft SQL Server (\d{4}) for (?:x64|32-bit)-based Systems\b(.*)$/;

/**
 * One SQL Server product of MSRC ("Microsoft SQL Server 2022 for x64-based Systems (CU28)"):
 * its release's major build number, and whether it is the security-only track (GDR) or the
 * cumulative updates (a CU, or 2016's Azure Connect feature pack). Null for any other
 * product: Integration Services, the JDBC driver, the Azure Arc extension, tools.
 */
export function parseSqlServerProduct(name: string): { major: number; track: 'GDR' | 'CU'; year: string } | null {
  const m = name.match(SQL_SERVER_PRODUCT_NAME);
  if (!m || !(m[1] in SQL_SERVER_MAJOR)) return null;
  return { major: SQL_SERVER_MAJOR[m[1]], track: /\bGDR\b/.test(m[2]) ? 'GDR' : 'CU', year: m[1] };
}

/**
 * Where the line of builds a SQL Server fix bounds begins. The GDR track begins with the
 * release ("16.0.0.0": RTM and its security updates, builds 1000 to 2999), the cumulative
 * updates at the thousand their builds are in ("16.0.4000.0" for 16.0.4335.5), which is above
 * every GDR build, so a server on one track is never judged by the other's fix. Null when the
 * build is not of this release.
 */
export function sqlServerTrackStart(build: string, major: number, track: 'GDR' | 'CU'): string | null {
  const v = parseMicrosoftVersion(build);
  if (!v || v[0] !== major) return null;
  return track === 'GDR' ? `${major}.0.0.0` : `${major}.0.${Math.floor(v[2] / 1000) * 1000}.0`;
}

/** The product every Exchange Server release is imported as: heretix-cli reports it under this name. */
export const EXCHANGE_PRODUCT = 'Microsoft Exchange Server';

/**
 * Whether an MSRC product is an Exchange Server release (any cumulative update of 2016, 2019 or
 * the Subscription Edition). Exchange Online is a service with no build to read.
 */
export function isExchangeServerProduct(name: string): boolean {
  return /^Microsoft Exchange Server (20\d\d|Subscription Edition)\b/.test(name);
}

/**
 * The first build of the cumulative update a build belongs to: its fourth number is the
 * security update level, so "15.02.1544.033" starts at "15.2.1544.0". Null when the text
 * is not an Exchange build.
 */
export function exchangeTrackStart(build: string): string | null {
  const v = parseMicrosoftVersion(build);
  return v && v[0] === 15 ? `${v[0]}.${v[1]}.${v[2]}.0` : null;
}

/** The imported products each ProductID of a document stands for. */
function productTargets(doc: CvrfDocument): Map<string, ProductTarget[]> {
  const servers = windowsServerProducts();
  const targets = new Map<string, ProductTarget[]>();
  for (const p of doc.ProductTree?.FullProductName ?? []) {
    if (!p.ProductID || !p.Value) continue;
    const osBuild = servers.get(p.Value);
    if (osBuild !== undefined) {
      const product = p.Value;
      // A build of another release would make the bound meaningless for this product.
      targets.set(p.ProductID, [{
        product,
        buildKind: 'OS build',
        buildOf: b => (parseMicrosoftVersion(b)?.[2] === osBuild ? b : null),
      }]);
      continue;
    }
    if (isExchangeServerProduct(p.Value)) {
      targets.set(p.ProductID, [{
        product: EXCHANGE_PRODUCT,
        buildKind: 'file version',
        buildOf: b => (exchangeTrackStart(b) ? b : null),
        startOf: exchangeTrackStart,
      }]);
      continue;
    }
    const sql = parseSqlServerProduct(p.Value);
    if (sql) {
      targets.set(p.ProductID, [{
        product: SQL_SERVER_PRODUCT,
        buildKind: 'file version',
        buildOf: b => (sqlServerTrackStart(b, sql.major, sql.track) ? b : null),
        startOf: b => sqlServerTrackStart(b, sql.major, sql.track),
        labelOf: () => `${sql.year} ${sql.track}`,
      }]);
      continue;
    }
    const dotnet = dotNetFrameworkProducts(p.Value).map(({ product, runtimeMajor }): ProductTarget => ({
      product,
      buildKind: 'file version',
      buildOf: b => b.split(' AND ').map(x => x.trim()).find(x => parseMicrosoftVersion(x)?.[0] === runtimeMajor) ?? null,
    }));
    if (dotnet.length) targets.set(p.ProductID, dotnet);
  }
  return targets;
}

// ─── Documents ─────────────────────────────────────────────────

/** "2026-Oct" to year and month (1-12), or null for an id of another shape. */
export function parseDocumentId(id: string): { year: number; month: number } | null {
  const m = id.match(/^(\d{4})-([A-Za-z]{3})$/);
  if (!m) return null;
  const month = MONTHS.indexOf(m[2].toLowerCase()) + 1;
  return month > 0 ? { year: Number(m[1]), month } : null;
}

function hasFixedBuilds(id: string): boolean {
  const d = parseDocumentId(id);
  if (!d) return false;
  const first = FIRST_DOCUMENT_WITH_FIXED_BUILD;
  return d.year > first.year || (d.year === first.year && d.month >= first.month);
}

/**
 * The documents to read: every one from March 2021 for a full run. A daily run
 * reads those revised within the last RECENT_WINDOW_DAYS, and always the latest
 * month's: a week with no revision would otherwise read nothing, and a run that
 * returns no advisories is recorded as failed (runAdvisoryFetcher).
 */
export function selectDocuments(updates: CvrfUpdate[], full: boolean, now = new Date()): string[] {
  const candidates = updates.filter((u): u is CvrfUpdate & { ID: string } => !!u.ID && hasFixedBuilds(u.ID));
  if (full) return candidates.map(u => u.ID);

  const order = (id: string) => { const d = parseDocumentId(id)!; return d.year * 12 + d.month; };
  const latest = candidates.reduce<string | undefined>((best, u) => (!best || order(u.ID) > order(best) ? u.ID : best), undefined);
  const since = now.getTime() - RECENT_WINDOW_DAYS * 24 * 60 * 60 * 1000;
  return candidates
    .filter(u => u.ID === latest || (u.CurrentReleaseDate !== undefined && Date.parse(u.CurrentReleaseDate) >= since))
    .map(u => u.ID);
}

// ─── Advisories ────────────────────────────────────────────────

interface ProductFix {
  product: string;
  /** First build of the line the fix bounds, for a product of several lines. */
  versionStart?: string;
  /** The line's name in the solution text, when the start does not say it. */
  label?: string;
  kb: string;
  fixedBuild: string;
  buildKind: ProductTarget['buildKind'];
  url?: string;
  supersedes?: string;
  /** MSRC's SubType of the update ("Security Update", "Security Hotpatch Update", ...). */
  subType?: string;
  /** The build MSRC gives, when fixedBuild replaces it (correctDotNet48Builds()). */
  publishedBuild?: string;
}

/** One fix per product, and per line of it for a product of several (an Exchange cumulative update). */
const fixKey = (f: ProductFix) => `${f.product}|${f.versionStart ?? ''}`;

const DOTNET_48_PRODUCT = /^Microsoft \.NET Framework (4\.8(?:\.1)?) on /;
/** File versions of the .NET Framework 4.8 stay below this third number, those of 4.8.1 start above it (4.8.4813.0, 4.8.9366.0). */
const DOTNET_481_FIRST_BUILD = 9000;

/**
 * .NET Framework 4.8 and 4.8.1 number their file versions apart, and MSRC once gave 4.8.1's for
 * both: CVE-2024-29059 is fixed in 4.8 at 4.8.04690.02 on Windows Server 2016 and 2019, and at
 * 4.8.09214.01 on 2022, a version 4.8 never reaches, so a server with every update kept the
 * finding. Such a build is replaced by the one the same CVE gives that .NET release on another
 * server (they are the same across servers), the highest if they differ. With none to take, it
 * is kept: a finding that stays is better than one missed.
 */
function correctDotNet48Builds(cve: string, fixes: Map<string, ProductFix>): void {
  const releaseOf = (f: ProductFix) => f.product.match(DOTNET_48_PRODUCT)?.[1];
  const fits = (f: ProductFix) => (parseMicrosoftVersion(f.fixedBuild)![2] >= DOTNET_481_FIRST_BUILD) === (releaseOf(f) === '4.8.1');
  const all = [...fixes.values()].filter(releaseOf);
  const right = all.filter(fits);
  for (const f of all) {
    if (fits(f)) continue;
    const from = right.filter(o => releaseOf(o) === releaseOf(f))
      .reduce<ProductFix | undefined>((a, b) => (a && microsoftVersionToInt(a.fixedBuild)! >= microsoftVersionToInt(b.fixedBuild)! ? a : b), undefined);
    logger.warn({ cve, product: f.product, published: f.fixedBuild, used: from?.fixedBuild ?? f.fixedBuild }, 'MSRC gives a .NET Framework release a build of another one');
    if (!from) continue;
    f.publishedBuild = f.fixedBuild;
    f.fixedBuild = from.fixedBuild;
  }
}

/**
 * A CVRF date. They are UTC but written without a zone ("2026-10-13T07:00:00"),
 * which Date would read as local time.
 */
export function parseMsrcDate(value: string | undefined): Date | undefined {
  if (!value) return undefined;
  const date = new Date(/(?:Z|[+-]\d\d:?\d\d)$/i.test(value) ? value : `${value}Z`);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

/**
 * First and latest revision dates of a CVE entry: when it was published, and
 * which of two documents describes it more recently. The entry's own
 * ReleaseDate is never filled in (ReleaseDateSpecified is false, the value
 * 0001-01-01), so the revision history is the only source of either.
 */
function revisionDates(v: CvrfVulnerability): { first?: Date; latest?: Date } {
  const dates = (v.RevisionHistory ?? [])
    .map(r => parseMsrcDate(r.Date))
    .filter((d): d is Date => d !== undefined)
    .sort((a, b) => a.getTime() - b.getTime());
  return { first: dates[0], latest: dates.at(-1) };
}

/**
 * One advisory per CVE of the document that a regular cumulative update fixes
 * on at least one imported product (a Windows Server release, or the .NET
 * Framework on one). Each such product becomes an affected product whose range
 * ends (exclusive) at the update's build: the OS build for Windows Server, the
 * runtime's file version for the .NET Framework.
 *
 * Left out, so a server's build never decides them:
 *  - ADV advisories, whose updates (e.g. servicing stack) are not the fix of a CVE;
 *  - products affected without a fixed build, such as CVE-2013-3900, whose fix is
 *    an opt-in registry setting no update applies.
 *
 * When two regular updates fix a CVE on one product (an out-of-band update next to
 * the monthly one), the lower build is the bound: a server at either has the fix.
 */
export function buildMsrcAdvisories(doc: CvrfDocument, documentId: string): NormalizedAdvisory[] {
  const targetsById = productTargets(doc);
  if (targetsById.size === 0) return [];

  const results: NormalizedAdvisory[] = [];
  for (const v of doc.Vulnerability ?? []) {
    const cve = v.CVE?.trim();
    if (!cve || !CVE_ID.test(cve)) continue;

    const fixes = new Map<string, ProductFix>();
    const hotpatches: ProductFix[] = [];
    for (const r of v.Remediations ?? []) {
      if (r.Type !== REMEDIATION_VENDOR_FIX) continue;
      for (const id of r.ProductID ?? []) {
        for (const target of targetsById.get(id) ?? []) {
          const build = target.buildOf(r.FixedBuild?.trim() ?? '');
          const buildInt = build ? microsoftVersionToInt(build) : null;
          if (!build || buildInt === null) continue;
          const fix: ProductFix = {
            product: target.product,
            versionStart: target.startOf?.(build) ?? undefined,
            label: target.labelOf?.(build) ?? undefined,
            kb: r.Description?.Value?.trim() ?? '',
            fixedBuild: build,
            buildKind: target.buildKind,
            url: r.URL,
            supersedes: r.Supercedence,
            subType: r.SubType,
          };
          if (r.SubType !== REGULAR_UPDATE) {
            hotpatches.push(fix);
            continue;
          }
          const key = fixKey(fix);
          const current = fixes.get(key);
          if (!current || microsoftVersionToInt(current.fixedBuild)! > buildInt) fixes.set(key, fix);
        }
      }
    }
    if (fixes.size === 0) continue;
    correctDotNet48Builds(cve, fixes);

    const fixedProducts = new Set([...fixes.values()].map(f => f.product));
    const fixedIds = new Set([...targetsById].filter(([, ts]) => ts.some(t => fixedProducts.has(t.product))).map(([id]) => id));
    const onFixedProduct = (ids: string[] | undefined) => (ids ?? []).some(id => fixedIds.has(id));

    // Microsoft's rating, the highest any fixed product gets.
    let msrcSeverity: string | undefined;
    for (const t of v.Threats ?? []) {
      if (t.Type !== THREAT_SEVERITY || !onFixedProduct(t.ProductID)) continue;
      const rating = t.Description?.Value?.trim();
      if (rating && (MSRC_SEVERITY_RANK[rating.toLowerCase()] ?? 0) > (MSRC_SEVERITY_RANK[msrcSeverity?.toLowerCase() ?? ''] ?? 0)) {
        msrcSeverity = rating;
      }
    }

    // The highest CVSS score among the fixed products.
    let cvss: { score: number; vector?: string } | undefined;
    for (const s of v.CVSSScoreSets ?? []) {
      if (typeof s.BaseScore !== 'number' || !onFixedProduct(s.ProductID)) continue;
      if (!cvss || s.BaseScore > cvss.score) cvss = { score: s.BaseScore, vector: s.Vector };
    }

    const threatText = (type: number) =>
      (v.Threats ?? []).find(t => t.Type === type && (!t.ProductID?.length || onFixedProduct(t.ProductID)))?.Description?.Value;

    const fixList = [...fixes.values()].sort((a, b) => a.product.localeCompare(b.product) || (a.versionStart ?? '').localeCompare(b.versionStart ?? '', undefined, { numeric: true }));
    const revisions = revisionDates(v);

    results.push({
      externalId: cve,
      cveId: cve,
      summary: v.Title?.Value?.trim() || undefined,
      severity: cvss && cvss.score > 0 ? severityFromCvssScore(cvss.score) : undefined,
      cvssScore: cvss?.score,
      cvssVector: cvss?.vector,
      distroPriority: msrcSeverity,
      component: v.Notes?.find(n => n.Type === NOTE_TAG)?.Value?.trim() || undefined,
      url: `https://msrc.microsoft.com/update-guide/vulnerability/${cve}`,
      solution: fixList.map(f => `${f.label ? `${f.product} ${f.label}` : f.versionStart ? `${f.product} ${f.versionStart.replace(/\.0$/, '')}` : f.product}: ${f.kb ? `KB${f.kb}` : 'update'} (${f.buildKind} ${f.fixedBuild})`).join('; ') +
        ', or any later cumulative update',
      publishedAt: revisions.first,
      affectedProducts: fixList.map(f => ({
        vendor: MICROSOFT_VENDOR,
        product: f.product,
        ...(f.versionStart && { versionStart: f.versionStart }),
        versionEnd: f.fixedBuild,
        versionFixed: f.fixedBuild,
        patchAvailable: true,
      })),
      rawData: {
        document: documentId,
        revisedAt: revisions.latest?.toISOString(),
        impact: threatText(THREAT_IMPACT),
        exploitStatus: threatText(THREAT_EXPLOIT_STATUS),
        fixes: fixList,
        hotpatchFixes: hotpatches,
      },
    });
  }
  return results;
}

/**
 * Keep one advisory per CVE when it appears in several documents (a CVE revised
 * in a later month is listed there again): the one revised most recently.
 */
export function latestRevisions(advisories: NormalizedAdvisory[]): NormalizedAdvisory[] {
  const byCve = new Map<string, NormalizedAdvisory>();
  const revised = (a: NormalizedAdvisory) => (a.rawData as { revisedAt?: string }).revisedAt ?? '';
  for (const adv of advisories) {
    const kept = byCve.get(adv.externalId);
    if (!kept || revised(adv) >= revised(kept)) byCve.set(adv.externalId, adv);
  }
  return [...byCve.values()];
}

// ─── Fetcher ───────────────────────────────────────────────────

export class MsrcFetcher implements AdvisoryFetcher {
  private failedCount = 0;

  /** full: read every document from March 2021 instead of only the recently revised ones. */
  constructor(private readonly options: { full?: boolean } = {}) {}

  source(): string { return 'advisory-microsoft'; }
  // Only a full run that read every document is complete: a document that
  // failed would leave its CVEs out and get them pruned as retracted.
  isCompleteSnapshot(): boolean { return this.options.full === true && this.failedCount === 0; }
  fetchFailedCount(): number { return this.failedCount; }

  async fetch(): Promise<NormalizedAdvisory[]> {
    this.failedCount = 0;
    const full = this.options.full === true;
    const { data } = await axios.get<{ value?: CvrfUpdate[] }>(UPDATES_URL, HTTP);
    const ids = selectDocuments(data.value ?? [], full);
    logger.info({ documents: ids.length, full }, 'Fetching MSRC CVRF documents');

    const advisories: NormalizedAdvisory[] = [];
    for (const id of ids) {
      try {
        const { data: doc } = await axios.get<CvrfDocument>(documentUrl(id), HTTP);
        const fromDoc = buildMsrcAdvisories(doc, id);
        logger.info({ document: id, advisories: fromDoc.length }, 'Read MSRC CVRF document');
        advisories.push(...fromDoc);
      } catch (err) {
        this.failedCount++;
        logger.warn({ document: id, err }, 'Failed to fetch MSRC CVRF document');
      }
    }
    const results = latestRevisions(advisories);
    logger.info({ documents: ids.length, advisories: results.length, failed: this.failedCount }, 'MSRC advisory fetch complete');
    return results;
  }
}
