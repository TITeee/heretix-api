/**
 * Microsoft (Windows Server, .NET Framework, Exchange Server, SQL Server) search accuracy
 * validation script
 *
 * Ground truth = MSRC's monthly CVRF documents, read here on their own rather than through
 * MsrcFetcher. The other sweeps reuse the production fetcher, which is right for a scraped page
 * but cannot see a reading error: it is on both sides. These documents are structured JSON, so
 * the few rules below are enough, and a build is compared as four numbers, not by the encoding
 * the search uses:
 *
 *   - a CVE is fixed on a product at the lowest FixedBuild of its regular security updates;
 *   - a CVE listed in several documents is taken from the entry revised last;
 *   - an Exchange fix covers its own cumulative update, a SQL Server fix its own servicing track;
 *   - a server at a build only hotpatch updates have is fixed by its hotpatch as well.
 *
 * Boundary points are every fix build, the build just below it, and every hotpatch-only build.
 * Where the import departs from MSRC on purpose, the case is in CORRECTIONS.
 *
 * Usage:
 *   pnpm validate:msrc
 *   pnpm validate:msrc "Windows Server 2022" 10.0.20348.5870
 */
import 'dotenv/config';
import axios from 'axios';
import {
  aggregateSweep, printSweepReport, filterBySource, diffSets, mapWithConcurrency, queryAllPages,
  type SweepEntry,
} from './lib/accuracy-sweep.js';

const BASE = 'https://api.msrc.microsoft.com/cvrf/v3.0';
const TARGET_SOURCE = 'advisory-microsoft';
const RELEASE_BUILDS: Record<string, number> = { '2016': 14393, '2019': 17763, '2022': 20348, '2025': 26100 };
const SQL_MAJORS: Record<string, number> = { '2016': 13, '2017': 14, '2019': 15, '2022': 16, '2025': 17 };
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const CONCURRENCY = 12;
const PAGE_SIZE = 500;

/** Fix builds the import replaces on purpose: MSRC gives .NET 4.8 the file version of 4.8.1 here. */
const CORRECTIONS: Record<string, string> = {
  'CVE-2024-29059|Microsoft .NET Framework 4.8 on Windows Server 2022': '4.8.4690.2',
};

type Build = [number, number, number, number];
interface Fix { from: Build; to: Build }
/** Per CVE: its regular fixes (one per line of the product) and its hotpatch fix builds. */
interface CveFixes { regular: Fix[]; hotpatch: Build[] }
type Truth = Map<string, Map<string, CveFixes>>;

interface CvrfEntry {
  CVE?: string;
  RevisionHistory?: { Date?: string }[];
  Remediations?: { Type?: number; SubType?: string; FixedBuild?: string; ProductID?: string[] }[];
}
interface CvrfDoc {
  ProductTree?: { FullProductName?: { ProductID: string; Value: string }[] };
  Vulnerability?: CvrfEntry[];
}

function parseBuild(text: string): Build | null {
  const parts = text.trim().split('.');
  if (parts.length < 3 || parts.length > 4 || parts.some(p => !/^\d+$/.test(p))) return null;
  return [Number(parts[0]), Number(parts[1]), Number(parts[2]), Number(parts[3] ?? 0)];
}

function compare(a: Build, b: Build): number {
  for (let i = 0; i < 4; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

const before = (b: Build): Build => (b[3] > 0 ? [b[0], b[1], b[2], b[3] - 1] : [b[0], b[1], b[2] - 1, 999_999]);

/** The searched products an MSRC product name stands for, each with how a FixedBuild bounds it. */
function productsOf(name: string): { product: string; fixOf: (fixedBuild: string) => Fix | null }[] {
  const os = name.match(/^Windows Server (\d{4})( \(Server Core installation\))?$/);
  if (os && RELEASE_BUILDS[os[1]]) {
    return [{ product: name, fixOf: text => {
      const to = parseBuild(text);
      return to && to[2] === RELEASE_BUILDS[os[1]] ? { from: [to[0], to[1], to[2], 0], to } : null;
    } }];
  }
  const net = name.match(/^Microsoft \.NET Framework (.+) on Windows Server (\d{4})$/);
  if (net && RELEASE_BUILDS[net[2]]) {
    return net[1].split(/ AND |\//).map(r => r.trim()).map(release => ({
      product: `Microsoft .NET Framework ${release} on Windows Server ${net[2]}`,
      fixOf: (text: string) => {
        const clr = release === '3.5' ? 2 : 4;
        const to = text.split(' AND ').map(parseBuild).find(b => b?.[0] === clr);
        return to ? { from: [0, 0, 0, 0], to } : null;
      },
    }));
  }
  if (/^Microsoft Exchange Server (20\d\d|Subscription Edition)\b/.test(name)) {
    return [{ product: 'Microsoft Exchange Server', fixOf: text => {
      const to = parseBuild(text);
      return to && to[0] === 15 ? { from: [to[0], to[1], to[2], 0], to } : null;
    } }];
  }
  const sql = name.match(/^Microsoft SQL Server (\d{4}) for (?:x64|32-bit)-based Systems\b(.*)$/);
  if (sql && SQL_MAJORS[sql[1]]) {
    return [{ product: 'Microsoft SQL Server', fixOf: text => {
      const to = parseBuild(text);
      if (!to || to[0] !== SQL_MAJORS[sql[1]]) return null;
      return { from: [to[0], 0, sql[2].includes('GDR') ? 0 : to[2] - (to[2] % 1000), 0], to };
    } }];
  }
  return [];
}

async function fetchTruth(): Promise<Truth> {
  const http = { timeout: 300_000, headers: { Accept: 'application/json', 'User-Agent': 'heretix-api/1.0' } };
  const { data } = await axios.get<{ value: { ID: string }[] }>(`${BASE}/updates`, http);
  const ids = data.value.map(u => u.ID).filter(id => {
    const [year, month] = id.split('-');
    const m = MONTHS.indexOf(month);
    // Fix builds are given from March 2021.
    return m >= 0 && Number(year) * 12 + m >= 2021 * 12 + 2;
  });
  console.log(`Reading ${ids.length} MSRC documents...`);

  const latest = new Map<string, { revised: string; fixes: Map<string, CveFixes> }>();
  for (const id of ids) {
    const { data: doc } = await axios.get<CvrfDoc>(`${BASE}/cvrf/${id}`, http);
    const names = new Map((doc.ProductTree?.FullProductName ?? []).map(p => [p.ProductID, productsOf(p.Value)]));
    for (const v of doc.Vulnerability ?? []) {
      if (!v.CVE || !/^CVE-\d{4}-\d+$/.test(v.CVE)) continue;
      const fixes = new Map<string, CveFixes>();
      for (const r of v.Remediations ?? []) {
        if (r.Type !== 2 || !r.FixedBuild) continue;
        for (const { product, fixOf } of (r.ProductID ?? []).flatMap(p => names.get(p) ?? [])) {
          const fix = fixOf(r.FixedBuild);
          if (!fix) continue;
          const corrected = CORRECTIONS[`${v.CVE}|${product}`];
          if (corrected) fix.to = parseBuild(corrected)!;
          const entry = fixes.get(product) ?? { regular: [], hotpatch: [] };
          fixes.set(product, entry);
          if (r.SubType === 'Security Update') {
            const same = entry.regular.find(f => compare(f.from, fix.from) === 0);
            if (!same) entry.regular.push(fix);
            else if (compare(fix.to, same.to) < 0) same.to = fix.to;
          } else if (/hotpatch/i.test(r.SubType ?? '')) {
            entry.hotpatch.push(fix.to);
          }
        }
      }
      if (![...fixes.values()].some(f => f.regular.length > 0)) continue;
      const revised = (v.RevisionHistory ?? []).map(r => r.Date ?? '').sort().at(-1) ?? '';
      const kept = latest.get(v.CVE);
      if (!kept || revised >= kept.revised) latest.set(v.CVE, { revised, fixes });
    }
  }

  const truth: Truth = new Map();
  for (const [cve, { fixes }] of latest) {
    for (const [product, f] of fixes) {
      if (!truth.has(product)) truth.set(product, new Map());
      truth.get(product)!.set(cve, f);
    }
  }
  return truth;
}

/** The builds of a product only hotpatch updates have. */
function hotpatchOnly(cves: Map<string, CveFixes>): Set<string> {
  const regular = new Set([...cves.values()].flatMap(f => f.regular.map(r => r.to.join('.'))));
  return new Set([...cves.values()].flatMap(f => f.hotpatch.map(h => h.join('.'))).filter(b => !regular.has(b)));
}

function expectedCves(cves: Map<string, CveFixes>, build: Build, onHotpatch: boolean): Set<string> {
  const result = new Set<string>();
  for (const [cve, f] of cves) {
    if (!f.regular.some(r => compare(r.from, build) <= 0 && compare(build, r.to) < 0)) continue;
    if (onHotpatch && f.hotpatch.some(h => compare(h, build) <= 0)) continue;
    result.add(cve);
  }
  return result;
}

async function search(baseUrl: string, product: string, version: string): Promise<Set<string>> {
  const headers: Record<string, string> = process.env.API_KEY ? { 'x-api-key': process.env.API_KEY } : {};
  const results = await queryAllPages(async offset => {
    for (;;) {
      const res = await axios.get<{ results: { externalId: string; cveId?: string; sources: string[] }[] }>(
        `${baseUrl}/api/v1/vulnerabilities/search`,
        {
          params: { package: product, version, ecosystem: 'advisory', limit: PAGE_SIZE, offset },
          headers, timeout: 120_000, validateStatus: s => s === 200 || s === 429,
        },
      );
      if (res.status === 200) return res.data.results;
      await new Promise(r => setTimeout(r, (Number(res.headers['retry-after']) || 5) * 1000));
    }
  }, PAGE_SIZE);
  return filterBySource(results, TARGET_SOURCE);
}

function groupOf(product: string): string {
  if (product.startsWith('Microsoft .NET Framework')) return '.NET Framework';
  return product.replace(/ \(Server Core installation\)$/, '').replace(/^Microsoft /, '');
}

async function main() {
  const [, , onlyProduct, onlyVersion] = process.argv;
  if (!!onlyProduct !== !!onlyVersion) {
    console.error('Usage: pnpm validate:msrc [product build]');
    process.exit(1);
  }
  const baseUrl = process.env.API_BASE_URL ?? 'http://localhost:5000';
  const truth = await fetchTruth();

  const points: { product: string; version: string; reason: string }[] = [];
  for (const [product, cves] of truth) {
    if (onlyProduct) continue;
    const seen = new Map<string, string>();
    for (const f of cves.values()) {
      for (const r of f.regular) {
        seen.set(r.to.join('.'), 'fix build');
        const below = before(r.to).join('.');
        if (!seen.has(below)) seen.set(below, 'just below a fix build');
      }
    }
    for (const b of hotpatchOnly(cves)) seen.set(b, 'hotpatch build');
    for (const [version, reason] of seen) points.push({ product, version, reason });
  }
  if (onlyProduct) {
    if (!truth.has(onlyProduct) || !parseBuild(onlyVersion)) {
      console.error(`Unknown product or build. Products:\n  ${[...truth.keys()].sort().join('\n  ')}`);
      process.exit(1);
    }
    points.push({ product: onlyProduct, version: onlyVersion, reason: 'asked for' });
  }
  console.log(`Checking ${points.length} (product, build) points...`);

  const hotpatch = new Map([...truth].map(([product, cves]) => [product, hotpatchOnly(cves)]));
  const groups = new Map<string, SweepEntry[]>();
  await mapWithConcurrency(points, CONCURRENCY, async ({ product, version, reason }) => {
    const expected = expectedCves(truth.get(product)!, parseBuild(version)!, hotpatch.get(product)!.has(version));
    const { tp, fp, fn } = diffSets(expected, await search(baseUrl, product, version));
    const entry: SweepEntry = {
      version: `${product}@${version}`, reasons: [reason],
      tp: tp.length, fp: fp.length, fn: fn.length, fpDetail: fp, fnDetail: fn,
    };
    const group = groupOf(product);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group)!.push(entry);
  });

  for (const [group, entries] of [...groups].sort(([a], [b]) => a.localeCompare(b))) {
    printSweepReport(group, entries, aggregateSweep(entries), 'every fix build, the build below it, and hotpatch builds');
  }
}

main().catch(err => {
  // The message only: a failed request's error object carries the API key in its headers.
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
