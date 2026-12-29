/**
 * Shared sweep logic for the OSV distro-ecosystem (Ubuntu/Debian/Alpine)
 * accuracy validators.
 *
 * Unlike the vendor OVAL/HTML sources (RHEL, Oracle Linux, Apache, ...),
 * OSV data arrives as already-structured JSON with no scrape/parse step of
 * our own — the imported `OSVAffectedPackage` rows (affectedVersions /
 * introducedVersion / fixedVersion / lastAffectedVersion) already ARE the
 * ground truth, so this reads the DB directly instead of re-fetching
 * anything live.
 *
 * These ecosystems have millions of rows (Ubuntu alone: ~1.9M), several
 * orders of magnitude past what an exhaustive sweep (as used for RHEL/Oracle
 * Linux) can cover — this is a bounded SAMPLE-based spot check instead: N
 * rows with an enumerated `affectedVersions` list (exercises the pre-existing
 * exact-match path) and N rows with only a continuous range and an empty list
 * (exercises the dpkg-range fallback added to fix the ~68% Debian search gap
 * — see search-helpers.ts's isDpkgStyleDistro).
 *
 * Each check is scoped to one specific vulnerability ID rather than a full
 * per-package expected-set comparison (as RHEL/Oracle Linux do) — at this
 * row count, indexing every CVE for every sampled package to build a
 * complete local expected-set is disproportionate to what a spot check needs.
 */
import 'dotenv/config';
import { prisma } from '../../db/client.js';
import { compareDpkgVersions } from '../../utils/dpkg-version.js';
import { bumpRpmVersion as bumpTrailingDigit, mapWithConcurrency, aggregateSweep, printSweepReport, skippedEntry, type SweepEntry } from './accuracy-sweep.js';
import { chunk, requestErrorText, searchBatch, sweepApi, SWEEP_BATCHES } from './sweep-client.js';

const SAMPLE_SIZE = 500;
const POINTS_PER_BATCH = 10; // a kernel has up to 20,000 results

interface Point {
  ecosystem: string;
  packageName: string;
  version: string;
  id: string;
  expectAffected: boolean;
  reason: string;
}

/** Whether any record of this CVE and package still calls the version affected, by a later fix or none at all. */
async function hasLaterFix(cveId: string, ecosystem: string, packageName: string, version: string): Promise<boolean> {
  const rows = await prisma.oSVAffectedPackage.findMany({
    where: { ecosystem, packageName, vulnerability: { cveId } },
    select: { fixedVersion: true, lastAffectedVersion: true, affectedVersions: true },
  });
  return rows.some(r => r.affectedVersions.includes(version) ||
    (r.fixedVersion ? compareDpkgVersions(version, r.fixedVersion) < 0
      : r.lastAffectedVersion ? compareDpkgVersions(version, r.lastAffectedVersion) <= 0 : r.affectedVersions.length === 0));
}

async function sampleExactMatchPoints(ecosystemPrefix: string): Promise<Point[]> {
  const rows = await prisma.oSVAffectedPackage.findMany({
    where: { ecosystem: { startsWith: ecosystemPrefix }, NOT: { affectedVersions: { equals: [] } } },
    include: { vulnerability: { select: { osvId: true, cveId: true } } },
    take: SAMPLE_SIZE,
  });

  const points: Point[] = [];
  for (const row of rows) {
    const id = row.vulnerability.cveId ?? row.vulnerability.osvId;
    const version = row.affectedVersions[0];
    if (!id || !version) continue;
    points.push({
      ecosystem: row.ecosystem,
      packageName: row.packageName,
      version,
      id,
      expectAffected: true,
      reason: `${id}: enumerated affectedVersions entry (expect affected)`,
    });
  }
  return points;
}

async function sampleRangeOnlyPoints(ecosystemPrefix: string): Promise<Point[]> {
  const rows = await prisma.oSVAffectedPackage.findMany({
    where: {
      ecosystem: { startsWith: ecosystemPrefix },
      affectedVersions: { equals: [] },
      OR: [
        { introducedVersion: { not: null } },
        { fixedVersion: { not: null } },
        { lastAffectedVersion: { not: null } },
      ],
    },
    include: { vulnerability: { select: { osvId: true, cveId: true } } },
    take: SAMPLE_SIZE,
  });

  const points: Point[] = [];
  for (const row of rows) {
    const id = row.vulnerability.cveId ?? row.vulnerability.osvId;
    if (!id) continue;
    const { ecosystem, packageName, fixedVersion, lastAffectedVersion } = row;
    // Another record of the same CVE can name a later fix (Ubuntu's USN-4754-3 beside
    // UBUNTU-CVE-2019-17514): the version is then rightly reported by that one.
    const fixedLater = (version: string) => row.vulnerability.cveId
      ? hasLaterFix(row.vulnerability.cveId, ecosystem, packageName, version)
      : Promise.resolve(false);

    if (fixedVersion) {
      if (!await fixedLater(fixedVersion)) points.push({ ecosystem, packageName, version: fixedVersion, id, expectAffected: false, reason: `${id}: fixed exact (expect NOT affected)` });
      const before = bumpTrailingDigit(fixedVersion, -1);
      if (before) points.push({ ecosystem, packageName, version: before, id, expectAffected: true, reason: `${id}: fixed-1 (expect affected)` });
    } else if (lastAffectedVersion) {
      points.push({ ecosystem, packageName, version: lastAffectedVersion, id, expectAffected: true, reason: `${id}: lastAffected exact (expect affected)` });
      const after = bumpTrailingDigit(lastAffectedVersion, 1);
      if (after && !await fixedLater(after)) points.push({ ecosystem, packageName, version: after, id, expectAffected: false, reason: `${id}: lastAffected+1 (expect NOT affected)` });
    }
  }
  return points;
}

export async function runOsvDistroSweep(ecosystemPrefix: string, label: string): Promise<void> {
  const baseUrl = process.env.API_BASE_URL ?? 'http://localhost:5000';

  console.log(`Sampling ${label} rows from the DB (ground truth = our own imported OSV data, no live re-fetch)...`);
  const [exactPoints, rangePoints] = await Promise.all([
    sampleExactMatchPoints(ecosystemPrefix),
    sampleRangeOnlyPoints(ecosystemPrefix),
  ]);
  const points = [...exactPoints, ...rangePoints];
  console.log(`Sampled ${exactPoints.length} exact-match points and ${rangePoints.length} dpkg-range-fallback points (${points.length} total)...`);

  let done = 0;
  const parts = await mapWithConcurrency(chunk(points, POINTS_PER_BATCH), SWEEP_BATCHES, async (part): Promise<SweepEntry[]> => {
    const nameOf = (pt: Point) => `${pt.packageName}@${pt.version} (${pt.ecosystem})`;
    const before = done;
    done += part.length;
    if (Math.floor(done / 200) > Math.floor(before / 200)) console.log(`  ...${done}/${points.length}`);
    let answers;
    try {
      answers = await searchBatch(sweepApi(baseUrl), part.map(pt => ({ package: pt.packageName, version: pt.version, ecosystem: pt.ecosystem })));
    } catch (err: unknown) {
      // One failed request shouldn't sink the whole sample: these points are reported as not measured.
      return part.map(pt => skippedEntry(nameOf(pt), [pt.reason], requestErrorText(err)));
    }
    return part.map((pt, i) => {
      const found = answers[i].some(r => r.externalId.toUpperCase() === pt.id.toUpperCase());
      const fp = found && !pt.expectAffected;
      const fn = !found && pt.expectAffected;
      return {
        version: nameOf(pt),
        reasons: [pt.reason],
        tp: found && pt.expectAffected ? 1 : 0,
        fp: fp ? 1 : 0,
        fn: fn ? 1 : 0,
        fpDetail: fp ? [pt.id] : [],
        fnDetail: fn ? [pt.id] : [],
      };
    });
  });
  const entries = parts.flat();

  printSweepReport(
    label,
    entries,
    aggregateSweep(entries),
    `${SAMPLE_SIZE} exact-match + ${SAMPLE_SIZE} range-fallback rows sampled from the DB, not exhaustive`,
  );

  await prisma.$disconnect();
}
