import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { logger } from '../utils/logger.js';
import { prisma } from '../db/client.js';
import { createManyChunked } from '../db/bulk-insert.js';
import { normalizeVersion } from '../utils/version.js';
import {
  type CnaTexts,
  type CveRecord,
  type DropReason,
  type GitHubRelease,
  type ParsedCveRecord,
  type SsvcAssessment,
  cveIdOf,
  downloadZip,
  downloadToFile,
  findDeltaBundles,
  findFullBundle,
  listReleases,
  listReleasesSince,
  parseCnaTexts,
  parseCveRecord,
  parseSsvc,
  recordsFromZip,
  recordsFromBundle,
} from './cna-fetcher.js';
import type { Prisma } from '@prisma/client';

/**
 * Store one parsed CVE Record's CNA-declared affected products.
 *
 * Master linking follows importAdvisoryData()'s conservative rule: link to the
 * CVE-keyed master when it exists, create a bare placeholder when it does not,
 * and never overwrite an existing master's severity/CVSS/summary -- NVD stays
 * the authoritative source for those.
 */
export async function importCnaRecord(parsed: ParsedCveRecord): Promise<'inserted' | 'updated'> {
  return prisma.$transaction(async (tx) => {
    const existingMaster = await tx.vulnerability.findUnique({
      where: { cveId: parsed.cveId },
      select: { id: true },
    });
    const masterVulnId = existingMaster
      ? existingMaster.id
      : (await tx.vulnerability.create({
          data: { cveId: parsed.cveId, publishedAt: parsed.datePublished },
          select: { id: true },
        })).id;
    // The record's SSVC and texts are stored first, and make a master with no date when
    // there was none: give it the record's. A date already there is kept.
    if (existingMaster && parsed.datePublished) {
      await tx.vulnerability.updateMany({
        where: { id: masterVulnId, publishedAt: null },
        data: { publishedAt: parsed.datePublished },
      });
    }

    const existing = await tx.cnaVulnerability.findUnique({
      where: { cveId: parsed.cveId },
      select: { id: true },
    });

    const fields = {
      cnaShortName: parsed.cnaShortName,
      datePublished: parsed.datePublished,
      dateUpdated: parsed.dateUpdated,
      rawAffected: (parsed.affected ?? []) as Prisma.InputJsonValue,
      masterVulnId,
    };

    const record = await tx.cnaVulnerability.upsert({
      where: { cveId: parsed.cveId },
      create: { cveId: parsed.cveId, ...fields },
      update: fields,
      select: { id: true },
    });

    await tx.cnaAffectedProduct.deleteMany({ where: { vulnerabilityId: record.id } });

    // One insert per CVE record rather than one per affected row -- a full
    // bundle import writes six figures of these, each previously its own
    // round trip inside this transaction.
    await createManyChunked(
      parsed.rows.map(row => ({
        vulnerabilityId: record.id,
        vendor: row.vendor,
        product: row.product,
        packageName: row.packageName ?? null,
        versionType: row.versionType ?? null,
        versionStart: row.versionStart ?? null,
        versionEnd: row.versionEnd ?? null,
        lastAffected: row.lastAffected ?? null,
        versionStartInt: row.versionStart ? (normalizeVersion(row.versionStart) ?? null) : null,
        versionEndInt: row.versionEnd ? (normalizeVersion(row.versionEnd) ?? null) : null,
        lastAffectedInt: row.lastAffected ? (normalizeVersion(row.lastAffected) ?? null) : null,
        affectedVersions: row.affectedVersions ?? [],
        noFix: row.noFix ?? false,
        hotfixes: row.hotfixes ?? [],
      })),
      chunk => tx.cnaAffectedProduct.createMany({ data: chunk }),
    );

    return existing ? 'updated' : 'inserted';
  });
}

/**
 * Store one CVE's SSVC assessment directly on the Vulnerability master row,
 * the same "flat, 1:1-per-CVE" shape as the existing KEV/EPSS fields --
 * unlike CNA-affected-products, this has no separate table.
 *
 * Runs independently of parseCveRecord()/importCnaRecord(): a record can have
 * a perfectly good CISA-ADP SSVC container while having nothing CNA-affected-
 * products can use (or vice versa), so this must not be gated on that
 * function's success.
 */
export async function importSsvcAssessment(cveId: string, ssvc: SsvcAssessment): Promise<void> {
  await prisma.vulnerability.upsert({
    where: { cveId },
    create: {
      cveId,
      ssvcExploitation: ssvc.exploitation,
      ssvcAutomatable: ssvc.automatable,
      ssvcTechnicalImpact: ssvc.technicalImpact,
      ssvcTimestamp: ssvc.timestamp,
    },
    update: {
      ssvcExploitation: ssvc.exploitation,
      ssvcAutomatable: ssvc.automatable,
      ssvcTechnicalImpact: ssvc.technicalImpact,
      ssvcTimestamp: ssvc.timestamp,
    },
  });
}

/**
 * Store one CVE's CNA workaround and solution text on the master row, the same
 * way as SSVC: for every record, whatever its year and whether or not it has
 * usable affected data. A record without either clears what an earlier
 * revision left, without creating a master row just to hold nothing.
 * Returns whether a row was written.
 */
export async function importCnaTexts(cveId: string, texts: CnaTexts): Promise<boolean> {
  if (texts.workaround || texts.solution) {
    await prisma.vulnerability.upsert({
      where: { cveId },
      create: { cveId, cnaWorkaround: texts.workaround, cnaSolution: texts.solution, cnaProvider: texts.provider },
      update: { cnaWorkaround: texts.workaround, cnaSolution: texts.solution, cnaProvider: texts.provider },
    });
    return true;
  }
  const { count } = await prisma.vulnerability.updateMany({
    where: { cveId, OR: [{ cnaWorkaround: { not: null } }, { cnaSolution: { not: null } }] },
    data: { cnaWorkaround: null, cnaSolution: null, cnaProvider: null },
  });
  return count > 0;
}

function cveYear(cveId: string): string | undefined {
  return cveId.match(/^CVE-(\d{4})-/)?.[1];
}

// Recent CVEs are where the NVD CPE gap is worst (roughly half of the last
// year's CVEs have no CPE row at all, against a fifth across all time), and
// older records mostly predate the structured `versions` conventions this
// import relies on. Widen this once the measured value justifies it. Only
// restricts CNA-affected-products storage -- SSVC backfill is unaffected.
export const CNA_BOOTSTRAP_YEARS = ['2025', '2026'];

export interface CnaImportResult {
  scanned: number;
  usable: number;
  inserted: number;
  updated: number;
  pruned: number;
  failed: number;
  rows: number;
  ssvcUpdated: number;
  /** Master rows whose CNA workaround / solution text was written or cleared. */
  textsUpdated: number;
  dropped: Partial<Record<DropReason, number>>;
}

function emptyResult(): CnaImportResult {
  return { scanned: 0, usable: 0, inserted: 0, updated: 0, pruned: 0, failed: 0, rows: 0, ssvcUpdated: 0, textsUpdated: 0, dropped: {} };
}

/**
 * Remove a previously-stored CNA record that no longer has any usable
 * affected data -- a CNA correction, a since-fixed filtering gap being
 * reprocessed, or (via parseCveRecord's REJECTED check) a withdrawn CVE.
 * Deleting CnaVulnerability cascades to its CnaAffectedProduct rows.
 * A no-op (and reported as such) when nothing was stored for this id.
 */
async function pruneCnaRecord(cveId: string): Promise<boolean> {
  const { count } = await prisma.cnaVulnerability.deleteMany({ where: { cveId } });
  return count > 0;
}

function mergeDropped(into: CnaImportResult, from: Partial<Record<DropReason, number>>): void {
  for (const [reason, count] of Object.entries(from)) {
    const key = reason as DropReason;
    into.dropped[key] = (into.dropped[key] ?? 0) + count;
  }
}

/**
 * Parse, filter and store a stream of CVE Records.
 *
 * `cnaYears`, when given, restricts CNA-affected-products storage to CVE ids
 * in those years (bootstrapCna()'s existing scope decision -- older records
 * predate the structured `versions` conventions that feature relies on).
 * SSVC has no such dependency and is always attempted for every record,
 * regardless of this filter, so passing `cnaYears` costs nothing beyond what
 * decompressing/parsing the full bundle already costs.
 */
export async function importCveRecords(records: Iterable<CveRecord> | AsyncIterable<CveRecord>, cnaYears: Set<string> | null = null): Promise<CnaImportResult> {
  const result = emptyResult();

  for await (const record of records) {
    result.scanned++;
    const cveId = cveIdOf(record);

    const ssvc = parseSsvc(record);
    if (ssvc && cveId) {
      try {
        await importSsvcAssessment(cveId, ssvc);
        result.ssvcUpdated++;
      } catch (err) {
        result.failed++;
        logger.error({ err, cveId }, 'Failed to import SSVC assessment');
      }
    }

    if (cveId) {
      try {
        if (await importCnaTexts(cveId, parseCnaTexts(record))) result.textsUpdated++;
      } catch (err) {
        result.failed++;
        logger.error({ err, cveId }, 'Failed to import CNA workaround and solution');
      }
    }

    if (cnaYears) {
      const year = cveId ? cveYear(cveId) : undefined;
      if (!year || !cnaYears.has(year)) continue;
    }

    const parsed = parseCveRecord(record);

    if (!parsed) {
      // Not just "no id at all": also the case where a CVE that previously had
      // usable rows (an earlier, looser import; a CNA correction) has none now.
      // Leaving its old rows in place would make the DB richer than the data
      // actually justifies -- see pruneCnaRecord()'s doc comment.
      if (cveId) {
        try {
          if (await pruneCnaRecord(cveId)) result.pruned++;
        } catch (err) {
          result.failed++;
          logger.error({ err, cveId }, 'Failed to prune stale CNA record');
        }
      }
      continue;
    }

    mergeDropped(result, parsed.dropped);
    result.usable++;
    result.rows += parsed.rows.length;
    try {
      const outcome = await importCnaRecord(parsed);
      if (outcome === 'inserted') result.inserted++;
      else result.updated++;
    } catch (err) {
      result.failed++;
      logger.error({ err, cveId: parsed.cveId }, 'Failed to import CNA record');
    }
    if (result.scanned % 5000 === 0) {
      logger.info({ scanned: result.scanned, usable: result.usable, rows: result.rows }, 'CNA import progress');
    }
  }

  return result;
}

/**
 * One-time bootstrap from the full bundle. CNA-affected-products storage is
 * restricted to `years`, but SSVC has no such restriction and is backfilled
 * for every record in the bundle -- see importCveRecords()'s doc comment.
 *
 * Deliberately scans every record (no year filter at the zip level) rather
 * than filtering to `years` there and only that: the ~600MB download is paid
 * either way, so restricting the zip-level scan would silently drop SSVC
 * backfill for the years it excludes instead of just skipping CNA-affected-
 * products for them.
 *
 * The full bundle is ~600MB, so this is deliberately not the routine path --
 * importCnaDelta() handles everything after the first run.
 */
export async function bootstrapCna(years: string[]): Promise<CnaImportResult> {
  const asset = findFullBundle(await listReleases(10));
  if (!asset) throw new Error('No full CVE bundle found in recent cvelistV5 releases');

  logger.info({ asset: asset.name, sizeMB: Math.round(asset.size / 1e6), years }, 'Downloading full CVE bundle');
  // On disk, not in memory: the bundle is 650 MB and the archive inside it as much again.
  const dir = await mkdtemp(path.join(os.tmpdir(), 'heretix-cna-'));
  try {
    const file = path.join(dir, 'full.zip');
    await downloadToFile(asset.browser_download_url, file, 30 * 60 * 1000);
    logger.info('Full CVE bundle downloaded, importing');
    return await importCveRecords(recordsFromBundle(file, null, dir), new Set(years));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/**
 * The delta bundles published since `since`, or an error when the release list says
 * something is wrong. The CVE Program publishes a release every hour, so an empty list,
 * or releases with no delta bundle among them (a renamed asset), would otherwise be a
 * completed run that imported nothing and moved the cursor past what it missed.
 */
export function deltaBundlesOrThrow(releases: GitHubRelease[], since: Date): ReturnType<typeof findDeltaBundles> {
  if (!Array.isArray(releases) || releases.length === 0) {
    throw new Error('cvelistV5 lists no releases -- GitHub may be refusing requests (rate limit) or the repository has moved');
  }
  const assets = findDeltaBundles(releases, since);
  const newer = releases.filter((r) => new Date(r.published_at) > since).length;
  if (newer > 0 && assets.length === 0) {
    throw new Error(`cvelistV5 has ${newer} release(s) since ${since.toISOString()} but no delta bundle among them -- the asset naming may have changed`);
  }
  return assets;
}

/** Past this a delta reads more than it saves, and the full bundle is the way to catch up. */
const MAX_DELTA_DAYS = 31;

/**
 * Incremental import: the delta bundles published since `since`.
 *
 * Overlap is harmless -- importCnaRecord() upserts. Years are not filtered
 * here: a delta only contains recently changed records, and an older CVE being
 * revised now is exactly as worth storing.
 */
export async function importCnaDelta(since: Date): Promise<CnaImportResult> {
  if (Date.now() - since.getTime() > MAX_DELTA_DAYS * 24 * 60 * 60 * 1000) {
    throw new Error(`CVE Records were last read more than ${MAX_DELTA_DAYS - 1} days ago (${since.toISOString()}), too long for the delta bundles: ` +
      'press Full reload on the CVE Record row of the dashboard, or run pnpm import:cna --bootstrap');
  }
  const assets = deltaBundlesOrThrow(await listReleasesSince(since), since);
  logger.info({ since: since.toISOString(), bundles: assets.length }, 'Importing CNA delta bundles');

  const total = emptyResult();
  for (const asset of assets) {
    const zip = await downloadZip(asset.browser_download_url, 5 * 60 * 1000);
    const result = await importCveRecords(recordsFromZip(zip, null));
    total.scanned += result.scanned;
    total.usable += result.usable;
    total.inserted += result.inserted;
    total.updated += result.updated;
    total.pruned += result.pruned;
    total.failed += result.failed;
    total.rows += result.rows;
    total.ssvcUpdated += result.ssvcUpdated;
    total.textsUpdated += result.textsUpdated;
    mergeDropped(total, result.dropped);
  }

  return total;
}
