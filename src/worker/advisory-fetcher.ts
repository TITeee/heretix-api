import { prisma } from '../db/client.js';
import { createManyChunked } from '../db/bulk-insert.js';
import { encodeAdvisoryVersion } from '../utils/advisory-version.js';
import type { FixStatus } from '../utils/fix-status.js';
import { logger } from '../utils/logger.js';
import type { Prisma } from '@prisma/client';

// ─── Common Interfaces ────────────────────────────────────────

export interface NormalizedAdvisory {
  externalId: string;              // "FG-IR-24-001", "K000138242", "cisco-sa-xxxx"
  cveId?: string;                  // Associated CVE ID (if any)
  summary?: string;
  description?: string;
  severity?: string;
  cvssScore?: number;
  cvssVector?: string;
  url?: string;                    // Original advisory URL
  workaround?: string;             // Mitigation
  solution?: string;               // Fix details
  publishedAt?: Date;
  // The distro's own rating of this CVE, verbatim (Red Hat's per-CVE impact).
  // See VulnerabilityResult.distroPriority.
  distroPriority?: string;
  // The vendor's name for the part of the product affected (MSRC's tag).
  // See AdvisoryVulnerability.component.
  component?: string;
  affectedProducts: Array<{
    vendor: string;                // "fortinet", "f5", "cisco", etc.
    product: string;               // "FortiOS", "BIG-IP", etc.
    versionStart?: string;         // First affected version (inclusive)
    versionEnd?: string;           // Last affected version (exclusive)
    lastAffected?: string;         // Last affected version (inclusive)
    versionFixed?: string;         // Fixed version (first non-affected)
    affectedVersions?: string[];   // Non-semver: list of individual versions
    patchAvailable?: boolean;
    // Why there is no fix (utils/fix-status.ts) -- set only by sources that say.
    fixStatus?: FixStatus;
    fixStatusDetail?: string | null;
    // Newest fixed build per minor-release stream, on an unfixed row bounded
    // by versionEnd (Red Hat VEX). See AdvisoryAffectedProduct.streamFixes.
    streamFixes?: string[];
  }>;
  // The fetcher could not read the products this run (a detail page that failed to
  // load): an advisory already stored keeps the affected products it has, and
  // affectedProducts is used only for one seen for the first time.
  keepAffectedProducts?: boolean;
  rawData: unknown;
}

export interface AdvisoryFetcher {
  /** Data source identifier ("fortinet", "f5", "cisco", etc.) */
  source(): string;
  /** Fetch advisories and return them in normalized form */
  fetch(): Promise<NormalizedAdvisory[]>;
  /**
   * Whether this configured instance's fetch() returns the *complete* current
   * set of advisories for this source (a full re-scrape/full-archive fetch),
   * as opposed to a partial recent window (e.g. an RSS "latest" mode). Only
   * complete snapshots are safe input for stale-advisory pruning in
   * runAdvisoryFetcher() — pruning against a partial window would delete
   * perfectly valid advisories that just fall outside it.
   */
  isCompleteSnapshot(): boolean;
  /**
   * Count of individual items (advisory detail pages, CSAF documents, etc.)
   * this fetcher's most recent fetch() call failed to retrieve or parse, for
   * fetchers that loop over many per-item HTTP requests and catch failures
   * per-item rather than letting one bad request abort the whole run.
   * Without this, those failures are invisible outside a log line: fetch()
   * simply returns whatever succeeded, runAdvisoryFetcher()'s `total` reflects
   * only the survivors, and CollectionJob shows a "completed" run with a
   * quietly shrinking count — indistinguishable from the vendor just
   * publishing fewer advisories that day. Optional because fetchers that
   * issue a single request (or that intentionally let a failure propagate
   * and fail the whole run, e.g. nginx/apache) have nothing to report here.
   */
  fetchFailedCount?(): number;
  /**
   * What this run did and left out, by reason (counts), for fetchers whose feed has entries they
   * deliberately or unavoidably do not turn into rows, or that read a second source per advisory
   * (Check Point's articles). Shown in the job's result, so a new wording of the feed that nothing
   * reads is seen as a number that moved, not as a quiet dip.
   */
  runReport?(): Record<string, number>;
  /**
   * The one vendor this instance writes into affectedProducts, when other instances
   * of the same source write other vendors' rows under the same advisory ids. Red
   * Hat's RHEL 8 and RHEL 9 feeds are read by two jobs under one source, and one
   * RHSA can fix both releases: each job then replaces and prunes only its own
   * release's rows, where it would otherwise delete the other release's.
   */
  vendorScope?(): string;
}

// ─── Import Functions ─────────────────────────────────────────

/**
 * Save advisory data to the AdvisoryVulnerability table
 * Vendor is identified by the source field
 */
export async function importAdvisoryData(
  adv: NormalizedAdvisory,
  source: string,
  vendorScope?: string,
): Promise<'inserted' | 'updated'> {
  logger.info({ externalId: adv.externalId, source }, 'Importing advisory');

  return prisma.$transaction(async (tx) => {
    // ─── Step 1: Link to Vulnerability master table ───────────
    //
    // Priority rules:
    //   cveId present  → prefer NVD data; if record exists, link only;
    //                    otherwise create a placeholder from advisory data (overwritten at NVD import time)
    //   cveId absent   → manage master by advisoryId (advisory is the sole source)

    const masterFields = {
      severity:    adv.severity    ?? null,
      cvssScore:   adv.cvssScore   ?? null,
      cvssVector:  adv.cvssVector  ?? null,
      summary:     adv.summary     ?? null,
      publishedAt: adv.publishedAt ?? null,
    };

    let masterVulnId: string;

    if (adv.cveId) {
      // CVE present: find and link existing record; create placeholder from advisory data if absent
      const existingMaster = await tx.vulnerability.findUnique({
        where: { cveId: adv.cveId },
        select: { id: true },
      });
      if (existingMaster) {
        masterVulnId = existingMaster.id;
      } else {
        const created = await tx.vulnerability.create({
          data: { cveId: adv.cveId, ...masterFields },
          select: { id: true },
        });
        masterVulnId = created.id;
      }
    } else {
      // No CVE: upsert by advisoryId (advisory is the sole source)
      const master = await tx.vulnerability.upsert({
        where:  { advisoryId: adv.externalId },
        create: { advisoryId: adv.externalId, ...masterFields },
        update: masterFields,
        select: { id: true },
      });
      masterVulnId = master.id;
    }

    // ─── Step 2: Upsert AdvisoryVulnerability ────────────────────
    const existing = await tx.advisoryVulnerability.findUnique({
      where: { source_externalId: { source, externalId: adv.externalId } },
      select: { id: true, masterVulnId: true },
    });

    // Clean up an orphaned master row when a CVE is assigned to an advisory that
    // previously had none. This row links to an advisoryId-keyed placeholder
    // master (no cveId/osvId); now that a CVE exists it should link to the
    // cveId-keyed master instead. Left in place, isCompleteSnapshot() pruning
    // would eventually remove the AdvisoryVulnerability row that references it,
    // but the placeholder master itself has no such mechanism and accumulates.
    //
    // Deleting it here is safe because it no longer needs to keep answering to its
    // own advisoryId: GET /vulnerabilities/:id falls back to
    // AdvisoryVulnerability.externalId (which never changes) when no master row
    // matches directly, so a lookup by the advisory's own id keeps resolving —
    // through the surviving CVE-keyed master — after this placeholder is gone.
    if (adv.cveId && existing?.masterVulnId && existing.masterVulnId !== masterVulnId) {
      const oldMasterId = existing.masterVulnId;
      const oldMaster = await tx.vulnerability.findUnique({
        where: { id: oldMasterId },
        select: { cveId: true, osvId: true },
      });
      if (oldMaster && !oldMaster.cveId && !oldMaster.osvId) {
        await tx.advisoryVulnerability.updateMany({ where: { masterVulnId: oldMasterId }, data: { masterVulnId } });
        await tx.oSVVulnerability.updateMany({ where: { masterVulnId: oldMasterId }, data: { masterVulnId } });
        await tx.vulnerability.delete({ where: { id: oldMasterId } });
      }
    }

    const advisory = await tx.advisoryVulnerability.upsert({
      where: { source_externalId: { source, externalId: adv.externalId } },
      create: {
        source,
        externalId: adv.externalId,
        cveId: adv.cveId ?? null,
        rawData: adv.rawData as Prisma.InputJsonValue,
        severity: adv.severity ?? null,
        cvssScore: adv.cvssScore ?? null,
        cvssVector: adv.cvssVector ?? null,
        distroPriority: adv.distroPriority ?? null,
        component: adv.component ?? null,
        summary: adv.summary ?? null,
        description: adv.description ?? null,
        url: adv.url ?? null,
        workaround: adv.workaround ?? null,
        solution: adv.solution ?? null,
        publishedAt: adv.publishedAt ?? null,
        masterVulnId,
      },
      update: {
        cveId: adv.cveId ?? null,
        rawData: adv.rawData as Prisma.InputJsonValue,
        severity: adv.severity ?? null,
        cvssScore: adv.cvssScore ?? null,
        cvssVector: adv.cvssVector ?? null,
        distroPriority: adv.distroPriority ?? null,
        component: adv.component ?? null,
        summary: adv.summary ?? null,
        description: adv.description ?? null,
        url: adv.url ?? null,
        workaround: adv.workaround ?? null,
        solution: adv.solution ?? null,
        masterVulnId,
        missingRunCount: 0,
      },
    });

    if (existing && adv.keepAffectedProducts) return 'updated';

    // Delete existing affected products (only this fetcher's vendor's: see vendorScope())
    await tx.advisoryAffectedProduct.deleteMany({
      where: { advisoryId: advisory.id, ...(vendorScope ? { vendor: vendorScope } : {}) },
    });

    // One insert for the whole advisory rather than one per product: a single
    // vendor advisory routinely carries hundreds of rows, and every one of
    // them was a separate round trip inside this transaction.
    const productRows: Prisma.AdvisoryAffectedProductCreateManyInput[] = adv.affectedProducts.map(prod => {
      // versionFixed has the same exclusive-upper-bound semantics as versionEnd:
      // "fixed in X.Y.Z" means versions < X.Y.Z are affected → use as fallback for range queries.
      const effectiveVersionEnd = prod.versionEnd ?? prod.versionFixed;
      const vendor = prod.vendor.trim();
      const encode = (v: string | undefined) => (v ? encodeAdvisoryVersion(vendor, v) : null);
      return {
        advisoryId: advisory.id,
        vendor,
        product: prod.product.trim(),
        versionStart: prod.versionStart ?? null,
        versionEnd: prod.versionEnd ?? null,
        versionFixed: prod.versionFixed ?? null,
        lastAffected: prod.lastAffected ?? null,
        versionStartInt: encode(prod.versionStart),
        versionEndInt: encode(effectiveVersionEnd),
        lastAffectedInt: encode(prod.lastAffected),
        affectedVersions: prod.affectedVersions ?? [],
        patchAvailable: prod.patchAvailable ?? null,
        fixStatus: prod.fixStatus ?? null,
        fixStatusDetail: prod.fixStatusDetail ?? null,
        streamFixes: prod.streamFixes ?? [],
      };
    });

    await createManyChunked(productRows, chunk => tx.advisoryAffectedProduct.createMany({ data: chunk }));

    return existing ? 'updated' : 'inserted';
  });
}

// Number of consecutive full-snapshot runs an advisory may be absent from
// the source before it's treated as genuinely retracted rather than a
// transient scrape hiccup.
const PRUNE_THRESHOLD = 3;

/**
 * For full-snapshot fetchers, find advisories present in the DB for this
 * source but absent from the latest fetch (retracted/corrected upstream, or
 * missed by a transient scrape issue). Missing entries get PRUNE_THRESHOLD
 * consecutive chances to reappear before being hard-deleted.
 * AdvisoryAffectedProduct rows cascade automatically; the linked master
 * Vulnerability row is also removed if it was solely managed by this
 * advisory (advisoryId-keyed, no cveId/osvId — see importAdvisoryData) and
 * no other AdvisoryVulnerability still references it.
 */
async function pruneStaleAdvisories(
  source: string,
  seenExternalIds: Set<string>,
  vendorScope?: string,
): Promise<{ deleted: number; warned: number }> {
  // Diff in application code rather than a SQL `externalId NOT IN (...)` —
  // large full-snapshot sources (Red Hat, Oracle Linux) can have tens of
  // thousands of seen externalIds in one run, and binding that many
  // parameters into a single query exceeds the driver's parameter limit
  // (Prisma P2029). A plain per-source SELECT has exactly one parameter
  // regardless of table size.
  const existing = await prisma.advisoryVulnerability.findMany({
    // With a vendor scope, only the advisories that hold this fetcher's rows are its own.
    where: { source, ...(vendorScope ? { affectedProducts: { some: { vendor: vendorScope } } } : {}) },
    select: {
      id: true,
      externalId: true,
      missingRunCount: true,
      masterVulnId: true,
      masterVuln: { select: { id: true, cveId: true, osvId: true } },
    },
  });
  const missing = existing.filter(row => !seenExternalIds.has(row.externalId));

  let deleted = 0;
  let warned = 0;

  for (const row of missing) {
    // Another release still lists this advisory: only this release's rows go, at once.
    // Its runs keep the advisory's miss counter at zero, so the count could not be used.
    if (vendorScope) {
      const others = await prisma.advisoryAffectedProduct.count({
        where: { advisoryId: row.id, vendor: { not: vendorScope } },
      });
      if (others > 0) {
        await prisma.advisoryAffectedProduct.deleteMany({ where: { advisoryId: row.id, vendor: vendorScope } });
        logger.warn({ source, externalId: row.externalId, vendor: vendorScope }, 'Removed rows of an advisory no longer listed for this vendor');
        continue;
      }
    }
    if (row.missingRunCount + 1 < PRUNE_THRESHOLD) {
      await prisma.advisoryVulnerability.update({
        where: { id: row.id },
        data: { missingRunCount: { increment: 1 } },
      });
      warned++;
      continue;
    }

    await prisma.$transaction(async (tx) => {
      await tx.advisoryVulnerability.delete({ where: { id: row.id } });

      // Clean up the master row only if this advisory was its sole owner
      // (no cveId/osvId means it was created purely via advisoryId upsert).
      if (row.masterVuln && !row.masterVuln.cveId && !row.masterVuln.osvId) {
        const stillReferenced = await tx.advisoryVulnerability.count({
          where: { masterVulnId: row.masterVuln.id },
        });
        if (stillReferenced === 0) {
          await tx.vulnerability.delete({ where: { id: row.masterVuln.id } });
        }
      }
    });
    logger.warn({ source, externalId: row.externalId }, 'Pruned stale advisory (missing from source for consecutive runs)');
    deleted++;
  }

  return { deleted, warned };
}

/**
 * Run fetch and import in one step using an AdvisoryFetcher.
 *
 * Throws, after importing what was read, when the fetch returned nothing or when
 * as many items failed to fetch as were read: either is recorded as a failed job
 * rather than a completed one with a small count, which looks like a quiet day.
 */
export async function runAdvisoryFetcher(fetcher: AdvisoryFetcher): Promise<{
  total: number;
  succeeded: number;
  inserted: number;
  updated: number;
  failed: number;
  fetchFailed: number;
  pruned: number;
  report?: Record<string, number>;
}> {
  const source = fetcher.source();
  const vendorScope = fetcher.vendorScope?.();
  logger.info({ source, vendorScope }, 'Running advisory fetcher');

  const advisories = await fetcher.fetch();
  // Distinct from `failed` below: this counts items the fetcher itself
  // couldn't retrieve/parse (network error, malformed CSAF, ...) and so
  // never made it into `advisories` at all — see fetchFailedCount()'s doc
  // comment on AdvisoryFetcher for why this needs to be surfaced separately.
  const fetchFailed = fetcher.fetchFailedCount?.() ?? 0;
  let inserted = 0;
  let updated = 0;
  let failed = 0;

  for (const adv of advisories) {
    try {
      const result = await importAdvisoryData(adv, source, vendorScope);
      if (result === 'inserted') inserted++; else updated++;
    } catch (err) {
      failed++;
      logger.error({ err, externalId: adv.externalId, source }, 'Failed to import advisory');
    }
  }

  const succeeded = inserted + updated;

  let pruned = 0;
  if (advisories.length === 0) {
    // A genuine zero-result fetch is indistinguishable here from a scrape/parse
    // bug returning an empty array without throwing — never treat that as
    // "everything was retracted", so nothing is pruned. Nor is it reported as a
    // successful run: no source this runs for legitimately publishes zero
    // advisories, and a "completed, 0 fetched" job is exactly how a changed
    // page layout went unnoticed for weeks (FortinetFetcher, 2026-08 to 2026-09).
    // Throwing lets every caller record the job as failed.
    throw new Error(
      `${source}: fetch returned zero advisories` +
      (fetchFailed > 0 ? ` (${fetchFailed} item(s) failed to fetch)` : ' — the source page or feed format may have changed'),
    );
  } else if (fetchFailed >= advisories.length) {
    // Half or more of what the source lists could not be read: the advisories that were
    // read are kept, but the run is not a success, and nothing is pruned on its word.
    throw new Error(
      `${source}: ${fetchFailed} item(s) failed to fetch and only ${advisories.length} advisories were read` +
      ' — the source may be down, blocking requests, or have changed its format',
    );
  } else if (fetcher.isCompleteSnapshot()) {
    const seenIds = new Set(advisories.map(a => a.externalId));
    ({ deleted: pruned } = await pruneStaleAdvisories(source, seenIds, vendorScope));
  }

  if (fetchFailed > 0) {
    logger.warn({ source, fetchFailed }, 'Some items failed to fetch this run — CollectionJob total is undercounted');
  }
  logger.info({ source, total: advisories.length, succeeded, failed, fetchFailed, pruned }, 'Advisory fetcher completed');
  const report = fetcher.runReport?.();
  return { total: advisories.length, succeeded, inserted, updated, failed, fetchFailed, pruned, ...(report && Object.keys(report).length > 0 && { report }) };
}
