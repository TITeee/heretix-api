import { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { Prisma } from '@prisma/client';
import { prisma } from '../../db/client.js';
import { ecosystemsWithoutData } from '../../utils/osv-coverage.js';
import { unknownBuilds } from '../../utils/build-coverage.js';
import { normalizeVersion } from '../../utils/version.js';
import { compareRpmVersions } from '../../utils/rpm-version.js';
import { compareDpkgVersions } from '../../utils/dpkg-version.js';
import { parseGoVersion, canonicalGoToolchainVersion } from '../../utils/go-version.js';
import { VENDORS_WITH_OWN_VERSION_ORDER, OWN_VERSION_ORDER_SOURCES, MICROSOFT_VENDOR, encodeAdvisoryVersion } from '../../utils/advisory-version.js';
import { ORACLE_VENDOR } from '../../utils/oracle-version.js';
import { hotpatchClearedAdvisories } from '../../utils/hotpatch.js';
import { type FixStatus, type FixStatusInfo, debianTrackerStatus, ubuntuTrackerStatus } from '../../utils/fix-status.js';
import { parseCPE } from '../../utils/cpe.js';
import { expandProductAliases, oracleProductPrefixes } from '../../config/product-aliases.js';
import { createConcurrencyGate, envInt } from '../concurrency-gate.js';
import { createIndexCache } from '../index-cache.js';
import { clientText } from '../input.js';
import { findCatalogEntry } from '../../config/product-catalog.js';
import { requiredWindowsFeatures } from '../../config/windows-role-features.js';
import { WORDPRESS_VENDOR, isWordPressEcosystem } from '../../utils/wordpress.js';
import { catalogCnaWhere, catalogNvdWhere } from '../../utils/catalog-search.js';
import {
  type VulnerabilityResult,
  dedup,
  versionRangeWhere,
  isDistroEcosystem,
  isDpkgStyleDistro,
  isRpmStyleOsvDistro,
  isLanguageEcosystem,
  isAdvisoryOnlyEcosystem,
  isProductEcosystem,
  cnaVersionWhere,
  normalizeEcosystem,
  canonicalPackageName,
  rpmAdvisoryVendor,
  isBorrowedRedHatModuleBuild,
  matchesBorrowedModuleBuild,
  borrowedFixSourceRank,
  borrowedModuleFix,
  compareBorrowedModuleBuild,
  compareOwnModuleBuild,
  keepsRedHatRebuild,
  matchesDpkgStyleVersion,
  matchesRpmStyleOsvVersion,
  excludeLowPriorityUnfixed,
  dropRowsFixedBySibling,
  distroFixedIds,
  inferModuleStream,
  isOtherStreamFix,
  type InstalledModuleStream,
  isBorrowedRpmEcosystem,
  isBorrowedUnfixedStatement,
  matchesGoVersion,
  compareGoOrEncoded,
  matchesRpmVersionRange,
  fixAboveInstalled,
  orderByEncoding,
  type VersionOrder,
  buildAliases,
  filterBySeverity,
  summaryBudgetChars,
  truncateSummaries,
  batchResultCap,
  keepMostSevere,
  newestFirst,
  BATCH_RESULTS_PER_PACKAGE,
  DISTRO_ECOSYSTEM_PREFIXES,
  RPM_ADVISORY_VENDOR_PREFIXES,
  suggestPrefixVariants,
  suggestVendorVariants,
  escapeLikePattern,
} from '../../utils/search-helpers.js';

/** A batch search ran past BATCH_SEARCH_TIMEOUT_MS. */
class BatchTimeoutError extends Error {}

// Bounds on what a client sends (see clientText).
const NAME_MAX = 256;
const ECOSYSTEM_MAX = 128;

// The source package an installed binary package was built from, as dpkg records it ("Source:
// lvm2 (2.03.31-2)" on dmsetup 2:1.02.205-2) or as apk does (origin). Debian, Ubuntu and Alpine
// advisories name source packages and source versions, so these, when given, are what an
// installed package is matched by on those distros; see searchOSV(). Optional: a client that
// does not send them gets the binary name and version compared, as before.
const sourceFields = {
  sourcePackage: clientText(NAME_MAX).min(1).optional(),
  sourceVersion: clientText(NAME_MAX).min(1).optional(),
};

const searchSchema = z.object({
  package: clientText(NAME_MAX).min(1),
  version: clientText(NAME_MAX).optional(),
  ecosystem: clientText(ECOSYSTEM_MAX).min(1).optional(),
  ...sourceFields,
  // Fastify's query parser only arrays a repeated key (?severity=A&severity=B);
  // a single occurrence (?severity=A) comes through as a bare string, which
  // z.array() alone would reject outright. Accept either shape and normalize.
  severity: z.union([clientText(32), z.array(clientText(32)).max(10)]).optional()
    .transform(v => v === undefined ? undefined : (Array.isArray(v) ? v : [v])),
  limit: z.coerce.number().int().positive().max(500).default(500),
  offset: z.coerce.number().int().nonnegative().default(0),
});

const batchSearchSchema = z.object({
  packages: z.array(z.object({
    package: clientText(NAME_MAX).min(1),
    version: clientText(NAME_MAX).min(1),
    ecosystem: clientText(ECOSYSTEM_MAX).min(1).optional(),
    ...sourceFields,
  })).min(1).max(1000),
  /** Leave out the unfixed findings of low priority (isLowPriorityUnfixed()). */
  excludeUnfixed: z.boolean().optional(),
});

// Fields to select from the master table
const masterSelect = {
  id: true,
  cveId: true,
  osvId: true,
  advisoryId: true,
  severity: true,
  cvssScore: true,
  cvssVector: true,
  summary: true,
  publishedAt: true,
  isKev: true,
  epssScore: true,
  epssPercentile: true,
  kevDateAdded: true,
  ssvcAutomatable: true,
  ssvcTechnicalImpact: true,
} as const;

// Convert master row → VulnerabilityResult
function masterToResult(
  master: {
    id: string;
    cveId: string | null;
    osvId: string | null;
    advisoryId: string | null;
    severity: string | null;
    cvssScore: number | null;
    cvssVector: string | null;
    summary: string | null;
    publishedAt: Date | null;
    isKev: boolean;
    epssScore: number | null;
    epssPercentile: number | null;
    kevDateAdded: Date | null;
    ssvcAutomatable: string | null;
    ssvcTechnicalImpact: string | null;
  },
  approximateMatch: boolean,
  hitSource: string,
  fixedVersion: string | null = null,
  // The id the matching source row carries itself. Unlike externalId it never
  // changes, so it is what lets a consumer follow this finding across a CVE
  // assignment (see VulnerabilityResult.aliases).
  sourceOwnId: string | null = null,
): VulnerabilityResult {
  const primarySource = master.cveId ? 'nvd' : master.osvId ? 'osv' : 'advisory';
  return {
    id: master.id,
    externalId: master.cveId ?? master.osvId ?? master.advisoryId ?? '',
    source: primarySource,
    sources: [hitSource],
    severity: master.severity,
    cvssScore: master.cvssScore,
    cvssVector: master.cvssVector,
    summary: master.summary,
    publishedAt: master.publishedAt,
    approximateMatch,
    isKev: master.isKev,
    epssScore: master.epssScore,
    epssPercentile: master.epssPercentile,
    kevDateAdded: master.kevDateAdded,
    ssvcAutomatable: master.ssvcAutomatable,
    ssvcTechnicalImpact: master.ssvcTechnicalImpact,
    fixedVersion,
    distroPriority: null,
    fixStatus: null,
    fixStatusDetail: null,
    aliases: buildAliases(master, sourceOwnId),
  };
}

// ─── Search Functions ─────────────────────────────────────────

/**
 * Debian builds many binary packages from one source package (e.g. source
 * "gnupg2" -> binaries "gpgv"/"gpg"/"gpgsm"/...). OSVAffectedPackage.packageName
 * for Debian ecosystems is keyed by source name, but a queried packageName is
 * whatever name is actually installed -- usually the binary name. Resolves it
 * to the source name via DebianSourcePackage (populated by
 * debian-sources-fetcher.ts) so both names can be searched; returns null when
 * there's no mapping (not a Debian ecosystem, or the name already is the
 * source name, or the mapping hasn't been imported).
 */
async function resolveDebianSourceName(ecosystem: string, packageName: string): Promise<string | null> {
  if (!ecosystem.startsWith('Debian:')) return null;
  const row = await prisma.debianSourcePackage.findUnique({
    where: { ecosystem_binaryName: { ecosystem, binaryName: packageName } },
    select: { sourceName: true },
  });
  return row?.sourceName ?? null;
}

/**
 * Every spelling of a NuGet package's name in the OSV records. NuGet ids are case-insensitive,
 * and the records themselves write one package in several ways ("jQuery" and "jquery"), so the
 * records of one spelling alone are not all there are. Served by the lower("packageName") index.
 */
async function nugetNameSpellings(packageName: string): Promise<string[]> {
  const rows = await prisma.$queryRaw<{ name: string }[]>`
    SELECT DISTINCT "packageName" AS name FROM "OSVAffectedPackage"
    WHERE lower("packageName") = lower(${packageName}) AND ecosystem = 'NuGet'`;
  return rows.map((r) => r.name);
}

/** The source package of an installed package, when the client knows it (see sourceFields). */
export type SourcePackageRef = { name?: string; version?: string };

/** Orders dotted-number versions by normalizeVersion(); see orderByEncoding(). */
const PLAIN_VERSION_ORDER = orderByEncoding(normalizeVersion, true);

/** Orders the fixes of a vendor advisory feed with a version order of its own; see dedup(). */
const ADVISORY_FIX_ORDERS: ReadonlyMap<string, VersionOrder> = new Map(
  VENDORS_WITH_OWN_VERSION_ORDER.map(vendor => [OWN_VERSION_ORDER_SOURCES[vendor], orderByEncoding(v => encodeAdvisoryVersion(vendor, v))]),
);

/**
 * The module stream an installed AlmaLinux / Rocky Linux module build is of, when its version
 * tells (inferModuleStream()). Rocky Linux is asked with AlmaLinux's advisories beside its own:
 * both rebuild the same streams, and Rocky Linux publishes fewer of them.
 */
async function findModuleStream(packageName: string, version: string, ecosystem: string): Promise<InstalledModuleStream | null> {
  const release = ecosystem.slice(ecosystem.indexOf(':') + 1);
  const rows = await prisma.oSVAffectedPackage.findMany({
    where: { packageName, ecosystem: { in: [...new Set([ecosystem, `AlmaLinux:${release}`])] }, fixedVersion: { not: null } },
    select: { fixedVersion: true, vulnerability: { select: { summary: true } } },
  });
  return inferModuleStream(rows, version);
}

/**
 * The masters of the CVEs that advisories list, by CVE id. An AlmaLinux / Rocky Linux record is
 * one advisory for many CVEs (OSVVulnerability.cveIds), and each is a finding of its own.
 */
async function listedCveMasters(records: { cveIds: string[] }[]) {
  const cveIds = [...new Set(records.flatMap((r) => r.cveIds))];
  if (cveIds.length === 0) return new Map<string, never>();
  const masters = await prisma.vulnerability.findMany({ where: { cveId: { in: cveIds } }, select: masterSelect });
  return new Map(masters.map((m) => [m.cveId!, m]));
}

/** Search master via OSV table */
async function searchOSV(
  packageName: string,
  version: string | undefined,
  versionInt: bigint | null,
  ecosystem: string | undefined,
  source: SourcePackageRef = {},
  // Filled, for an AlmaLinux / Rocky Linux build, with the vulnerabilities its own records call
  // fixed for it (distroFixedIds()), so that Red Hat's borrowed rows are not applied to them.
  distroFixed?: Set<string>,
  // The module stream of an AlmaLinux / Rocky Linux module build, when known (findModuleStream()).
  moduleStream: InstalledModuleStream | null = null,
): Promise<VulnerabilityResult[]> {
  const isDistro = ecosystem ? isDistroEcosystem(ecosystem) : false;
  const isDpkgStyle = !!(ecosystem && isDpkgStyleDistro(ecosystem));
  const useDpkgRangeFallback = !!(version && isDpkgStyle);
  const useRpmRangeFallback = !!(ecosystem && version && isRpmStyleOsvDistro(ecosystem));
  // Go ranges are compared as Go versions, not by the *Int columns, which cannot
  // order pseudo-versions (see go-version.ts). Only when the queried version is one.
  const useGoRange = ecosystem === 'Go' && !!version && parseGoVersion(version) !== null;
  const debianSourceName = ecosystem ? await resolveDebianSourceName(ecosystem, packageName) : null;
  // Debian, Ubuntu and Alpine records name the source package and give source versions. The
  // client's source package joins the names searched (it is the only way to find an Ubuntu or
  // Alpine binary named unlike its source, which DebianSourcePackage does not cover), and its
  // source version is what the records' ranges are compared with: a binary's own version can
  // differ from its source's in epoch or in scheme altogether (dmsetup 2:1.02.205-2 is built
  // from lvm2 2.03.31-2). RPM subpackages carry their source's version, so RPM is left alone.
  const sourceName = isDpkgStyle ? source.name : undefined;
  const matchVersion = isDpkgStyle && source.version ? source.version : version;
  // A client that names the source has said which records apply, so the binary's own name is
  // left out then: it can belong to an unrelated source (the meta package linux-aws is built
  // from linux-meta-aws-7.0, while linux-aws is the 6.8-series kernel source).
  const spellings = ecosystem === 'NuGet' ? await nugetNameSpellings(packageName) : [];
  const names = [...new Set([sourceName ? null : packageName, debianSourceName, sourceName, ...spellings].filter((n): n is string => !!n))];
  const packageNameFilter = names.length > 1 ? { in: names } : names[0];

  const ecosystemFilter = ecosystem
    ? { ecosystem: { startsWith: escapeLikePattern(ecosystem) } }
    : { NOT: { OR: DISTRO_ECOSYSTEM_PREFIXES.map(p => ({ ecosystem: { startsWith: p } })) } };

  // distro ecosystem: exact match against the versions field
  // upstream ecosystem: semver range comparison (as before)
  let versionFilter: object;
  let approximate: boolean;
  if (isDistro) {
    approximate = false;
    // When a range fallback applies (dpkg- or RPM-style), the DB-level filter
    // is dropped entirely (fetch by ecosystem+package only, then filter in JS
    // below) — an exact-match-only DB filter would incorrectly exclude rows
    // that only match via range.
    versionFilter = version && !useDpkgRangeFallback && !useRpmRangeFallback
      ? { affectedVersions: { has: version } }
      : {};
  } else if (useGoRange) {
    // Fetched by package only, then filtered in JS below, like the distro fallbacks.
    approximate = false;
    versionFilter = {};
  } else {
    approximate = versionInt === null;
    if (versionInt !== null) {
      versionFilter = {
        OR: [
          // Standard semver/ecosystem entries: range comparison (preserves existing behaviour)
          { versionType: { not: 'versions' }, ...versionRangeWhere(versionInt) },
          // Versions-only entries (MAL etc.): exact match against the versions list
          { versionType: 'versions', affectedVersions: { has: version } },
        ],
      };
    } else {
      versionFilter = {};
    }
  }

  const allRows = await prisma.oSVAffectedPackage.findMany({
    where: { ...ecosystemFilter, packageName: packageNameFilter, ...versionFilter },
    include: {
      vulnerability: {
        select: {
          masterVulnId: true,
          masterVuln: { select: masterSelect },
          // fallback when masterVuln is null
          id: true,
          osvId: true,
          cveId: true,
          cveIds: true,
          severity: true,
          cvssScore: true,
          distroPriority: true,
          summary: true,
          publishedAt: true,
        },
      },
    },
  });

  // Module streams of one package sit side by side, each with its own fixes: a postgresql:16 fix
  // is not an update for a postgresql:15 build.
  const rows = moduleStream ? allRows.filter(r => !isOtherStreamFix(r, moduleStream)) : allRows;

  const filteredRows = useDpkgRangeFallback
    ? rows.filter(r => matchesDpkgStyleVersion(r, matchVersion!))
    : useRpmRangeFallback
      ? (() => {
          const moduleAware = isBorrowedRedHatModuleBuild(ecosystem, version);
          return dropRowsFixedBySibling(
            rows.filter(r => matchesRpmStyleOsvVersion(r, version!, moduleAware)),
            rows,
            version!,
            moduleAware ? compareOwnModuleBuild : compareRpmVersions,
          );
        })()
      : useGoRange
        ? rows.filter(r => (r.versionType === 'versions' ? r.affectedVersions.includes(version!) : matchesGoVersion(r, version!)))
        : rows;

  if (distroFixed && useRpmRangeFallback && isBorrowedRpmEcosystem(ecosystem)) {
    for (const id of distroFixedIds(rows, version!, isBorrowedRedHatModuleBuild(ecosystem, version), moduleStream)) distroFixed.add(id);
  }

  const [trackerStatus, cveMasters] = await Promise.all([
    trackerStatusFor(filteredRows),
    listedCveMasters(filteredRows.map(r => r.vulnerability)),
  ]);
  const fixOrder: VersionOrder = isDpkgStyle
    ? compareDpkgVersions
    : ecosystem && isRpmStyleOsvDistro(ecosystem) ? compareRpmVersions
      : ecosystem === 'Go' ? compareGoOrEncoded : PLAIN_VERSION_ORDER;

  return filteredRows.flatMap(r => {
    const v = r.vulnerability;
    // A row with a fix needs no reason for lacking one.
    const fix = !r.fixedVersion && v.cveId
      ? trackerStatus.get(`${r.ecosystem}\0${r.packageName}\0${v.cveId}`) ?? null
      : null;
    const fixFields = { fixStatus: fix?.fixStatus ?? null, fixStatusDetail: fix?.fixStatusDetail ?? null };
    const fixedVersion = fixAboveInstalled(r.fixedVersion ?? null, matchVersion, fixOrder);
    // One finding per CVE of an advisory that lists several, else the record's own.
    const listed = v.cveIds.flatMap(id => cveMasters.get(id) ?? []);
    const masters = listed.length > 0 ? listed : v.masterVuln ? [v.masterVuln] : [];
    if (masters.length > 0) {
      return masters.map(master => (
        { ...masterToResult(master, approximate, 'osv', fixedVersion, v.osvId), distroPriority: r.distroPriority ?? v.distroPriority, ...fixFields }
      ));
    }
    // Fallback before backfill
    return {
      id: v.id,
      externalId: v.osvId,
      source: 'osv',
      sources: ['osv'],
      severity: v.severity,
      cvssScore: v.cvssScore,
      cvssVector: null,
      summary: v.summary,
      publishedAt: v.publishedAt,
      approximateMatch: approximate,
      isKev: false,
      epssScore: null,
      epssPercentile: null,
      kevDateAdded: null,
      ssvcAutomatable: null,
      ssvcTechnicalImpact: null,
      fixedVersion,
      distroPriority: r.distroPriority ?? v.distroPriority,
      ...fixFields,
      aliases: buildAliases({ cveId: v.cveId }, v.osvId),
    };
  });
}

/**
 * Debian security tracker status (fixStatus) for the Debian rows among OSV
 * matches, keyed by ecosystem + source package + CVE. OSV's DEBIAN-CVE records
 * say a package is unfixed but not whether Debian will fix it; the tracker's
 * no-dsa / ignored / postponed tags (DebianTrackerStatus, refreshed daily) do.
 * One query per search, and none at all when no Debian row matched.
 */
async function debianTrackerStatusFor(
  rows: Array<{ ecosystem: string; packageName: string; vulnerability: { cveId: string | null } }>,
): Promise<Map<string, FixStatusInfo>> {
  const result = new Map<string, FixStatusInfo>();
  const debianRows = rows.filter(r => r.ecosystem.startsWith('Debian:') && r.vulnerability.cveId);
  if (debianRows.length === 0) return result;

  const entries = await prisma.debianTrackerStatus.findMany({
    where: {
      vulnId: { in: [...new Set(debianRows.map(r => r.vulnerability.cveId!))] },
      ecosystem: { in: [...new Set(debianRows.map(r => r.ecosystem))] },
      sourcePackage: { in: [...new Set(debianRows.map(r => r.packageName))] },
    },
  });
  for (const e of entries) {
    const status = debianTrackerStatus(e);
    if (status) result.set(`${e.ecosystem}\0${e.sourcePackage}\0${e.vulnId}`, status);
  }
  return result;
}

/**
 * Why Ubuntu's unfixed OSV rows have no fix. OSV's Ubuntu records say only "introduced 0, no
 * fix"; the Ubuntu CVE Tracker (UbuntuTrackerStatus, refreshed daily) says whether Ubuntu
 * will fix it (needed), has not looked yet (needs-triage), has put it off (deferred) or has
 * decided not to (ignored). Only the standard releases are labelled: a Pro (ESM) record is
 * about a different archive, whose status the tracker keeps apart.
 */
async function ubuntuTrackerStatusFor(
  rows: Array<{ ecosystem: string; packageName: string; vulnerability: { cveId: string | null } }>,
): Promise<Map<string, FixStatusInfo>> {
  const result = new Map<string, FixStatusInfo>();
  const ubuntuRows = rows.filter(r => r.ecosystem.startsWith('Ubuntu:') && !r.ecosystem.startsWith('Ubuntu:Pro:') && r.vulnerability.cveId);
  if (ubuntuRows.length === 0) return result;

  const entries = await prisma.ubuntuTrackerStatus.findMany({
    where: {
      vulnId: { in: [...new Set(ubuntuRows.map(r => r.vulnerability.cveId!))] },
      ecosystem: { in: [...new Set(ubuntuRows.map(r => r.ecosystem))] },
      sourcePackage: { in: [...new Set(ubuntuRows.map(r => r.packageName))] },
    },
  });
  for (const e of entries) {
    const status = ubuntuTrackerStatus(e);
    if (status) result.set(`${e.ecosystem}\0${e.sourcePackage}\0${e.vulnId}`, status);
  }
  return result;
}

/** The fix status of the unfixed rows of every distro whose tracker is imported, by "ecosystem package CVE". */
async function trackerStatusFor(
  rows: Array<{ ecosystem: string; packageName: string; vulnerability: { cveId: string | null } }>,
): Promise<Map<string, FixStatusInfo>> {
  const [debian, ubuntu] = await Promise.all([debianTrackerStatusFor(rows), ubuntuTrackerStatusFor(rows)]);
  return new Map([...debian, ...ubuntu]);
}

/** Search master via NVD table */
async function searchNVD(
  packageName: string,
  version: string | undefined,
  versionInt: bigint | null,
  ecosystem: string | undefined,
): Promise<VulnerabilityResult[]> {
  const ecosystemFilter = ecosystem ? { ecosystem: { startsWith: escapeLikePattern(ecosystem) } } : {};
  // A catalog name stands for exact (vendor, product) pairs; any other name is searched
  // as the plain product name, widened by PRODUCT_ALIASES.
  const catalogEntry = findCatalogEntry(packageName);
  return findNvdMatches(
    catalogEntry
      ? { ...ecosystemFilter, AND: [catalogNvdWhere(catalogEntry)] }
      : { ...ecosystemFilter, packageName: { in: expandProductAliases(packageName) } },
    version,
    versionInt,
  );
}

/**
 * The NVD rows of the products `productWhere` names that match a version, one result per
 * row: a CVE often has several (one per release line, or per version), so callers pass
 * them through dedup(). Shared by the search by name and the search by CPE.
 */
async function findNvdMatches(
  productWhere: Prisma.NVDAffectedPackageWhereInput,
  version: string | undefined,
  versionInt: bigint | null,
): Promise<VulnerabilityResult[]> {
  const approximate = versionInt === null;
  // Rows with `exactVersion` set carry a real, specific CPE version (e.g. Huawei's
  // "v200r007c00spcb00", a Jenkins plugin build id) that normalizeVersion() can't
  // range-encode -- introducedInt/fixedInt/lastAffectedInt are all null for them,
  // the same shape a genuine CPE wildcard ("*"/"-", intentionally unbounded) has.
  // Without excluding them from the range branch, they'd match *every* queried
  // version exactly like a real wildcard does. Route them to exact string
  // equality instead so only a query for that same specific version finds them.
  const versionFilter = versionInt !== null
    ? { OR: [{ exactVersion: null, ...versionRangeWhere(versionInt) }, { exactVersion: version }] }
    : {};

  const rows = await prisma.nVDAffectedPackage.findMany({
    where: { ...productWhere, ...versionFilter },
    include: {
      vulnerability: {
        select: {
          masterVulnId: true,
          masterVuln: { select: masterSelect },
          id: true,
          cveId: true,
          severity: true,
          cvssScore: true,
          summary: true,
          publishedAt: true,
        },
      },
    },
  });

  return rows.map(r => {
    const v = r.vulnerability;
    const fixedVersion = fixAboveInstalled(r.versionEndExcluding ?? null, version, PLAIN_VERSION_ORDER);
    if (v.masterVuln) {
      return masterToResult(v.masterVuln, approximate, 'nvd', fixedVersion, v.cveId);
    }
    // Fallback before backfill
    return {
      id: v.id,
      externalId: v.cveId,
      source: 'nvd',
      sources: ['nvd'],
      severity: v.severity,
      cvssScore: v.cvssScore,
      cvssVector: null,
      summary: v.summary,
      publishedAt: v.publishedAt,
      approximateMatch: approximate,
      isKev: false,
      epssScore: null,
      epssPercentile: null,
      kevDateAdded: null,
      ssvcAutomatable: null,
      ssvcTechnicalImpact: null,
      fixedVersion,
      distroPriority: null,
      fixStatus: null,
      fixStatusDetail: null,
      aliases: buildAliases({ cveId: v.cveId }),
    };
  });
}

/**
 * Matches a row with `patchAvailable: false` (confirmed unfixed, e.g. from
 * RedHatVexFetcher's Red Hat CSAF VEX ingestion) and no range or list data of
 * any kind — the only case where "unconditional match" is actually correct,
 * since there's nothing to compare the queried version against. A vendor that
 * reports patchAvailable: false *alongside* a real versionStart/versionEnd
 * (e.g. "still open somewhere in this bounded range") must keep going through
 * the ordinary range guard instead, or it would match every version rather
 * than just the ones the bound actually covers.
 */
const UNFIXED_NO_RANGE_WHERE = {
  patchAvailable: false,
  versionStartInt: null,
  versionEndInt: null,
  lastAffectedInt: null,
  affectedVersions: { isEmpty: true },
} as const;

/**
 * Search master via Advisory table (product + version).
 *
 * Excludes RPM module-stream rows (versionEnd containing ".module+") — RHEL/
 * Oracle Linux's OVAL data for module-stream software (postgresql, nodejs,
 * mariadb, php, ruby, redis, podman, qemu-kvm, libvirt, etc., which ship
 * several parallel version streams under one product name) expresses only an
 * exclusive upper bound with no lower bound, so a newer stream's fix version
 * numerically swallows unrelated, older stream queries. Non-module RPM rows
 * (the vast majority — single version lineage) are unaffected and stay
 * visible here; only ecosystem-explicit searchAdvisoryRpm() sees module rows,
 * and it has the same missing-lower-bound gap (not fixed here — see git log).
 */
async function searchAdvisory(
  product: string,
  version: string | undefined,
  // Only this vendor's rows: a WordPress search reads the Wordfence rows and nothing else.
  onlyVendor?: string,
): Promise<VulnerabilityResult[]> {
  // PAN and Ivanti rows are encoded with their own version orders
  // (pan-version.ts, ivanti-version.ts), so the queried version has to be
  // encoded the same way before it can be compared against them -- everything
  // else keeps normalizeVersion().
  const versionInt = version ? normalizeVersion(version) : null;
  const approximate = version !== undefined && versionInt === null;
  const ownOrderInts = new Map(
    VENDORS_WITH_OWN_VERSION_ORDER.map(vendor => [vendor, version ? encodeAdvisoryVersion(vendor, version) : null]),
  );

  const versionWhere = {
    OR: [
      { vendor: { notIn: VENDORS_WITH_OWN_VERSION_ORDER }, AND: [advisoryVersionWhere(version, versionInt)] },
      ...VENDORS_WITH_OWN_VERSION_ORDER.map(vendor => (
        { vendor, AND: [advisoryVersionWhere(version, ownOrderInts.get(vendor) ?? null)] }
      )),
    ],
  };

  // Oracle CPU product names need a startsWith prefix match rather than the
  // exact-list match every other vendor uses -- see oracleProductPrefixes()'s
  // doc comment for why an enumerated list goes stale here.
  const oraclePrefixes = oracleProductPrefixes(product);
  const productWhere = oraclePrefixes
    ? { OR: oraclePrefixes.map(p => ({ product: { startsWith: p } })) }
    : { product: { in: expandProductAliases(product) } };

  const rows = await prisma.advisoryAffectedProduct.findMany({
    where: {
      // RPM-vendor rows (RedHatFetcher/OracleLinuxFetcher OVAL, RedHatVexFetcher)
      // are reachable only through searchAdvisoryRpm() via an explicit RHEL/Oracle
      // Linux ecosystem -- see RPM_ADVISORY_VENDOR_PREFIXES's doc comment for why
      // leaking them through this vendor-blind product-name search is unsafe.
      NOT: { OR: RPM_ADVISORY_VENDOR_PREFIXES.map(p => ({ vendor: { startsWith: p } })) },
      ...(onlyVendor && { vendor: onlyVendor }),
      AND: [
        productWhere,
        versionWhere,
        { OR: [{ versionEnd: null }, { versionEnd: { not: { contains: '.module+' } } }] },
      ],
    },
    include: {
      advisory: {
        select: {
          id: true,
          source: true,
          externalId: true,
          cveId: true,
          severity: true,
          cvssScore: true,
          cvssVector: true,
          summary: true,
          publishedAt: true,
          distroPriority: true,
          component: true,
          masterVuln: { select: masterSelect },
        },
      },
    },
  });

  // A Windows Server on the hotpatch track at a hotpatch build has the fixes of its hotpatch month, which
  // the regular builds those rows are bounded by lie above (utils/hotpatch.ts).
  const windowsRows = version ? rows.filter(r => r.vendor === MICROSOFT_VENDOR) : [];
  const fixedByHotpatch = windowsRows.length > 0
    ? await hotpatchClearedAdvisories(expandProductAliases(product), version!, windowsRows.map(r => r.advisory.id))
    : new Set<string>();

  return rows.filter(r => !(r.vendor === MICROSOFT_VENDOR && fixedByHotpatch.has(r.advisory.id))).map(r => {
    const adv = r.advisory;
    const fixedVersion = fixAboveInstalled(r.versionFixed ?? null, version, orderByEncoding(v => encodeAdvisoryVersion(r.vendor, v), !ownOrderInts.has(r.vendor)));
    const approximateMatch = version === undefined
      || (ownOrderInts.has(r.vendor) ? ownOrderInts.get(r.vendor) === null : approximate)
      || oracleReleaseOnly(r);
    const requiresFeatures = requiredWindowsFeatures(adv.component);
    // The vendor's component tag, and what it needs on a Windows Server when it names a role.
    const roleFields = { ...(adv.component && { component: adv.component }), ...(requiresFeatures && { requiresFeatures }) };
    if (adv.masterVuln) {
      return { ...masterToResult(adv.masterVuln, approximateMatch, adv.source, fixedVersion, adv.externalId), distroPriority: adv.distroPriority, ...rowFixStatus(r), ...roleFields };
    }
    return {
      ...roleFields,
      id: adv.id,
      externalId: adv.externalId,
      source: adv.source,
      sources: [adv.source],
      severity: adv.severity,
      cvssScore: adv.cvssScore,
      cvssVector: adv.cvssVector,
      summary: adv.summary,
      publishedAt: adv.publishedAt,
      approximateMatch,
      isKev: false,
      epssScore: null,
      epssPercentile: null,
      kevDateAdded: null,
      ssvcAutomatable: null,
      ssvcTechnicalImpact: null,
      fixedVersion,
      distroPriority: adv.distroPriority,
      ...rowFixStatus(r),
      aliases: buildAliases({ cveId: adv.cveId }, adv.externalId),
    };
  });
}

/**
 * An Oracle row that names one release (WebLogic Server 12.2.1.4.0, stored as a range
 * of one: oracle-version.ts). Oracle names the release and fixes it with patches that
 * leave its version as it was, so a match says the release is affected, not that the
 * installed patch level is.
 */
function oracleReleaseOnly(r: { vendor: string; versionStartInt: bigint | null; lastAffectedInt: bigint | null }): boolean {
  return r.vendor === ORACLE_VENDOR && r.versionStartInt !== null && r.versionStartInt === r.lastAffectedInt;
}

/**
 * searchAdvisory()'s version filter for one encoding of the queried version:
 * range OR individual version list OR confirmed-unfixed. `versionInt` is the
 * query encoded the way the rows it is applied to were (encodeAdvisoryVersion()).
 */
function advisoryVersionWhere(version: string | undefined, versionInt: bigint | null) {
  let versionWhere = {};
  if (versionInt !== null) {
    versionWhere = {
      OR: [
        {
          AND: [
            // Guard: only apply range matching when the row actually carries some range
            // info. Rows with versionStartInt/versionEndInt/lastAffectedInt all null (i.e.
            // affectedVersions-only entries, no range data at all) must be matched solely via
            // the affectedVersions/patchAvailable branches below — otherwise every
            // null-fallback in this block resolves to true and the row incorrectly
            // matches every version.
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
        // Confirmed unfixed (patchAvailable: false) with no range data at all —
        // matches unconditionally, since there is nothing to compare against.
        // Scoped to rows with no range/list data so a *bounded* unfixed range
        // (e.g. Broadcom's versionStart/versionEnd with patchAvailable: false)
        // still goes through the range guard above instead of matching every
        // version.
        UNFIXED_NO_RANGE_WHERE,
      ],
    };
  } else if (version !== undefined) {
    // Could not convert to semver: match individual version list, or a confirmed-unfixed row.
    versionWhere = { OR: [{ affectedVersions: { has: version } }, UNFIXED_NO_RANGE_WHERE] };
  }

  return versionWhere;
}

/**
 * Search master via the CNA-declared affected products from CVE Records.
 *
 * Covers what nothing else in this database can match a product to: products
 * with no dedicated advisory fetcher whose CVEs NVD has not CPE-enriched --
 * measured at ~580 CVEs across network/appliance vendors alone (Totolink,
 * Edimax, Tenda, WatchGuard, Moxa, D-Link, ...). Vendors that do have a
 * dedicated fetcher barely appear in that gap (Palo Alto: 5 of 130), which is
 * the intended division of labour: this is the long tail, not a replacement.
 *
 * Callers gate this by ecosystem -- see searchVulnerabilities().
 */
async function searchCna(
  product: string,
  version: string | undefined,
): Promise<VulnerabilityResult[]> {
  const versionInt = version ? normalizeVersion(version) : null;
  const approximate = version !== undefined && versionInt === null;

  const catalogEntry = findCatalogEntry(product);
  if (catalogEntry && catalogEntry.cna.length === 0) return [];

  const rows = await prisma.cnaAffectedProduct.findMany({
    where: {
      // A CVE record writes the product as its vendor likes ("PHP" for the PHP Group), and a package
      // arrives as NVD's CPE spells it ("php"): compared as is, a CVE only the CVE Records know yet
      // was not found. LOWER(product) has an index (20261010150000_add_lowercase_prefix_indexes).
      ...(catalogEntry ? catalogCnaWhere(catalogEntry) : { product: { in: expandProductAliases(product), mode: 'insensitive' as const } }),
      AND: [cnaVersionWhere(versionInt, version)],
    },
    include: {
      vulnerability: {
        select: {
          cveId: true,
          masterVuln: { select: masterSelect },
        },
      },
    },
  });

  return rows.flatMap(r => {
    const master = r.vulnerability.masterVuln;
    // Every CnaVulnerability is linked to a master at import time
    // (cna-importer.ts creates one when none exists), so a null here means the
    // master was removed out from under it rather than a pre-backfill row.
    if (!master) return [];
    // versionEnd is the exclusive upper bound the CNA declared, i.e. the
    // version the fix landed in. lastAffected is inclusive and therefore is
    // *not* a fixed version, and neither is an end heretix set on a range the
    // CNA left open (noFix: see CnaAffectedRow.noFix).
    const fixedVersion = r.noFix ? null : fixAboveInstalled(r.versionEnd, version, PLAIN_VERSION_ORDER);
    return [masterToResult(master, approximate, 'cna', fixedVersion, r.vulnerability.cveId)];
  });
}

type RpmAdvisoryRow = {
  versionStart: string | null;
  versionEnd: string | null;
  versionFixed: string | null;
  patchAvailable: boolean | null;
  fixStatus: string | null;
  fixStatusDetail: string | null;
  streamFixes: string[];
  advisory: {
    id: string;
    source: string;
    externalId: string;
    cveId: string | null;
    severity: string | null;
    cvssScore: number | null;
    cvssVector: string | null;
    summary: string | null;
    publishedAt: Date | null;
    distroPriority: string | null;
    masterVuln: Parameters<typeof masterToResult>[0] | null;
  };
};

/** The row's stored fix status, as the API types it (see utils/fix-status.ts). */
function rowFixStatus(r: { fixStatus: string | null; fixStatusDetail: string | null }): Pick<VulnerabilityResult, 'fixStatus' | 'fixStatusDetail'> {
  return { fixStatus: r.fixStatus as FixStatus | null, fixStatusDetail: r.fixStatusDetail };
}

function rpmRowToResult(
  r: RpmAdvisoryRow,
  approximate: boolean,
  version: string | undefined,
  // compareBorrowedModuleBuild for a borrowed AlmaLinux/Rocky module-build
  // query (see matchesBorrowedModuleBuild()'s comment): whether the fix is
  // shown at all (already applied vs not) needs the vendor-build trailer
  // normalized out of the comparison. searchAdvisoryRpm() then takes it off
  // the fix it reports, too (borrowedModuleFix()).
  order: VersionOrder = compareRpmVersions,
): VulnerabilityResult {
  const adv = r.advisory;
  // An unfixed Red Hat VEX row is bounded by the newest fix any release stream received, which
  // can be an older stream's (kernel 5.14.0-284.200.1.el9_2, E4S only, on a 687.58.1.el9_8 host).
  const fixedVersion = fixAboveInstalled(r.versionEnd ?? r.versionFixed ?? null, version, order);
  if (adv.masterVuln) {
    return { ...masterToResult(adv.masterVuln, approximate, adv.source, fixedVersion, adv.externalId), distroPriority: adv.distroPriority, ...rowFixStatus(r) };
  }
  return {
    id: adv.id,
    externalId: adv.externalId,
    source: adv.source,
    sources: [adv.source],
    severity: adv.severity,
    cvssScore: adv.cvssScore,
    cvssVector: adv.cvssVector,
    summary: adv.summary,
    publishedAt: adv.publishedAt,
    approximateMatch: approximate,
    isKev: false,
    epssScore: null,
    epssPercentile: null,
    kevDateAdded: null,
    ssvcAutomatable: null,
    ssvcTechnicalImpact: null,
    fixedVersion,
    distroPriority: adv.distroPriority,
    ...rowFixStatus(r),
    aliases: buildAliases({ cveId: adv.cveId }, adv.externalId),
  };
}

/**
 * Per-(product, vendor) index behind searchAdvisoryRpm(), rebuilt from the DB
 * on a TTL.
 *
 * Some products (kernel/kernel-rt families) carry 10,000+ AdvisoryAffectedProduct
 * rows, and most of those (e.g. Red Hat VEX's "confirmed unfixed" entries) have
 * no versionEnd at all -- matchesRpmVersionRange() matches them unconditionally,
 * regardless of the queried version (see its own doc comment). Fetching and
 * re-evaluating that unconditional bucket on every single request, even though
 * its membership can't change with the query version, was the dominant cost
 * under concurrent load (each request blocks Node's single JS thread for the
 * full fetch+filter+format of every row, so concurrent requests serialize).
 * Split rows once into "always matches" (no versionEnd) vs "needs a per-query
 * comparison" (has one), and cache both -- the unconditional bucket doesn't
 * need re-filtering per request at all, and the ranged bucket is typically a
 * small fraction of the total (kernel-rt: ~4,200 of ~17,000).
 */
const RPM_INDEX_TTL_MS = 5 * 60_000;
const RPM_INDEX_MAX_TOTAL_ROWS = 200_000;
interface RpmProductIndexEntry { unconditional: RpmAdvisoryRow[]; ranged: RpmAdvisoryRow[] }
// The cache also holds the in-flight builds, so 20 concurrent requests on a cold
// cache (e.g. right after a restart) share one fetch+split per product instead of
// each starting their own. Eviction never waits on another build; see index-cache.ts.
const rpmProductIndexCache = createIndexCache<RpmProductIndexEntry>({
  sizeOf: (e) => e.unconditional.length + e.ranged.length,
  maxSize: RPM_INDEX_MAX_TOTAL_ROWS,
  ttlMs: RPM_INDEX_TTL_MS,
});

async function buildRpmProductIndex(product: string, vendor: string): Promise<RpmProductIndexEntry> {
  const rows: RpmAdvisoryRow[] = await prisma.advisoryAffectedProduct.findMany({
    where: { product, vendor },
    select: {
      versionStart: true,
      versionEnd: true,
      versionFixed: true,
      patchAvailable: true,
      fixStatus: true,
      fixStatusDetail: true,
      streamFixes: true,
      advisory: {
        select: {
          id: true,
          source: true,
          externalId: true,
          cveId: true,
          severity: true,
          cvssScore: true,
          cvssVector: true,
          summary: true,
          publishedAt: true,
          distroPriority: true,
          masterVuln: { select: masterSelect },
        },
      },
    },
  });

  const unconditional: RpmAdvisoryRow[] = [];
  const ranged: RpmAdvisoryRow[] = [];
  for (const r of rows) (r.versionEnd ? ranged : unconditional).push(r);

  return { unconditional, ranged };
}

function getRpmProductIndex(product: string, vendor: string): Promise<RpmProductIndexEntry> {
  return rpmProductIndexCache.get(`${product}\0${vendor}`, () => buildRpmProductIndex(product, vendor));
}

/**
 * Search Advisory table for RPM-based distros using rpmvercmp (see
 * getRpmProductIndex() above). moduleAware switches to
 * matchesBorrowedModuleBuild()/compareBorrowedModuleBuild() for a borrowed
 * AlmaLinux/Rocky module-build query (see its comment); native Red Hat/Oracle
 * Linux queries never set it, since their own numbering compares directly.
 */
async function searchAdvisoryRpm(
  product: string,
  version: string | undefined,
  vendor: string,
  moduleAware = false,
  // Whether the query's module rebuild number is Red Hat's (AlmaLinux) and so compared (keepsRedHatRebuild()).
  keepRebuild = false,
  moduleStream: InstalledModuleStream | null = null,
): Promise<VulnerabilityResult[]> {
  const approximate = version === undefined;
  const { unconditional, ranged } = await getRpmProductIndex(product, vendor);

  const matchFn = moduleAware
    ? (r: RpmAdvisoryRow, v: string) => matchesBorrowedModuleBuild(r, v, keepRebuild, moduleStream?.label)
    : matchesRpmVersionRange;
  const order = moduleAware ? (a: string, b: string) => compareBorrowedModuleBuild(a, b, keepRebuild) : compareRpmVersions;
  const matchedRanged = version ? ranged.filter(r => matchFn(r, version)) : ranged;
  const results = [...unconditional, ...matchedRanged].map(r => rpmRowToResult(r, approximate, version, order));
  if (!moduleAware || !version) return results;
  return results.map(r => r.fixedVersion ? { ...r, fixedVersion: borrowedModuleFix(r.fixedVersion, version, keepRebuild) } : r);
}

/**
 * Every NVD finding for a CPE's vendor, product and version, one per CVE and newest first.
 * Cut into pages only after that: cutting the rows in the database counted a CVE once per
 * row, in no fixed order, so a page could repeat or miss findings. The set is kept for a
 * moment (see searchResultCache), so the later pages of one search are cheap.
 */
async function searchAllByCPE(vendor: string, product: string, version: string | null): Promise<VulnerabilityResult[]> {
  const cacheKey = `cpe\0${vendor}\0${product}\0${version ?? ''}`;
  const cached = cachedSearchResults(cacheKey);
  if (cached) return cached;

  const matches = await findNvdMatches(
    { vendor, packageName: { in: expandProductAliases(product) } },
    version ?? undefined,
    version ? normalizeVersion(version) : null,
  );
  // By id first: newestFirst() keeps the order of equal dates, and the database's is not fixed.
  const byId = dedup(matches, version ?? undefined, PLAIN_VERSION_ORDER)
    .sort((a, b) => (a.externalId < b.externalId ? -1 : a.externalId > b.externalId ? 1 : 0));
  const all = newestFirst(byId);
  cacheSearchResults(cacheKey, all);
  return all;
}

// searchVulnerabilities() computes its full (pre-pagination) result set from
// scratch on every call, but a single logical search is often paginated
// through many requests in quick succession (a client walking every page, or
// this repo's own accuracy-validation scripts, for the products with more
// results than a batch returns -- see src/scripts/lib/sweep-client.ts).
// Cache the computed array per (package, version, ecosystem) briefly so only
// the first page of a pagination run pays the full query cost; later pages
// just slice the cached array. TTL is short since this exists purely to
// collapse near-simultaneous repeat calls, not to serve stale data.
//
// Bounding by entry *count* alone isn't enough: some products (kernel/kernel-rt
// families) return 10,000+ hydrated results per query, and a sweep touching
// many distinct large-result packages in succession OOM'd the process at
// ~4GB heap with a 500-entry cap. Track total cached *items* instead and
// evict oldest entries (Map preserves insertion order) until back under
// budget before inserting.
const SEARCH_RESULT_CACHE_TTL_MS = 30_000;
const SEARCH_RESULT_CACHE_MAX_TOTAL_ITEMS = 20_000;
const searchResultCache = new Map<string, { results: VulnerabilityResult[]; expiresAt: number }>();
let searchResultCacheItemCount = 0;

function searchResultCacheKey(packageName: string, version: string | undefined, ecosystem: string | undefined, source: SourcePackageRef): string {
  return `${packageName}\0${version ?? ''}\0${ecosystem ?? ''}\0${source.name ?? ''}\0${source.version ?? ''}`;
}

function cachedSearchResults(cacheKey: string): VulnerabilityResult[] | null {
  const cached = searchResultCache.get(cacheKey);
  return cached && cached.expiresAt > Date.now() ? cached.results : null;
}

function cacheSearchResults(cacheKey: string, results: VulnerabilityResult[]): void {
  // An expired entry (or one a concurrent request just stored) is replaced: give back what it counted for.
  const replaced = searchResultCache.get(cacheKey);
  if (replaced) {
    searchResultCache.delete(cacheKey);
    searchResultCacheItemCount -= replaced.results.length;
  }
  for (const [key, entry] of searchResultCache) {
    if (searchResultCacheItemCount + results.length <= SEARCH_RESULT_CACHE_MAX_TOTAL_ITEMS) break;
    searchResultCache.delete(key);
    searchResultCacheItemCount -= entry.results.length;
  }
  // A single result set larger than the whole budget still gets cached (it's
  // the case this cache matters most for) -- just don't evict anything else for it.
  searchResultCache.set(cacheKey, { results, expiresAt: Date.now() + SEARCH_RESULT_CACHE_TTL_MS });
  searchResultCacheItemCount += results.length;
}

/** Search OSV + NVD in parallel and deduplicate by master ID */
async function searchVulnerabilities(
  packageName: string,
  version: string | undefined,
  ecosystem: string | undefined,
  limit = 50,
  offset = 0,
  severity?: string[],
  source: SourcePackageRef = {},
): Promise<VulnerabilityResult[]> {
  const filtered = await searchAllVulnerabilities(packageName, version, ecosystem, severity, source);
  return newestFirst(filtered).slice(offset, offset + limit);
}

/** searchVulnerabilities() before pagination: every match, severity-filtered. */
async function searchAllVulnerabilities(
  queriedName: string,
  queriedVersion: string | undefined,
  ecosystem: string | undefined,
  severity?: string[],
  source: SourcePackageRef = {},
): Promise<VulnerabilityResult[]> {
  const packageName = canonicalPackageName(queriedName, normalizeEcosystem(ecosystem));
  // Go's standard library is versioned "go1.24.6" by Go itself and some scanners, and
  // "1.24.6" by OSV.
  const version = queriedVersion && normalizeEcosystem(ecosystem) === 'Go'
    ? canonicalGoToolchainVersion(packageName, queriedVersion)
    : queriedVersion;
  const cacheKey = searchResultCacheKey(packageName, version, ecosystem, source);
  const cached = cachedSearchResults(cacheKey);

  let all: VulnerabilityResult[];
  if (cached) {
    all = cached;
  } else {
    const normalizedEcosystem = normalizeEcosystem(ecosystem);
    const versionInt = version ? normalizeVersion(version) : null;
    const isDistro = normalizedEcosystem ? isDistroEcosystem(normalizedEcosystem) : false;
    // Language ecosystems (npm, PyPI, Go …) are fully covered by OSV.
    // Querying NVD/Advisory for these would surface C-library or OS CVEs that share
    // the same package name (e.g. C bzip2 → npm bzip2 false positive).
    const isLanguage = normalizedEcosystem ? isLanguageEcosystem(normalizedEcosystem) : false;
    // The "advisory" sentinel means the package came from a curated
    // vendor-advisory list, which a dedicated fetcher already covers — CNA data
    // is for products that have no such fetcher, so it is skipped there.
    const isAdvisoryOnly = normalizedEcosystem ? isAdvisoryOnlyEcosystem(normalizedEcosystem) : false;

    const rpmVendor = normalizedEcosystem ? rpmAdvisoryVendor(normalizedEcosystem) : null;
    // AlmaLinux/Rocky route here too (rpmAdvisoryVendor() borrows Red Hat's own
    // rows for them, see its comment). A module-build query among them needs
    // the dedicated matching in searchAdvisoryRpm()'s moduleAware argument,
    // see isBorrowedRedHatModuleBuild()'s comment.
    const isModuleBuild = isBorrowedRedHatModuleBuild(normalizedEcosystem, version);
    // A catalog entry names the NVD and CNA rows it stands for (see product-catalog.ts), so
    // OSV and the vendor advisories, which match by name alone, are not asked about it.
    const isCatalog = findCatalogEntry(packageName) !== undefined;
    // WordPress core, plugins and themes (core:wordpress, plugin:<slug>) are known only to the
    // Wordfence feed, stored as vendor-advisory rows (utils/wordpress.ts). The other sources
    // name them in other ways, if at all.
    const isWordPress = isWordPressEcosystem(normalizedEcosystem);

    const moduleStream = isModuleBuild && !isCatalog
      ? await findModuleStream(packageName, version!, normalizedEcosystem!)
      : null;

    const distroFixed = new Set<string>();
    const [osvResults, nvdResults, borrowedOrAdvisoryResults, cnaResults] = isWordPress
      ? [[], [], await searchAdvisory(packageName, version, WORDPRESS_VENDOR), []]
      : isProductEcosystem(normalizedEcosystem)
        // A product outside any package manager (isProductEcosystem()): NVD and the CVE records
        // by name, with no ecosystem to filter NVD on.
        ? await Promise.all([[], searchNVD(packageName, version, versionInt, undefined), [], searchCna(packageName, version)])
        : await Promise.all([
          isCatalog ? Promise.resolve([]) : searchOSV(packageName, version, versionInt, normalizedEcosystem, source, distroFixed, moduleStream),
          isDistro || isLanguage ? Promise.resolve([]) : searchNVD(packageName, version, versionInt, normalizedEcosystem),
          // A product the vendor advisories are asked about by name (ecosystem "advisory") is
          // searched there even when a catalog entry names it for NVD: Exchange Server is both.
          isCatalog && !isAdvisoryOnly ? Promise.resolve([]) : rpmVendor
            ? searchAdvisoryRpm(packageName, version, rpmVendor, isModuleBuild, keepsRedHatRebuild(normalizedEcosystem), moduleStream)
            : (isDistro || isLanguage ? Promise.resolve([]) : searchAdvisory(packageName, version)),
          isDistro || isLanguage || isAdvisoryOnly ? Promise.resolve([]) : searchCna(packageName, version),
        ]);

    // AlmaLinux / Rocky Linux: Red Hat's VEX is borrowed for what the distribution does not
    // publish, its unfixed statements, so none of those is applied to a vulnerability the
    // distribution's own records call fixed for this build (distroFixedIds()), unless its
    // records also still match it. A Red Hat row with a fix stays: a fix newer than the
    // distribution's (Red Hat's second fix of an incomplete one) is one it may not have yet.
    const osvMatched = new Set(osvResults.map((r) => r.id));
    const advisoryResults = distroFixed.size === 0
      ? borrowedOrAdvisoryResults
      : borrowedOrAdvisoryResults.filter((r) => !(isBorrowedUnfixedStatement(r) && (distroFixed.has(r.id) || distroFixed.has(r.externalId)) && !osvMatched.has(r.id)));

    const fixOrder: VersionOrder = normalizedEcosystem && isDpkgStyleDistro(normalizedEcosystem)
      ? compareDpkgVersions
      : rpmVendor || (normalizedEcosystem && isRpmStyleOsvDistro(normalizedEcosystem)) ? compareRpmVersions
        : normalizedEcosystem === 'Go' ? compareGoOrEncoded : PLAIN_VERSION_ORDER;
    all = dedup([...osvResults, ...nvdResults, ...advisoryResults, ...cnaResults], version, fixOrder, ADVISORY_FIX_ORDERS,
      isBorrowedRpmEcosystem(normalizedEcosystem) ? borrowedFixSourceRank : undefined);
    cacheSearchResults(cacheKey, all);
  }

  // Filtered fresh on every call, cached or not: cheap in-memory pass, and it
  // must run before pagination or that would undercount past a filtered-out
  // result. The cache itself stays keyed without severity, same as it already
  // excludes limit/offset -- it holds the one full pre-filter, pre-pagination
  // set a search naturally reduces to.
  return filterBySeverity(all, severity);
}

const cpeSearchSchema = z.object({
  cpe: clientText(512).min(1),
  limit: z.coerce.number().int().positive().max(100).default(50),
  offset: z.coerce.number().int().nonnegative().default(0),
});

const suggestSchema = z.object({
  q: clientText(200).min(1),
  ecosystem: clientText(ECOSYSTEM_MAX).optional(),
  limit: z.coerce.number().int().positive().max(50).default(10),
});

const cpeForCveSchema = z.object({
  product: clientText(NAME_MAX).min(1),
});

// A CVE, OSV or vendor advisory id in the path.
const idParamsSchema = z.object({
  id: clientText(NAME_MAX).min(1),
});

/**
 * Package-name autocomplete for the "Package" search mode. NVD's packageName
 * is the raw CPE <product> identifier ("http_server", not "Apache HTTP
 * Server"), which a user can't reasonably guess up front -- this lets the UI
 * suggest real names as they type instead of requiring that lookup elsewhere.
 * Covers NVD, OSV and CNA, but not AdvisoryAffectedProduct: those vendor
 * products already have their own curated dropdown in the "Advisory" search
 * mode. CNA product names have no such dropdown and are model numbers as often
 * as not ("BR-6208AC"), so without completion there is no way to reach them --
 * which matters most when registering an appliance as an asset, where the name
 * has to match exactly for searchCna() to find anything.
 *
 * A prefix is matched on lower(name), so case does not matter, and a space also
 * matches "_" and "-" (suggestPrefixVariants: "connect secure" finds connect_secure,
 * "br-6208" finds BR-6208AC). Each match is a plain prefix match that the
 * lower(name) indexes serve. A prefix that is a CPE vendor ("ivanti")
 * also lists that vendor's products, after the names it matches directly, and
 * only when no ecosystem narrows the search (the CPE vendor belongs to NVD).
 * Each suggestion says where it was found, so a name is never an unexplained
 * guess.
 */
type SuggestionSource = 'nvd' | 'osv' | 'cna';
type Suggestion = {
  name: string;
  sources: SuggestionSource[];
  /** CPE / CNA vendors the name is found under (all of them; one the typed text matched comes first). */
  vendors: string[];
  /** Ecosystem families of the OSV packages with this name ("Debian", "npm"). */
  ecosystems: string[];
  matchedBy: 'name' | 'vendor';
};

async function suggestPackageNames(prefix: string, ecosystem: string | undefined, limit: number): Promise<Suggestion[]> {
  // The prefix is matched on lower(name), so case does not matter, and each pattern is
  // escaped so that a typed "_" or "%" matches itself.
  const patterns = suggestPrefixVariants(prefix).map((v) => `${escapeLikePattern(v)}%`);
  if (patterns.length === 0) return [];
  // One LIKE per pattern, joined by OR, on lower(column): the shape the expression
  // indexes of migration 20261010150000_add_lowercase_prefix_indexes serve. Under any
  // collation but "C" a plain index cannot serve LIKE 'x%', and a LIKE ANY(array) cannot
  // use these either, so a suggestion would read a whole index of millions of rows.
  const anyOf = (column: string, likes: string[]) =>
    Prisma.join(likes.map((p) => Prisma.sql`lower(${Prisma.raw(column)}) LIKE ${p}`), ' OR ');
  const ecosystemCondition = ecosystem
    ? Prisma.sql`AND ecosystem LIKE ${`${escapeLikePattern(ecosystem)}%`}`
    : Prisma.empty;
  const vendorPatterns = ecosystem ? [] : suggestVendorVariants(prefix).map((v) => `${escapeLikePattern(v)}%`);
  // Raw SQL so the DISTINCT and the LIMIT run inside Postgres.
  const [nvdRows, osvRows, cnaRows, vendorRows] = await Promise.all([
    prisma.$queryRaw<{ name: string }[]>`
      SELECT DISTINCT "packageName" AS name FROM "NVDAffectedPackage"
      WHERE (${anyOf('"packageName"', patterns)}) ${ecosystemCondition}
      ORDER BY name LIMIT ${limit}`,
    prisma.$queryRaw<{ name: string }[]>`
      SELECT DISTINCT "packageName" AS name FROM "OSVAffectedPackage"
      WHERE (${anyOf('"packageName"', patterns)}) ${ecosystemCondition}
      ORDER BY name LIMIT ${limit}`,
    // CnaAffectedProduct has no ecosystem column: its rows are products rather
    // than ecosystem packages. An ecosystem-filtered request is asking for that
    // ecosystem's packages, so CNA has nothing to contribute to it.
    ecosystem
      ? Promise.resolve([] as { name: string }[])
      : prisma.$queryRaw<{ name: string }[]>`
          SELECT DISTINCT product AS name FROM "CnaAffectedProduct"
          WHERE (${anyOf('product', patterns)})
          ORDER BY name LIMIT ${limit}`,
    // A vendor can own tens of thousands of rows. The matching vendors are collected first
    // and cut to `limit`, then each one's products are read in turn. Asking for the first
    // `limit` (vendor, product) pairs in one go makes Postgres walk the whole
    // (vendor, packageName) index in vendor order, filtering as it goes: a second and more.
    vendorPatterns.length === 0
      ? Promise.resolve([] as { vendor: string; packageName: string }[])
      : prisma.$queryRaw<{ vendor: string; packageName: string }[]>`
          WITH matched AS MATERIALIZED (
            SELECT DISTINCT vendor FROM "NVDAffectedPackage"
            WHERE (${anyOf('vendor', vendorPatterns)}) AND vendor IS NOT NULL
          ), v AS MATERIALIZED (
            SELECT vendor FROM matched ORDER BY vendor LIMIT ${limit}
          )
          SELECT p.vendor, p."packageName"
          FROM v CROSS JOIN LATERAL (
            SELECT DISTINCT vendor, "packageName" FROM "NVDAffectedPackage"
            WHERE vendor = v.vendor ORDER BY vendor, "packageName" LIMIT ${limit}
          ) p
          ORDER BY p.vendor, p."packageName" LIMIT ${limit}`,
  ]);

  const typed = prefix.trim().toLowerCase();
  const found = new Map<string, Suggestion & { tier: number }>();
  const add = (name: string, source: SuggestionSource, matchedBy: 'name' | 'vendor', vendor?: string) => {
    const tier = matchedBy === 'vendor' ? 2 : name.toLowerCase() === typed ? 0 : 1;
    const entry = found.get(name) ?? { name, sources: [], vendors: [], ecosystems: [], matchedBy, tier };
    if (!entry.sources.includes(source)) entry.sources.push(source);
    if (vendor && !entry.vendors.includes(vendor)) entry.vendors.push(vendor);
    if (tier < entry.tier) { entry.tier = tier; entry.matchedBy = matchedBy; }
    found.set(name, entry);
  };
  for (const r of nvdRows) add(r.name, 'nvd', 'name');
  for (const r of osvRows) add(r.name, 'osv', 'name');
  for (const r of cnaRows) add(r.name, 'cna', 'name');
  for (const r of vendorRows) add(r.packageName, 'nvd', 'vendor', r.vendor);

  // The name typed exactly first, then names that start with it, then the
  // products of a vendor of that name.
  const top = [...found.values()]
    .sort((a, b) => a.tier - b.tier || a.name.localeCompare(b.name))
    .slice(0, limit);
  await addSuggestionOrigins(top);
  return top.map(({ tier: _tier, ...suggestion }) => suggestion);
}

/**
 * Adds to each suggestion whose vendor or ecosystem the search did not already
 * give: the CPE / CNA vendors its name is found under and the ecosystem
 * families of the OSV packages with that name, so every suggestion says whose
 * product it is, not only the ones matched through a vendor.
 *
 * Equality lookups on the few names being returned, run in Postgres: "linux_kernel"
 * alone has tens of thousands of rows, which must not be pulled into Node.
 */
async function addSuggestionOrigins(list: Suggestion[]): Promise<void> {
  const namesFrom = (source: SuggestionSource) => list.filter((s) => s.sources.includes(source)).map((s) => s.name);
  const nvdNames = namesFrom('nvd');
  const cnaNames = namesFrom('cna');
  const osvNames = namesFrom('osv');
  const [nvd, cna, osv] = await Promise.all([
    nvdNames.length === 0
      ? Promise.resolve([] as { name: string; vendor: string }[])
      : prisma.$queryRaw<{ name: string; vendor: string }[]>`
          SELECT DISTINCT "packageName" AS name, vendor FROM "NVDAffectedPackage"
          WHERE "packageName" = ANY(${nvdNames}::text[]) AND vendor IS NOT NULL`,
    cnaNames.length === 0
      ? Promise.resolve([] as { name: string; vendor: string }[])
      : prisma.$queryRaw<{ name: string; vendor: string }[]>`
          SELECT DISTINCT product AS name, vendor FROM "CnaAffectedProduct"
          WHERE product = ANY(${cnaNames}::text[])`,
    osvNames.length === 0
      ? Promise.resolve([] as { name: string; ecosystem: string }[])
      : prisma.$queryRaw<{ name: string; ecosystem: string }[]>`
          SELECT DISTINCT "packageName" AS name, ecosystem FROM "OSVAffectedPackage"
          WHERE "packageName" = ANY(${osvNames}::text[])`,
  ]);

  const byName = new Map(list.map((s) => [s.name, s]));
  // A vendor the typed text matched stays first; the others follow alphabetically.
  const matched = new Map(list.map((s) => [s.name, [...s.vendors]]));
  for (const r of [...nvd, ...cna]) {
    const s = byName.get(r.name);
    if (s && !s.vendors.includes(r.vendor)) s.vendors.push(r.vendor);
  }
  for (const s of list) {
    const first = matched.get(s.name) ?? [];
    s.vendors = [...first, ...s.vendors.filter((v) => !first.includes(v)).sort((a, b) => a.localeCompare(b))];
  }
  // "Debian:12" and "Debian:11" are one family for a badge.
  for (const r of osv) {
    const s = byName.get(r.name);
    const family = r.ecosystem.split(':')[0];
    if (s && !s.ecosystems.includes(family)) s.ecosystems.push(family);
  }
  for (const s of list) s.ecosystems.sort((a, b) => a.localeCompare(b));
}

// NVD's <product> CPE token is lowercase/underscore ("firepower_management_center"),
// while a vendor advisory page spells the same product with spaces/parens
// ("Firepower Management Center") — this covers the mechanical part of that gap.
// Anything that needs more than mechanical normalization (renames, multiple
// historical spellings) belongs in PRODUCT_ALIASES instead of guessed here.
function candidateProductTokens(product: string): string[] {
  const lower = product.toLowerCase();
  const mechanical = lower.replace(/[\s/-]+/g, '_').replace(/[^a-z0-9_]/g, '');
  return [...new Set([...expandProductAliases(product), mechanical, lower])];
}

/**
 * Reverse-resolves a CVE + a vendor-bulletin product label (e.g. "PAN-OS") to
 * the CPE vendor:product NVD's own analysts already assigned to that specific
 * CVE, instead of maintaining a separate static product→CPE table — such a
 * table can't be verified without hand-checking every entry against the NVD
 * CPE dictionary, and would still drift as NVD's own naming does (e.g. legacy
 * "dell:sonicwall_sonicos" vs current "sonicwall:sonicos" for the same product).
 *
 * A CVE from a shared component can carry CPEs for multiple, unrelated vendors
 * (observed in ~34% of advisory-linked CVEs) — so this narrows to the caller's
 * own product label rather than returning an arbitrary row, and returns nothing
 * if that label still resolves to more than one distinct vendor:product pairing.
 */
async function findCpeForCve(cveId: string, product: string): Promise<{ cpe: string; vendor: string; product: string } | null> {
  const vuln = await prisma.nVDVulnerability.findUnique({ where: { cveId }, select: { id: true } });
  if (!vuln) return null;

  const rows = await prisma.nVDAffectedPackage.findMany({
    where: { vulnerabilityId: vuln.id },
    select: { cpe: true, vendor: true, packageName: true },
  });

  const candidates = new Set(candidateProductTokens(product));
  const matched = rows.filter((r): r is typeof r & { vendor: string } => !!r.vendor && candidates.has(r.packageName));

  const distinct = new Map(matched.map(r => [`${r.vendor}:${r.packageName}`, r]));
  if (distinct.size !== 1) return null;

  const row = [...distinct.values()][0];
  const parsed = row.cpe ? parseCPE(row.cpe) : null;
  return {
    cpe: `cpe:2.3:${parsed?.part ?? 'a'}:${row.vendor}:${row.packageName}:*:*:*:*:*:*:*:*`,
    vendor: row.vendor,
    product: row.packageName,
  };
}

/** What an empty result of a search does not mean: the data asked about is not there to judge by. */
async function coverageOf(packages: Array<{ package: string; version?: string; ecosystem?: string }>) {
  // An ecosystem OSV has no record of says nothing about its packages.
  const noData = await ecosystemsWithoutData(packages.map(p => p.ecosystem));
  // Same for a Microsoft build the imported data cannot judge (an Exchange update out of support, Windows Server 2012 R2).
  const unknownBuild = await unknownBuilds(packages);
  return { noData, ...(unknownBuild.length > 0 && { unknownBuild }) };
}

export default async function vulnerabilitiesRoute(fastify: FastifyInstance) {
  fastify.get('/vulnerabilities/suggest', async (request) => {
    const params = suggestSchema.parse(request.query);
    const details = await suggestPackageNames(params.q, params.ecosystem, params.limit);
    return { suggestions: details.map((d) => d.name), details };
  });

  fastify.get('/vulnerabilities/:id/cpe', async (request, reply) => {
    const { id } = idParamsSchema.parse(request.params);
    const { product } = cpeForCveSchema.parse(request.query);
    const result = await findCpeForCve(id, product);
    if (!result) return reply.status(404).send({ error: 'No matching CPE found for this CVE and product' });
    return result;
  });

  fastify.get('/vulnerabilities/search/cpe', async (request, reply) => {
    const params = cpeSearchSchema.parse(request.query);
    const parsed = parseCPE(params.cpe);
    if (!parsed) {
      return reply.status(400).send({ error: 'Invalid CPE string. Expected format: cpe:2.3:a:<vendor>:<product>:<version>:...' });
    }
    const all = await searchAllByCPE(parsed.vendor, parsed.product, parsed.version);
    const end = params.offset + params.limit;
    return {
      cpe: params.cpe,
      parsed: { vendor: parsed.vendor, product: parsed.product, version: parsed.version },
      results: all.slice(params.offset, end),
      total: all.length,
      truncated: end < all.length,
    };
  });

  fastify.get('/vulnerabilities/search', async (request) => {
    const params = searchSchema.parse(request.query);
    const results = await searchVulnerabilities(
      params.package, params.version, params.ecosystem,
      params.limit, params.offset, params.severity,
      { name: params.sourcePackage, version: params.sourceVersion },
    );
    return { results, coverage: await coverageOf([params]) };
  });

  // A batch keeps the single JS thread busy for seconds, so batches running side by
  // side only make every other request wait: a search issued while two batches ran
  // took 1.4 s instead of 2 ms. At most this many run at once; the rest are refused
  // with 429 and a Retry-After, and the caller (heretix-management sends them one
  // after another) tries again.
  const batchGate = createConcurrencyGate(envInt('BATCH_SEARCH_MAX_CONCURRENT', 2));
  const batchRateLimit = envInt('RATE_LIMIT_BATCH_MAX', 30);
  // A batch that has not finished by now is given up on and its slot freed, so one
  // that hangs cannot keep every later batch at 429. heretix-management stops
  // waiting after 5 minutes, so a batch running longer is wasted work anyway.
  const batchTimeoutMs = envInt('BATCH_SEARCH_TIMEOUT_MS', 300_000);
  const batchStartedAt = new Map<object, number>();

  fastify.post('/vulnerabilities/search/batch', {
    // Per client address and minute, on top of the global limit. 0 leaves only the global one.
    config: batchRateLimit > 0 ? { rateLimit: { max: batchRateLimit, timeWindow: '1 minute' } } : {},
  }, async (request, reply) => {
    const { packages, excludeUnfixed } = batchSearchSchema.parse(request.body);

    const release = batchGate.tryAcquire();
    if (!release) {
      // Full slots with an idle server mean batches that never finish.
      const now = Date.now();
      request.log.warn(
        { active: batchGate.active, runningForMs: [...batchStartedAt.values()].map(t => now - t), packages: packages.length },
        'batch search refused: all slots are taken',
      );
      return reply
        .code(429)
        .header('retry-after', '5')
        .send({ error: 'Too many batch searches running; retry shortly' });
    }

    // A caller that gave up (heretix-management stops waiting after 60 s) leaves the
    // work running unless it is told to stop. Checked between chunks below.
    let clientGone = false;
    reply.raw.once('close', () => {
      if (!reply.raw.writableFinished) clientGone = true;
    });

    const startedAt = {};
    batchStartedAt.set(startedAt, Date.now());
    let timer: NodeJS.Timeout | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      if (batchTimeoutMs > 0) timer = setTimeout(() => reject(new BatchTimeoutError()), batchTimeoutMs);
    });
    timedOut.catch(() => {}); // rejected while no chunk is being awaited: not an unhandled rejection

    try {
      // Promise.all over all packages would issue up to 1000×3=3,000 concurrent DB queries and exhaust the pool.
      // Process in chunks of BATCH_CONCURRENCY to cap concurrency.
      const BATCH_CONCURRENCY = 20;
      const results = [];
      for (let i = 0; i < packages.length; i += BATCH_CONCURRENCY) {
        if (clientGone) {
          request.log.info({ packages: packages.length, done: i }, 'batch search abandoned: client disconnected');
          return reply.code(499).send({ error: 'Client closed request' });
        }
        const chunk = packages.slice(i, i + BATCH_CONCURRENCY);
        results.push(
          ...await Promise.race([timedOut, Promise.all(
            chunk.map(async (pkg) => {
              const found = await searchAllVulnerabilities(pkg.package, pkg.version, pkg.ecosystem, undefined, {
                name: pkg.sourcePackage,
                version: pkg.sourceVersion,
              });
              // Before the cap, so what is left out does not take a place in it.
              const left = excludeUnfixed ? excludeLowPriorityUnfixed(found) : null;
              const all = left ? left.kept : found;
              return {
                package: pkg.package,
                version: pkg.version,
                ecosystem: pkg.ecosystem,
                vulnerabilities: keepMostSevere(all, BATCH_RESULTS_PER_PACKAGE),
                total: all.length,
                truncated: false,
                ...(left && { excluded: left.excluded, excludedIds: left.excludedIds }),
              };
            }),
          )]),
        );
      }

      // A package with more matches than the cap keeps its most severe ones and
      // says how many there were; see BATCH_RESULTS_PER_PACKAGE.
      const cap = batchResultCap(results.map(r => r.total));
      for (const r of results) {
        r.vulnerabilities = keepMostSevere(r.vulnerabilities, cap);
        r.truncated = r.vulnerabilities.length < r.total;
      }
      const cutPackages = results.filter(r => r.truncated);
      if (cutPackages.length > 0) {
        request.log.warn(
          { packages: packages.length, cap, cut: cutPackages.map(r => ({ package: r.package, total: r.total })).slice(0, 10) },
          'batch search returned only the most severe results for some packages',
        );
      }

      // Serializing this response can exceed V8's maximum string length, which
      // fails the whole request with `RangeError: Invalid string length`. The
      // existing caps already multiply past it: 1,000 packages x 500 results
      // measured 718MB against a 537MB ceiling, crashing at ~750 packages.
      // Shorten `summary` -- 74.9% of the payload -- by only as much as the
      // batch's own size requires; see summaryBudgetChars.
      const totalResults = results.reduce((n, r) => n + r.vulnerabilities.length, 0);
      const maxSummaryChars = summaryBudgetChars(totalResults);
      if (maxSummaryChars !== null) {
        const truncated = truncateSummaries(results, maxSummaryChars);
        if (truncated > 0) {
          request.log.warn(
            { packages: packages.length, totalResults, maxSummaryChars, truncated },
            'batch response too large to serialize in full; shortened summaries',
          );
        }
      }

      return { results, coverage: await coverageOf(packages) };
    } catch (err) {
      if (!(err instanceof BatchTimeoutError)) throw err;
      request.log.error(
        { packages: packages.length, timeoutMs: batchTimeoutMs },
        'batch search timed out; its slot is freed',
      );
      return reply
        .code(503)
        .header('retry-after', '30')
        .send({ error: 'Batch search timed out' });
    } finally {
      clearTimeout(timer);
      batchStartedAt.delete(startedAt);
      release();
    }
  });

  const masterInclude = {
    nvdVulnerability: { include: { affectedPackages: true } },
    osvVulnerabilities: { include: { affectedPackages: true } },
    advisoryVulnerabilities: { include: { affectedProducts: true } },
    // A finding can be reported by searchCna() alone, with no NVD CPE or
    // advisory row behind it. Without this the detail view would show nothing
    // that explains why it matched -- and the vendor shown here is the only
    // thing distinguishing a generic CNA product name ("CMS", "ERP") from
    // another vendor's identically-named product.
    cnaVulnerability: { include: { affectedProducts: true } },
  } as const;

  /**
   * Adds the OSV records that list the CVE without being linked to its master: an AlmaLinux /
   * Rocky Linux advisory is linked to the first of its CVEs only (OSVVulnerability.cveIds).
   */
  const withListingAdvisories = async <M extends Prisma.VulnerabilityGetPayload<{ include: typeof masterInclude }>>(master: M): Promise<M> => {
    if (!master.cveId) return master;
    const linked = new Set(master.osvVulnerabilities.map((v) => v.id));
    const listing = await prisma.oSVVulnerability.findMany({
      where: { cveIds: { has: master.cveId } },
      include: { affectedPackages: true },
      orderBy: { osvId: 'asc' },
    });
    return { ...master, osvVulnerabilities: [...master.osvVulnerabilities, ...listing.filter((v) => !linked.has(v.id))] };
  };

  fastify.get('/vulnerabilities/:id', async (request, reply) => {
    const { id } = idParamsSchema.parse(request.params);

    // Search the master table by its keys, the CVE first. One id can key two rows
    // (an OSV record named by its CVE once got a master of its own, keyed by
    // osvId, beside the CVE's), and an unordered OR returned either: the CVE's
    // row is the one with the NVD, vendor and EPSS data.
    const byKey: Prisma.VulnerabilityWhereUniqueInput[] = [{ cveId: id }, { osvId: id }, { advisoryId: id }];
    for (const where of byKey) {
      const master = await prisma.vulnerability.findUnique({ where, include: masterInclude });
      if (master) return withListingAdvisories(master);
    }

    // Not found directly on a master row: id may be one a finding used to be
    // reported by, whose master has since been merged into a later CVE-keyed one
    // (see importAdvisoryData / upsertMasterFromOSV). The source row itself keeps
    // its own id forever even after that merge, so it still resolves — through
    // whichever master it currently points at — once looked up this way.
    const viaAdvisory = await prisma.advisoryVulnerability.findFirst({
      where: { externalId: id },
      select: { masterVuln: { include: masterInclude } },
    });
    if (viaAdvisory?.masterVuln) return withListingAdvisories(viaAdvisory.masterVuln);

    const viaOsv = await prisma.oSVVulnerability.findFirst({
      where: { osvId: id },
      select: { masterVuln: { include: masterInclude } },
    });
    if (viaOsv?.masterVuln) return withListingAdvisories(viaOsv.masterVuln);

    return reply.status(404).send({ error: 'Vulnerability not found' });
  });

  fastify.get('/vulnerabilities/stats', async () => {
    const [total, bySeverity, kevCount, withEpss, osvTotal, nvdTotal, advisoryTotal, advisoryBySrc] = await Promise.all([
      prisma.vulnerability.count(),
      prisma.vulnerability.groupBy({ by: ['severity'], _count: true }),
      prisma.vulnerability.count({ where: { isKev: true } }),
      prisma.vulnerability.count({ where: { epssScore: { not: null } } }),
      prisma.oSVVulnerability.count(),
      prisma.nVDVulnerability.count(),
      prisma.advisoryVulnerability.count(),
      prisma.advisoryVulnerability.groupBy({ by: ['source'], _count: true }),
    ]);

    return {
      total,
      bySeverity,
      kevCount,
      withEpss,
      bySource: {
        osv: osvTotal,
        nvd: nvdTotal,
        advisory: advisoryTotal,
        advisoryByVendor: Object.fromEntries(advisoryBySrc.map(r => [r.source, r._count])),
      },
    };
  });
}
