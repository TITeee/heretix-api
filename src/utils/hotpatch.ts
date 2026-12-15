/**
 * Windows Server hotpatch builds.
 *
 * A server on the hotpatch track installs, in a hotpatch month, an update whose build lies
 * between the previous regular update's and the next one's (WS2025: regular 33,822, hotpatch
 * 33,917, regular 33,991), and takes the regular update only in a baseline month. The fixes the
 * search compares with are the regular updates' (msrc-fetcher.ts keeps the hotpatch ones in
 * rawData.hotpatchFixes), so a fully updated hotpatch server read as missing every CVE of its
 * hotpatch month until the next baseline: 749 findings, 739 of them fixed.
 *
 * A hotpatch build number is one only a hotpatch server has, so a queried build that IS a known
 * hotpatch build says the server is on the track. Then a CVE is fixed once the build reaches its
 * hotpatch fix, whichever is lower. Any other build, a preview build between the regular ones
 * included, keeps the regular comparison: nothing says it carries a hotpatch.
 *
 * A build that is both a hotpatch and a regular build (they coincide in some months) says
 * nothing about the track, and keeps the regular comparison too.
 */
import { Prisma } from '@prisma/client';
import { prisma } from '../db/client.js';
import { MICROSOFT_VENDOR } from './advisory-version.js';
import { canonicalBuild } from './microsoft-version.js';

/**
 * MSRC's SubType of a hotpatch update, spelled three ways across its documents ("Security Hotpatch
 * Update", "SecurityHotpatchUpdate", "AzureHotpatch"). The other kinds kept apart from the regular
 * updates ("Monthly Rollup", "Servicing Stack Update", "Security Only") are no hotpatch.
 */
const HOTPATCH_SUBTYPE = '%hotpatch%';

/** Whether the build is one only a hotpatch server has: a hotpatch build of these products that is no regular build. */
export async function isHotpatchOnlyBuild(products: string[], build: string): Promise<boolean> {
  const rows = await prisma.$queryRaw<{ hotpatch: boolean; regular: boolean }[]>(Prisma.sql`
    SELECT
      EXISTS (
        SELECT 1 FROM "AdvisoryVulnerability" v, jsonb_array_elements(v."rawData"->'hotpatchFixes') h
        WHERE v.source = 'advisory-microsoft'
          AND jsonb_typeof(v."rawData"->'hotpatchFixes') = 'array'
          AND h->>'product' = ANY(${products}) AND h->>'subType' ILIKE ${HOTPATCH_SUBTYPE} AND h->>'fixedBuild' = ${build}
      ) AS hotpatch,
      EXISTS (
        SELECT 1 FROM "AdvisoryAffectedProduct" p
        WHERE p.vendor = ${MICROSOFT_VENDOR} AND p.product = ANY(${products}) AND p."versionEnd" = ${build}
      ) AS regular`);
  return !!rows[0]?.hotpatch && !rows[0]?.regular;
}

/**
 * Of these advisories, the ones whose hotpatch fix for one of the products the build has reached:
 * they are fixed on a hotpatch server at this build, whatever their regular fix.
 */
export async function advisoriesFixedByHotpatch(products: string[], build: string, advisoryIds: string[]): Promise<Set<string>> {
  if (advisoryIds.length === 0) return new Set();
  const rows = await prisma.$queryRaw<{ id: string }[]>(Prisma.sql`
    SELECT DISTINCT v.id FROM "AdvisoryVulnerability" v, jsonb_array_elements(v."rawData"->'hotpatchFixes') h
    WHERE v.id = ANY(${advisoryIds}) AND jsonb_typeof(v."rawData"->'hotpatchFixes') = 'array'
      AND h->>'product' = ANY(${products}) AND h->>'subType' ILIKE ${HOTPATCH_SUBTYPE}
      -- builds compare as four numbers, lexicographically as int arrays ("10.0.26100.9" < "10.0.26100.33917")
      AND string_to_array(h->>'fixedBuild', '.')::int[] <= string_to_array(${build}, '.')::int[]`);
  return new Set(rows.map(r => r.id));
}

/**
 * The advisories to leave out of a search at this build, for a hotpatch server: none for any build
 * that is not a hotpatch-only one.
 */
export async function hotpatchClearedAdvisories(products: string[], version: string, advisoryIds: string[]): Promise<Set<string>> {
  const build = canonicalBuild(version);
  if (!build || advisoryIds.length === 0 || !(await isHotpatchOnlyBuild(products, build))) return new Set();
  return advisoriesFixedByHotpatch(products, build, advisoryIds);
}
