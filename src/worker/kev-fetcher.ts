import axios from 'axios';
import { logger } from '../utils/logger.js';
import { prisma } from '../db/client.js';

// ─── Type Definitions ─────────────────────────────────────────

interface KEVEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;          // "YYYY-MM-DD"
  shortDescription: string;
  requiredAction: string;
  dueDate: string;            // "YYYY-MM-DD"
  knownRansomwareCampaignUse: string;
  notes: string;
}

interface KEVCatalog {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: KEVEntry[];
}

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

// ─── Fetch ────────────────────────────────────────────────────

/**
 * Fetch the CISA KEV catalog
 */
export async function fetchKEVCatalog(): Promise<KEVEntry[]> {
  logger.info({ url: KEV_URL }, 'Fetching CISA KEV catalog');

  const response = await axios.get<KEVCatalog>(KEV_URL, { timeout: 30000 });
  const entries = checkKEVCatalog(response.data);
  logger.info({ count: entries.length }, 'KEV catalog fetched');
  return entries;
}

/**
 * The entries of a KEV catalog that is whole, or an error. The import clears every
 * KEV flag and sets them again from the catalog, so an empty or cut-short catalog
 * would quietly take known-exploited CVEs off the list (and with them their SLA
 * and the findings kept for being on it). The catalog states its own size.
 */
export function checkKEVCatalog(catalog: Partial<KEVCatalog> | null | undefined): KEVEntry[] {
  const entries = Array.isArray(catalog?.vulnerabilities) ? catalog.vulnerabilities : null;
  if (!entries || entries.length === 0) {
    throw new Error('CISA KEV catalog has no entries -- the feed may have changed or be broken; the KEV flags were kept');
  }
  if (typeof catalog?.count === 'number' && entries.length !== catalog.count) {
    throw new Error(`CISA KEV catalog says it has ${catalog.count} entries but holds ${entries.length}; the KEV flags were kept`);
  }
  return entries;
}

// ─── Import ───────────────────────────────────────────────────

/**
 * Apply the KEV catalog to the Vulnerability master table
 *
 * Strategy:
 * - Reset all existing isKev=true entries, then re-apply from the current catalog (full-replace)
 *   → Handles the rare case where CISA removes a CVE from the catalog
 * - CVE IDs not present in the DB are skipped (logged only)
 */
export async function importKEVData(entries: KEVEntry[]): Promise<{ updated: number; notFound: number }> {
  let updated = 0;
  let notFound = 0;

  // The reset and the re-apply are one transaction. Apart, there is a moment (about two seconds
  // for the whole catalog) in which every vulnerability reads as not in KEV, and a search or an
  // alert refresh that lands in it would drop the flag, and report it added again afterwards.
  await prisma.$transaction(async (tx) => {
    // 1. Reset existing KEV flags
    await tx.vulnerability.updateMany({
      where: { isKev: true },
      data: {
        isKev: false,
        kevDateAdded: null,
        kevDueDate: null,
        kevProduct: null,
        kevVendor: null,
        kevShortDesc: null,
        kevRequiredAction: null,
      },
    });

    // 2. Set KEV flags from the current catalog
    for (const entry of entries) {
      const result = await tx.vulnerability.updateMany({
        where: { cveId: entry.cveID },
        data: {
          isKev: true,
          kevDateAdded: new Date(entry.dateAdded),
          kevDueDate: entry.dueDate ? new Date(entry.dueDate) : null,
          kevProduct: entry.product,
          kevVendor: entry.vendorProject,
          kevShortDesc: entry.shortDescription,
          kevRequiredAction: entry.requiredAction,
        },
      });

      if (result.count > 0) {
        updated++;
      } else {
        notFound++;
        logger.debug({ cveId: entry.cveID }, 'KEV entry not found in master table (not yet imported)');
      }
    }
  }, { timeout: 120_000, maxWait: 10_000 });

  logger.info({ updated, notFound, total: entries.length }, 'KEV import completed');
  return { updated, notFound };
}

/**
 * Fetch and import the KEV catalog
 */
export async function fullImportKEV(): Promise<{ updated: number; notFound: number }> {
  const entries = await fetchKEVCatalog();
  return importKEVData(entries);
}
