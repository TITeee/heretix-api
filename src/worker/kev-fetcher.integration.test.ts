import { describe, it, expect, beforeEach, vi } from 'vitest';
import axios from 'axios';
import { prisma } from '../db/client.js';
import { resetDb } from '../test-utils/db.js';
import { checkKEVCatalog, fullImportKEV, importKEVData } from './kev-fetcher.js';

const entry = (cveID: string, dateAdded = '2026-11-18') => ({
  cveID,
  vendorProject: 'Vendor',
  product: 'Product',
  vulnerabilityName: 'Name',
  dateAdded,
  shortDescription: 'Description',
  requiredAction: 'Apply updates',
  dueDate: '2026-12-09',
  knownRansomwareCampaignUse: 'Unknown',
  notes: '',
  cwes: [],
});

const kevOf = (cveId: string) =>
  prisma.vulnerability.findUnique({ where: { cveId }, select: { isKev: true, kevVendor: true } });

describe('importKEVData', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('flags the catalog entries that are in the master table and counts the rest as not found', async () => {
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0001' } });

    const result = await importKEVData([entry('CVE-2026-0001'), entry('CVE-2026-0002')]);

    expect(result).toEqual({ updated: 1, notFound: 1 });
    expect(await kevOf('CVE-2026-0001')).toEqual({ isKev: true, kevVendor: 'Vendor' });
  });

  it('clears an entry CISA has removed from the catalog', async () => {
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0001', isKev: true, kevVendor: 'Vendor' } });
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0002' } });

    await importKEVData([entry('CVE-2026-0002')]);

    expect(await kevOf('CVE-2026-0001')).toEqual({ isKev: false, kevVendor: null });
    expect((await kevOf('CVE-2026-0002'))?.isKev).toBe(true);
  });

  it('leaves the flags as they were when the import fails part way', async () => {
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0001', isKev: true, kevVendor: 'Vendor' } });
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0002' } });

    // An unreadable date makes the second write throw, after the reset has run.
    await expect(importKEVData([entry('CVE-2026-0002', 'not a date')])).rejects.toThrow();

    expect(await kevOf('CVE-2026-0001')).toEqual({ isKev: true, kevVendor: 'Vendor' });
    expect((await kevOf('CVE-2026-0002'))?.isKev).toBe(false);
  });
});

describe('checkKEVCatalog', () => {
  it('passes a whole catalog through', () => {
    expect(checkKEVCatalog({ count: 2, vulnerabilities: [entry('CVE-2026-0001'), entry('CVE-2026-0002')] })).toHaveLength(2);
  });

  it('refuses an empty catalog, which would clear every KEV flag', () => {
    expect(() => checkKEVCatalog({ count: 0, vulnerabilities: [] })).toThrow(/no entries/);
    expect(() => checkKEVCatalog({} as never)).toThrow(/no entries/);
    expect(() => checkKEVCatalog(null)).toThrow(/no entries/);
  });

  it('refuses a catalog holding fewer entries than it says it has', () => {
    expect(() => checkKEVCatalog({ count: 3, vulnerabilities: [entry('CVE-2026-0001')] })).toThrow(/says it has 3 entries but holds 1/);
  });
});

describe('fullImportKEV', () => {
  beforeEach(async () => {
    await resetDb();
    vi.restoreAllMocks();
  });

  it('keeps the KEV flags when the catalog comes back empty', async () => {
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-0001', isKev: true, kevVendor: 'Vendor' } });
    vi.spyOn(axios, 'get').mockResolvedValue({ data: { count: 0, vulnerabilities: [] } });

    await expect(fullImportKEV()).rejects.toThrow(/no entries/);
    expect(await kevOf('CVE-2026-0001')).toEqual({ isKev: true, kevVendor: 'Vendor' });
  });
});
