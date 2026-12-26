import AdmZip from 'adm-zip';
import axios, { type AxiosRequestConfig } from 'axios';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { prisma } from '../db/client.js';
import { resetDb } from '../test-utils/db.js';
import { deltaBundlesOrThrow, importCnaDelta, importCveRecords } from './cna-importer.js';
import type { CveRecord } from './cna-fetcher.js';

// Real shape confirmed live for CVE-2024-3400.
function ssvcAdp(overrides: Partial<Record<'Exploitation' | 'Automatable' | 'Technical Impact', string>> = {}) {
  return {
    metrics: [
      {
        other: {
          type: 'ssvc',
          content: {
            options: [
              { Exploitation: overrides.Exploitation ?? 'active' },
              { Automatable: overrides.Automatable ?? 'yes' },
              { 'Technical Impact': overrides['Technical Impact'] ?? 'total' },
            ],
            timestamp: '2024-04-17T04:00:13.543064Z',
          },
        },
      },
    ],
    providerMetadata: { shortName: 'CISA-ADP' },
  };
}

const vulnerabilityByCveId = (cveId: string) =>
  prisma.vulnerability.findUnique({ where: { cveId } });

describe('importCveRecords / SSVC', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('stores SSVC fields on the master row even when the record has no usable CNA affected-product data', async () => {
    const record: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-3400' },
      containers: {
        // defaultStatus "affected" with no versions -- parseCveRecord() drops this.
        cna: { affected: [{ vendor: 'Acme', product: 'Widget', defaultStatus: 'affected' }] },
        adp: [ssvcAdp()],
      },
    };

    const result = await importCveRecords([record]);
    expect(result.ssvcUpdated).toBe(1);

    const master = await vulnerabilityByCveId('CVE-2024-3400');
    expect(master).toMatchObject({
      ssvcExploitation: 'active',
      ssvcAutomatable: 'yes',
      ssvcTechnicalImpact: 'total',
    });
    expect(master?.ssvcTimestamp?.toISOString()).toBe('2024-04-17T04:00:13.543Z');

    // No CNA data survived filtering, so nothing was stored there.
    expect(await prisma.cnaVulnerability.count({ where: { cveId: 'CVE-2024-3400' } })).toBe(0);
  });

  it('stores both SSVC and CNA affected-product data when both are usable', async () => {
    const record: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-9999' },
      containers: {
        cna: {
          providerMetadata: { shortName: 'acme' },
          affected: [{ vendor: 'Acme', product: 'Widget', versions: [{ version: '0', lessThan: '1.2.3', status: 'affected' }] }],
        },
        adp: [ssvcAdp({ Exploitation: 'poc' })],
      },
    };

    await importCveRecords([record]);

    const master = await vulnerabilityByCveId('CVE-2024-9999');
    expect(master?.ssvcExploitation).toBe('poc');
    expect(await prisma.cnaVulnerability.count({ where: { cveId: 'CVE-2024-9999' } })).toBe(1);
  });

  it('gives the record\'s published date to the master its SSVC made first, and keeps a date already there', async () => {
    const record = (cveId: string): CveRecord => ({
      cveMetadata: { cveId, datePublished: '2026-11-18T15:23:29.008Z' },
      containers: {
        cna: {
          providerMetadata: { shortName: 'acme' },
          affected: [{ vendor: 'Acme', product: 'Widget', versions: [{ version: '0', lessThan: '1.2.3', status: 'affected' }] }],
        },
        adp: [ssvcAdp()],
      },
    });

    await importCveRecords([record('CVE-2026-7201')]);
    expect((await vulnerabilityByCveId('CVE-2026-7201'))?.publishedAt?.toISOString()).toBe('2026-11-18T15:23:29.008Z');

    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-7202', publishedAt: new Date('2026-11-17T00:00:00Z') } });
    await importCveRecords([record('CVE-2026-7202')]);
    expect((await vulnerabilityByCveId('CVE-2026-7202'))?.publishedAt?.toISOString()).toBe('2026-11-17T00:00:00.000Z');
  });

  it('updates SSVC fields on a re-import with revised values', async () => {
    const base: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-1111' },
      containers: { adp: [ssvcAdp({ Exploitation: 'none' })] },
    };
    await importCveRecords([base]);
    expect((await vulnerabilityByCveId('CVE-2024-1111'))?.ssvcExploitation).toBe('none');

    const revised: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-1111' },
      containers: { adp: [ssvcAdp({ Exploitation: 'active' })] },
    };
    await importCveRecords([revised]);
    expect((await vulnerabilityByCveId('CVE-2024-1111'))?.ssvcExploitation).toBe('active');
  });

  it('backfills SSVC for a CVE year excluded from the CNA-affected-products year filter', async () => {
    const record: CveRecord = {
      cveMetadata: { cveId: 'CVE-2022-5555' },
      containers: {
        cna: { affected: [{ vendor: 'Acme', product: 'Widget', versions: [{ version: '0', lessThan: '1.0', status: 'affected' }] }] },
        adp: [ssvcAdp()],
      },
    };

    // Mirrors bootstrapCna()'s call shape: CNA storage restricted to 2025/2026,
    // but this record is 2022.
    const result = await importCveRecords([record], new Set(['2025', '2026']));
    expect(result.ssvcUpdated).toBe(1);

    expect((await vulnerabilityByCveId('CVE-2022-5555'))?.ssvcExploitation).toBe('active');
    // CNA affected-products storage was skipped for this excluded year.
    expect(await prisma.cnaVulnerability.count({ where: { cveId: 'CVE-2022-5555' } })).toBe(0);
  });

  it('stores the CNA workaround and solution on the master row for any year, with no usable affected data', async () => {
    const record: CveRecord = {
      cveMetadata: { cveId: 'CVE-2019-0001' },
      containers: { cna: {
        providerMetadata: { shortName: 'juniper' },
        affected: [{ vendor: 'Juniper', product: 'Junos OS', defaultStatus: 'affected' }],
        workarounds: [{ lang: 'en', value: 'Disable the J-Web service.' }],
        solutions: [{ lang: 'en', value: 'Upgrade to 18.4R1.' }],
      } },
    };

    const result = await importCveRecords([record], new Set(['2025', '2026']));
    expect(result.textsUpdated).toBe(1);
    expect(await vulnerabilityByCveId('CVE-2019-0001')).toMatchObject({
      cnaWorkaround: 'Disable the J-Web service.',
      cnaSolution: 'Upgrade to 18.4R1.',
      cnaProvider: 'juniper',
    });
    expect(await prisma.cnaVulnerability.count({ where: { cveId: 'CVE-2019-0001' } })).toBe(0);
  });

  it('clears the CNA text when a revised record no longer has it', async () => {
    const withText: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-3333' },
      containers: { cna: { providerMetadata: { shortName: 'acme' }, workarounds: [{ lang: 'en', value: 'Turn it off.' }] } },
    };
    await importCveRecords([withText]);
    await importCveRecords([{ cveMetadata: { cveId: 'CVE-2024-3333' }, containers: { cna: { affected: [] } } }]);
    expect(await vulnerabilityByCveId('CVE-2024-3333')).toMatchObject({ cnaWorkaround: null, cnaSolution: null, cnaProvider: null });
  });

  it('does nothing when the record has no SSVC assessment', async () => {
    const record: CveRecord = {
      cveMetadata: { cveId: 'CVE-2024-2222' },
      containers: { cna: { affected: [] } },
    };
    const result = await importCveRecords([record]);
    expect(result.ssvcUpdated).toBe(0);
    expect(await vulnerabilityByCveId('CVE-2024-2222')).toBeNull();
  });
});

describe('deltaBundlesOrThrow', () => {
  const release = (published: string, assetNames: string[]) => ({
    tag_name: `cve_${published}`,
    published_at: published,
    assets: assetNames.map((name) => ({ name, browser_download_url: `https://example.test/${name}`, size: 1 })),
  });
  const since = new Date('2026-09-11T00:30:00Z');

  it('returns the delta bundles published since the cursor', () => {
    const assets = deltaBundlesOrThrow([release('2026-09-11T01:00:00Z', ['2026-09-11_delta_CVEs_at_0100Z.zip'])], since);
    expect(assets.map((a) => a.name)).toEqual(['2026-09-11_delta_CVEs_at_0100Z.zip']);
  });

  it('returns nothing when no release is newer than the cursor (a run soon after another)', () => {
    expect(deltaBundlesOrThrow([release('2026-09-11T00:00:00Z', ['2026-09-11_delta_CVEs_at_0000Z.zip'])], since)).toEqual([]);
  });

  it('fails on an empty release list', () => {
    expect(() => deltaBundlesOrThrow([], since)).toThrow(/lists no releases/);
  });

  it('fails when newer releases carry no delta bundle (a renamed asset)', () => {
    expect(() => deltaBundlesOrThrow([release('2026-09-11T01:00:00Z', ['2026-09-11_changes_at_0100Z.zip'])], since))
      .toThrow(/1 release\(s\) since 2026-09-11T00:30:00.000Z but no delta bundle/);
  });
});

describe('importCnaDelta', () => {
  const HOUR = 60 * 60 * 1000;

  beforeEach(async () => {
    await resetDb();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Hourly releases going back `hours`, 100 a page as GitHub lists them, each holding one record named after its day. */
  function serveReleases(hours: number) {
    const now = Date.now();
    const releases = Array.from({ length: hours }, (_, h) => {
      const at = new Date(now - h * HOUR);
      const name = `${at.toISOString().slice(0, 10)}_delta_CVEs_at_${at.toISOString().slice(11, 13)}00Z.zip`;
      return { tag_name: name, published_at: at.toISOString(), assets: [{ name, browser_download_url: `https://example.test/${name}`, size: 1 }] };
    });
    return vi.spyOn(axios, 'get').mockImplementation(async (url: string, config?: AxiosRequestConfig) => {
      if (url.startsWith('https://api.github.com/')) {
        const page = (config?.params as { page?: number } | undefined)?.page ?? 1;
        return { data: releases.slice((page - 1) * 100, page * 100) };
      }
      const day = url.slice('https://example.test/'.length).slice(0, 10);
      const cveId = `CVE-2026-${day.replaceAll('-', '')}`;
      const zip = new AdmZip();
      zip.addFile(`deltaCves/${cveId}.json`, Buffer.from(JSON.stringify({
        cveMetadata: { cveId, state: 'PUBLISHED' },
        containers: { cna: { providerMetadata: { shortName: 'test' }, affected: [{ vendor: 'v1', product: 'p1', versions: [{ version: '1.0', status: 'affected', lessThan: '2.0' }] }] } },
      })));
      return { data: zip.toBuffer() };
    });
  }

  // A host that was off for more than four days: the first page of releases does not go back that far.
  it('reads every day of a pause longer than a page of releases, each day once', async () => {
    const spy = serveReleases(400);
    const since = new Date(Date.now() - 10 * 24 * HOUR);

    const result = await importCnaDelta(since);

    const days = new Set(Array.from({ length: 240 }, (_, h) => new Date(Date.now() - h * HOUR).toISOString().slice(0, 10)));
    expect(result).toMatchObject({ scanned: days.size, inserted: days.size, failed: 0 });
    for (const day of days) {
      expect(await prisma.cnaVulnerability.count({ where: { cveId: `CVE-2026-${day.replaceAll('-', '')}` } }), day).toBe(1);
    }
    expect(spy.mock.calls.filter((c) => String(c[0]).startsWith('https://api.github.com/')).length).toBeLessThanOrEqual(4);
  });

  it('asks for a full load after more than 30 days, and downloads nothing', async () => {
    const spy = serveReleases(10);
    await expect(importCnaDelta(new Date(Date.now() - 32 * 24 * HOUR))).rejects.toThrow(/more than 30 days ago.*Full reload/);
    expect(spy).not.toHaveBeenCalled();
  });
});
