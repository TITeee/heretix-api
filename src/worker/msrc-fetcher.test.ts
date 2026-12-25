import { describe, expect, it } from 'vitest';
import {
  buildMsrcAdvisories,
  dotNetFrameworkProducts,
  exchangeTrackStart,
  isExchangeServerProduct,
  parseSqlServerProduct,
  sqlServerTrackStart,
  latestRevisions,
  parseDocumentId,
  parseMsrcDate,
  selectDocuments,
  type CvrfDocument,
} from './msrc-fetcher.js';

// Product IDs and the shape of each entry follow the real October 2026 document.
const PRODUCTS = [
  { ProductID: '10816', Value: 'Windows Server 2016' },
  { ProductID: '11571', Value: 'Windows Server 2019' },
  { ProductID: '11923', Value: 'Windows Server 2022' },
  { ProductID: '11924', Value: 'Windows Server 2022 (Server Core installation)' },
  { ProductID: '10483', Value: 'Windows Server 2012 R2' },
  { ProductID: '11676-11923', Value: 'Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022' },
];

const regular = (kb: string, build: string, ids: string[]) =>
  ({ Type: 2, SubType: 'Security Update', Description: { Value: kb }, FixedBuild: build, URL: `https://support.microsoft.com/help/${kb}`, ProductID: ids });

function doc(vulnerabilities: CvrfDocument['Vulnerability']): CvrfDocument {
  return { ProductTree: { FullProductName: PRODUCTS }, Vulnerability: vulnerabilities };
}

const CVE_OCT = {
  CVE: 'CVE-2026-100201',
  Title: { Value: 'Windows Kernel Elevation of Privilege Vulnerability' },
  RevisionHistory: [{ Date: '2026-10-13T07:00:00' }],
  Threats: [
    { Type: 0, Description: { Value: 'Elevation of Privilege' }, ProductID: ['11923'] },
    { Type: 3, Description: { Value: 'Important' }, ProductID: ['11923', '11924'] },
    { Type: 3, Description: { Value: 'Critical' }, ProductID: ['10483'] },
    { Type: 1, Description: { Value: 'Publicly Disclosed:No;Exploited:No' } },
  ],
  CVSSScoreSets: [
    { BaseScore: 7.0, Vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H', ProductID: ['11923', '11924'] },
    { BaseScore: 9.8, Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', ProductID: ['10483'] },
  ],
  Remediations: [
    regular('5126655', '10.0.20348.5761', ['11923', '11924']),
    // Windows Server 2012 R2 is out of support and not imported.
    regular('5126836', '6.3.9600.23470', ['10483']),
    // Remediations of other types name the KB but are not a fix with a build.
    { Type: 3, SubType: '5126655', ProductID: ['11923'] },
    { Type: 6, Description: { Value: '5126655' }, ProductID: ['11923'] },
  ],
};

describe('buildMsrcAdvisories', () => {
  it('turns each fixed Windows Server product into a range ending at the fix build', () => {
    const [adv] = buildMsrcAdvisories(doc([CVE_OCT]), '2026-Oct');
    expect(adv.externalId).toBe('CVE-2026-100201');
    expect(adv.cveId).toBe('CVE-2026-100201');
    expect(adv.affectedProducts).toEqual([
      { vendor: 'microsoft', product: 'Windows Server 2022', versionEnd: '10.0.20348.5761', versionFixed: '10.0.20348.5761', patchAvailable: true },
      { vendor: 'microsoft', product: 'Windows Server 2022 (Server Core installation)', versionEnd: '10.0.20348.5761', versionFixed: '10.0.20348.5761', patchAvailable: true },
    ]);
    expect(adv.solution).toBe(
      'Windows Server 2022: KB5126655 (OS build 10.0.20348.5761); Windows Server 2022 (Server Core installation): KB5126655 (OS build 10.0.20348.5761), or any later cumulative update',
    );
  });

  it('rates the advisory by the imported products only, never by an excluded one', () => {
    const [adv] = buildMsrcAdvisories(doc([CVE_OCT]), '2026-Oct');
    // 2012 R2's Critical / 9.8 must not leak into a Windows Server 2022 finding.
    expect(adv.distroPriority).toBe('Important');
    expect(adv.cvssScore).toBe(7.0);
    expect(adv.severity).toBe('HIGH');
  });

  it('keeps the component MSRC tags the CVE with', () => {
    const dns = {
      ...CVE_OCT,
      CVE: 'CVE-2026-103560',
      Notes: [
        { Title: 'Description', Type: 2, Value: '<p>Improper authorization in DNS Server ...</p>' },
        { Title: 'Role: DNS Server', Type: 7, Value: 'Role: DNS Server' },
        { Title: 'Microsoft', Type: 8, Value: 'Microsoft' },
      ],
    };
    const [tagged, untagged] = buildMsrcAdvisories(doc([dns, CVE_OCT]), '2026-Oct');
    expect(tagged.component).toBe('Role: DNS Server');
    expect(untagged.component).toBeUndefined();
  });

  it('reads the undated CVRF timestamps as UTC', () => {
    const [adv] = buildMsrcAdvisories(doc([CVE_OCT]), '2026-Oct');
    expect(adv.publishedAt?.toISOString()).toBe('2026-10-13T07:00:00.000Z');
    expect((adv.rawData as { revisedAt: string }).revisedAt).toBe('2026-10-13T07:00:00.000Z');
  });

  it('bounds by the regular update, not the hotpatch update with its lower build', () => {
    // June 2025: hotpatch 10.0.20348.3745 next to the regular 10.0.20348.3807.
    const [adv] = buildMsrcAdvisories(doc([{
      CVE: 'CVE-2025-29828',
      Remediations: [
        { Type: 2, SubType: 'SecurityHotpatchUpdate', Description: { Value: '5060525' }, FixedBuild: '10.0.20348.3745', ProductID: ['11923'] },
        regular('5060526', '10.0.20348.3807', ['11923']),
      ],
    }]), '2025-Jun');
    expect(adv.affectedProducts.map(p => p.versionEnd)).toEqual(['10.0.20348.3807']);
    expect((adv.rawData as { hotpatchFixes: unknown[] }).hotpatchFixes).toHaveLength(1);
  });

  it('records the kind of each update beside its build, so a hotpatch is told from a rollup', () => {
    const [adv] = buildMsrcAdvisories(doc([{
      CVE: 'CVE-2025-29828',
      Remediations: [
        { Type: 2, SubType: 'Security Hotpatch Update', Description: { Value: '5060525' }, FixedBuild: '10.0.20348.3745', ProductID: ['11923'] },
        { Type: 2, SubType: 'Monthly Rollup', Description: { Value: '5060527' }, FixedBuild: '10.0.20348.3750', ProductID: ['11923'] },
        regular('5060526', '10.0.20348.3807', ['11923']),
      ],
    }]), '2025-Jun');
    const raw = adv.rawData as { hotpatchFixes: { subType: string }[]; fixes: { subType: string }[] };
    expect(raw.hotpatchFixes.map(f => f.subType)).toEqual(['Security Hotpatch Update', 'Monthly Rollup']);
    expect(raw.fixes.map(f => f.subType)).toEqual(['Security Update']);
  });

  it('takes the lower build when two regular updates fix the same product', () => {
    // October 2026, Windows Server 2016: the monthly update and an out-of-band one.
    const [adv] = buildMsrcAdvisories(doc([{
      CVE: 'CVE-2026-69950',
      Remediations: [regular('5126868', '10.0.14393.9612', ['10816']), regular('5126649', '10.0.14393.9596', ['10816'])],
    }]), '2026-Oct');
    expect(adv.affectedProducts.map(p => p.versionEnd)).toEqual(['10.0.14393.9596']);
  });

  it('leaves out what a build number cannot decide', () => {
    const advisories = buildMsrcAdvisories(doc([
      // An ADV advisory, not a CVE.
      { CVE: 'ADV990001', Remediations: [regular('5126655', '10.0.20348.5761', ['11923'])] },
      // An opt-in fix: affected, but no update carries it.
      { CVE: 'CVE-2013-3900', Remediations: [{ Type: 2, SubType: 'Security Update', Description: { Value: 'Release Notes' }, ProductID: ['11923'] }] },
      // A fix only for a product not imported (2012 R2).
      { CVE: 'CVE-2026-10001', Remediations: [regular('5126836', '6.3.9600.23470', ['10483'])] },
      // A build of another release, which would be a meaningless bound for this product.
      { CVE: 'CVE-2026-10002', Remediations: [regular('5126646', '10.0.26100.33650', ['11923'])] },
      // A .NET fix whose build names no runtime of the product.
      { CVE: 'CVE-2026-10003', Remediations: [regular('5137287', '10.0.20348.5761', ['11676-11923'])] },
    ]), '2026-Oct');
    expect(advisories).toEqual([]);
  });

  it('reads nothing from a document without the imported products', () => {
    expect(buildMsrcAdvisories({ ProductTree: { FullProductName: [{ ProductID: '1', Value: 'Microsoft Office 2019' }] }, Vulnerability: [CVE_OCT] }, 'x')).toEqual([]);
  });
});

// Product names, KBs and builds follow the real December 2026 document (CVE-2026-142748).
describe('buildMsrcAdvisories: .NET Framework', () => {
  const NET_PRODUCTS = [
    { ProductID: '12001', Value: 'Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025' },
    { ProductID: '12002', Value: 'Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2019' },
    { ProductID: '12003', Value: 'Microsoft .NET Framework 4.8 on Windows Server 2016' },
    { ProductID: '12004', Value: 'Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2' },
    { ProductID: '12005', Value: 'Microsoft Dynamics 365 (on-premises) version 9.1 on Microsoft .NET Framework 3.5 AND 4.8.1' },
  ];
  const netDoc = (remediations: object[]): CvrfDocument => ({
    ProductTree: { FullProductName: NET_PRODUCTS },
    Vulnerability: [{ CVE: 'CVE-2026-142748', Title: { Value: '.NET Framework Remote Code Execution Vulnerability' }, Remediations: remediations }],
  });

  it('names one product per .NET release on each Windows Server release', () => {
    expect(dotNetFrameworkProducts('Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2019')).toEqual([
      { product: 'Microsoft .NET Framework 3.5 on Windows Server 2019', runtimeMajor: 2 },
      { product: 'Microsoft .NET Framework 4.6.2 on Windows Server 2019', runtimeMajor: 4 },
      { product: 'Microsoft .NET Framework 4.7 on Windows Server 2019', runtimeMajor: 4 },
      { product: 'Microsoft .NET Framework 4.7.1 on Windows Server 2019', runtimeMajor: 4 },
      { product: 'Microsoft .NET Framework 4.7.2 on Windows Server 2019', runtimeMajor: 4 },
    ]);
    // Windows clients, releases not imported and other products are left out.
    expect(dotNetFrameworkProducts('Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2')).toEqual([]);
    expect(dotNetFrameworkProducts('Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2012 R2')).toEqual([]);
    expect(dotNetFrameworkProducts('Microsoft Dynamics 365 (on-premises) version 9.1 on Microsoft .NET Framework 3.5 AND 4.8.1')).toEqual([]);
  });

  it('bounds each release by the file version of its own runtime', () => {
    const [adv] = buildMsrcAdvisories(netDoc([
      regular('5137282', '2.0.50727.9192 AND 4.8.9366.0', ['12001']),
      regular('5137290', '2.0.50727.9077 AND 4.7.4152.0', ['12002']),
      regular('5137295', '4.8.4813.0', ['12003']),
      regular('5137282', '2.0.50727.9192 AND 4.8.9366.0', ['12004', '12005']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => [p.product, p.versionEnd])).toEqual([
      ['Microsoft .NET Framework 3.5 on Windows Server 2019', '2.0.50727.9077'],
      ['Microsoft .NET Framework 3.5 on Windows Server 2025', '2.0.50727.9192'],
      ['Microsoft .NET Framework 4.6.2 on Windows Server 2019', '4.7.4152.0'],
      ['Microsoft .NET Framework 4.7 on Windows Server 2019', '4.7.4152.0'],
      ['Microsoft .NET Framework 4.7.1 on Windows Server 2019', '4.7.4152.0'],
      ['Microsoft .NET Framework 4.7.2 on Windows Server 2019', '4.7.4152.0'],
      ['Microsoft .NET Framework 4.8 on Windows Server 2016', '4.8.4813.0'],
      ['Microsoft .NET Framework 4.8.1 on Windows Server 2025', '4.8.9366.0'],
    ]);
    expect(adv.solution).toContain('Microsoft .NET Framework 4.8.1 on Windows Server 2025: KB5137282 (file version 4.8.9366.0)');
  });

  it('takes the lower file version when two updates fix the same release', () => {
    const [adv] = buildMsrcAdvisories(netDoc([
      regular('5137282', '2.0.50727.9192 AND 4.8.9366.0', ['12001']),
      regular('5130001', '2.0.50727.9190 AND 4.8.9363.0', ['12001']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => p.versionEnd)).toEqual(['2.0.50727.9190', '4.8.9363.0']);
  });

  describe('a build of the other of 4.8 and 4.8.1', () => {
    const build = (products: Record<string, string>, remediations: object[]) => buildMsrcAdvisories({
      ProductTree: { FullProductName: Object.entries(products).map(([ProductID, Value]) => ({ ProductID, Value })) },
      Vulnerability: [{ CVE: 'CVE-2024-29059', Remediations: remediations }],
    }, '2024-Mar')[0];
    const ends = (adv: ReturnType<typeof build>) => Object.fromEntries(adv.affectedProducts.map(p => [p.product.replace('Microsoft .NET Framework ', ''), p.versionEnd]));

    it('is replaced by the one the CVE gives the same release on another server (real CVE-2024-29059)', () => {
      const adv = build({
        1: 'Microsoft .NET Framework 4.8 on Windows Server 2016',
        2: 'Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2019',
        3: 'Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022',
        4: 'Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022',
      }, [
        regular('5033910', '4.8.04690.02', ['1']),
        regular('5034273', '4.8.04690.02', ['2']),
        regular('5034272', '4.8.09214.01', ['3', '4']),
      ]);
      expect(ends(adv)).toEqual({
        '4.8 on Windows Server 2016': '4.8.04690.02',
        '4.8 on Windows Server 2019': '4.8.04690.02',
        '4.8 on Windows Server 2022': '4.8.04690.02',
        '4.8.1 on Windows Server 2022': '4.8.09214.01',
      });
      // What Microsoft published stays on record, and its own update is still the one named.
      expect(adv.affectedProducts.find(p => p.product.endsWith('4.8 on Windows Server 2022'))?.versionFixed).toBe('4.8.04690.02');
      expect(adv.solution).toContain('4.8 on Windows Server 2022: KB5034272 (file version 4.8.04690.02)');
      expect((adv.rawData as { fixes: object[] }).fixes).toContainEqual(expect.objectContaining({ product: 'Microsoft .NET Framework 4.8 on Windows Server 2022', publishedBuild: '4.8.09214.01' }));
    });

    it('is replaced for 4.8.1 too, which would otherwise read as fixed from the start', () => {
      const adv = build({
        1: 'Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022',
        2: 'Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025',
      }, [regular('1', '4.8.4690.0', ['1']), regular('2', '4.8.9214.0', ['2'])]);
      expect(ends(adv)).toEqual({ '4.8.1 on Windows Server 2022': '4.8.9214.0', '4.8.1 on Windows Server 2025': '4.8.9214.0' });
    });

    it('is kept when no other server gives the release a build of its own', () => {
      const adv = build({ 1: 'Microsoft .NET Framework 4.8 on Windows Server 2022' }, [regular('1', '4.8.09214.01', ['1'])]);
      expect(ends(adv)).toEqual({ '4.8 on Windows Server 2022': '4.8.09214.01' });
    });
  });
});

describe('buildMsrcAdvisories: Exchange Server', () => {
  const EX_PRODUCTS = [
    { ProductID: '13001', Value: 'Microsoft Exchange Server 2019 Cumulative Update 14' },
    { ProductID: '13002', Value: 'Microsoft Exchange Server 2019 Cumulative Update 15' },
    { ProductID: '13003', Value: 'Microsoft Exchange Server 2016 Cumulative Update 23' },
    { ProductID: '13004', Value: 'Microsoft Exchange Server Subscription Edition RTM' },
    { ProductID: '13005', Value: 'Microsoft Exchange Server Subscription Edition CU1' },
    { ProductID: '13006', Value: 'Microsoft Exchange Online' },
    { ProductID: '11923', Value: 'Windows Server 2022' },
  ];
  const exDoc = (remediations: object[]): CvrfDocument => ({
    ProductTree: { FullProductName: EX_PRODUCTS },
    Vulnerability: [{ CVE: 'CVE-2026-200001', Title: { Value: 'Exchange Server Spoofing Vulnerability' }, Remediations: remediations }],
  });

  it('recognises Exchange Server releases, not the online service', () => {
    expect(isExchangeServerProduct('Microsoft Exchange Server 2019 Cumulative Update 14')).toBe(true);
    expect(isExchangeServerProduct('Microsoft Exchange Server Subscription Edition CU1')).toBe(true);
    expect(isExchangeServerProduct('Microsoft Exchange Online')).toBe(false);
    expect(exchangeTrackStart('15.02.1544.033')).toBe('15.2.1544.0');
    expect(exchangeTrackStart('15.2.1544.25')).toBe('15.2.1544.0');
    expect(exchangeTrackStart('10.0.20348.5761')).toBeNull();
  });

  it('bounds each cumulative update by its own fix, under one product name', () => {
    const [adv] = buildMsrcAdvisories(exDoc([
      regular('5050001', '15.02.1544.033', ['13001']),
      regular('5050002', '15.02.1748.036', ['13002']),
      regular('5050003', '15.01.2507.058', ['13003']),
      regular('5050004', '15.02.2562.020', ['13004']),
      regular('5050005', '15.02.2956.006', ['13005']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => [p.product, p.versionStart, p.versionEnd])).toEqual([
      ['Microsoft Exchange Server', '15.1.2507.0', '15.01.2507.058'],
      ['Microsoft Exchange Server', '15.2.1544.0', '15.02.1544.033'],
      ['Microsoft Exchange Server', '15.2.1748.0', '15.02.1748.036'],
      ['Microsoft Exchange Server', '15.2.2562.0', '15.02.2562.020'],
      ['Microsoft Exchange Server', '15.2.2956.0', '15.02.2956.006'],
    ]);
    expect(adv.solution).toContain('Microsoft Exchange Server 15.2.1544: KB5050001 (file version 15.02.1544.033)');
  });

  it('takes the lower fix when two updates fix the same cumulative update', () => {
    const [adv] = buildMsrcAdvisories(exDoc([
      regular('5050001', '15.02.1544.033', ['13001']),
      regular('5040001', '15.02.1544.025', ['13001']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => p.versionEnd)).toEqual(['15.02.1544.025']);
  });

  it('keeps the Windows Server fix next to the Exchange ones', () => {
    const [adv] = buildMsrcAdvisories(exDoc([
      regular('5050001', '15.02.1544.033', ['13001']),
      regular('5126655', '10.0.20348.5761', ['11923']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => p.product).sort()).toEqual(['Microsoft Exchange Server', 'Windows Server 2022']);
  });
});

describe('buildMsrcAdvisories: SQL Server', () => {
  const SQL_PRODUCTS = [
    { ProductID: '14001', Value: 'Microsoft SQL Server 2022 for x64-based Systems (CU28)' },
    { ProductID: '14002', Value: 'Microsoft SQL Server 2022 for x64-based Systems (GDR)' },
    { ProductID: '14003', Value: 'Microsoft SQL Server 2022 for x64-based Systems (GDR) on Windows' },
    { ProductID: '14004', Value: 'Microsoft SQL Server 2019 for x64-based Systems (CU32)' },
    { ProductID: '14005', Value: 'Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 (GDR)' },
    { ProductID: '14006', Value: 'Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 Azure Connect Feature Pack' },
    { ProductID: '14007', Value: 'Microsoft SQL Server Integration Services' },
    { ProductID: '14008', Value: 'Microsoft JDBC Driver 13.4 for SQL Server' },
    { ProductID: '14009', Value: 'Azure Arc SQL Server Extension' },
  ];
  const sqlDoc = (remediations: object[]): CvrfDocument => ({
    ProductTree: { FullProductName: SQL_PRODUCTS },
    Vulnerability: [{ CVE: 'CVE-2026-300001', Title: { Value: 'SQL Server Remote Code Execution Vulnerability' }, Remediations: remediations }],
  });

  it('reads the release and the track from the product name, and only SQL Server itself', () => {
    expect(parseSqlServerProduct('Microsoft SQL Server 2022 for x64-based Systems (CU28)')).toEqual({ major: 16, track: 'CU', year: '2022' });
    expect(parseSqlServerProduct('Microsoft SQL Server 2022 for x64-based Systems (GDR) on Windows')).toMatchObject({ track: 'GDR' });
    expect(parseSqlServerProduct('Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 (GDR)')).toEqual({ major: 13, track: 'GDR', year: '2016' });
    expect(parseSqlServerProduct('Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 Azure Connect Feature Pack')).toMatchObject({ track: 'CU' });
    expect(parseSqlServerProduct('Microsoft SQL Server Integration Services')).toBeNull();
    expect(parseSqlServerProduct('Microsoft JDBC Driver 13.4 for SQL Server')).toBeNull();
    expect(parseSqlServerProduct('Azure Arc SQL Server Extension')).toBeNull();
  });

  it('starts the GDR track at the release and the cumulative updates at their thousand', () => {
    expect(sqlServerTrackStart('16.0.1230.4', 16, 'GDR')).toBe('16.0.0.0');
    expect(sqlServerTrackStart('16.0.4335.5', 16, 'CU')).toBe('16.0.4000.0');
    expect(sqlServerTrackStart('14.0.3580.5', 14, 'CU')).toBe('14.0.3000.0');
    expect(sqlServerTrackStart('13.0.7060.1', 13, 'CU')).toBe('13.0.7000.0');
    // A build of another release does not bound this one.
    expect(sqlServerTrackStart('15.0.4520.7', 16, 'CU')).toBeNull();
  });

  it('bounds each track by its own fix, under one product name', () => {
    const [adv] = buildMsrcAdvisories(sqlDoc([
      regular('5133578', '16.0.4335.5', ['14001']),
      regular('5136059', '16.0.1230.4', ['14002', '14003']),
      regular('5136060', '15.0.4520.7', ['14004']),
      regular('5063762', '13.0.6465.1', ['14005']),
      regular('5063761', '13.0.7060.1', ['14006']),
      regular('5000000', '', ['14007', '14008', '14009']),
    ]), '2026-Dec');
    expect(adv.affectedProducts.map(p => [p.product, p.versionStart, p.versionEnd])).toEqual([
      ['Microsoft SQL Server', '13.0.0.0', '13.0.6465.1'],
      ['Microsoft SQL Server', '13.0.7000.0', '13.0.7060.1'],
      ['Microsoft SQL Server', '15.0.4000.0', '15.0.4520.7'],
      ['Microsoft SQL Server', '16.0.0.0', '16.0.1230.4'],
      ['Microsoft SQL Server', '16.0.4000.0', '16.0.4335.5'],
    ]);
    expect(adv.solution).toContain('Microsoft SQL Server 2022 CU: KB5133578 (file version 16.0.4335.5)');
    expect(adv.solution).toContain('Microsoft SQL Server 2022 GDR: KB5136059');
  });

  it('takes the lower fix when two updates fix the same track', () => {
    const [adv] = buildMsrcAdvisories(sqlDoc([
      regular('5133578', '16.0.4335.5', ['14001']),
      regular('5129300', '16.0.4315.2', ['14001']),
    ]), '2026-Nov');
    expect(adv.affectedProducts.map(p => p.versionEnd)).toEqual(['16.0.4315.2']);
  });
});

describe('latestRevisions', () => {
  it('keeps the most recently revised entry of a CVE listed in several documents', () => {
    const older = buildMsrcAdvisories(doc([{ ...CVE_OCT, RevisionHistory: [{ Date: '2026-09-08T07:00:00' }] }]), '2026-Sep');
    const newer = buildMsrcAdvisories(doc([{ ...CVE_OCT, RevisionHistory: [{ Date: '2026-09-08T07:00:00' }, { Date: '2026-10-13T07:00:00' }] }]), '2026-Oct');
    const kept = latestRevisions([...newer, ...older]);
    expect(kept).toHaveLength(1);
    expect((kept[0].rawData as { document: string }).document).toBe('2026-Oct');
    expect(kept[0].publishedAt?.toISOString()).toBe('2026-09-08T07:00:00.000Z');
  });
});

describe('selectDocuments', () => {
  const updates = [
    { ID: '2019-Jun', CurrentReleaseDate: '2026-10-15T07:00:00Z' },
    { ID: '2021-Feb', CurrentReleaseDate: '2021-02-09T08:00:00Z' },
    { ID: '2021-Mar', CurrentReleaseDate: '2024-01-01T00:00:00Z' },
    { ID: '2026-Apr', CurrentReleaseDate: '2026-10-15T07:00:00Z' },
    { ID: '2026-Sep', CurrentReleaseDate: '2026-09-20T00:00:00Z' },
    { ID: '2026-Oct', CurrentReleaseDate: '2026-09-01T00:00:00Z' },
    { ID: 'not-a-month' },
  ];
  const now = new Date('2026-10-16T00:00:00Z');

  it('reads every document from March 2021 on in a full run', () => {
    expect(selectDocuments(updates, true, now)).toEqual(['2021-Mar', '2026-Apr', '2026-Sep', '2026-Oct']);
  });

  it('reads the recently revised documents and always the latest month in a daily run', () => {
    // 2026-Apr was revised yesterday; 2026-Oct is the latest month though not revised lately;
    // 2019-Jun was revised too but predates FixedBuild.
    expect(selectDocuments(updates, false, now)).toEqual(['2026-Apr', '2026-Oct']);
  });
});

describe('parseDocumentId / parseMsrcDate', () => {
  it('reads a document id', () => {
    expect(parseDocumentId('2026-Oct')).toEqual({ year: 2026, month: 10 });
    expect(parseDocumentId('2021-mar')).toEqual({ year: 2021, month: 3 });
    expect(parseDocumentId('2026-Foo')).toBeNull();
  });

  it('keeps an explicit zone and adds UTC to a bare timestamp', () => {
    expect(parseMsrcDate('2026-10-15T07:00:00Z')?.toISOString()).toBe('2026-10-15T07:00:00.000Z');
    expect(parseMsrcDate('2026-10-13T07:00:00')?.toISOString()).toBe('2026-10-13T07:00:00.000Z');
    expect(parseMsrcDate('nonsense')).toBeUndefined();
    expect(parseMsrcDate(undefined)).toBeUndefined();
  });
});
