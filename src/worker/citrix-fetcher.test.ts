import { describe, it, expect } from 'vitest';
import {
  buildCitrixAdvisories, htmlToLines, isBulletinTitle, isCandidateSlug, parseAffectedLines, parseCveTable, productNames, articleTitle,
} from './citrix-fetcher.js';
import { citrixVersionToInt } from '../utils/citrix-version.js';

// Bulletin HTML in the shape of the real ones, with their wording.
const row = (cells: string[]) => `<tr>${cells.map(c => `<td>${c}</td>`).join('')}</tr>`;
const bulletin = (title: string, body: string, table = '') =>
  `<html><head><title>${title}</title></head><body>${body}${table}</body></html>`;

const CVE_TABLE = `<table>
  <tr><th>CVE-ID</th><th>Description</th><th>Pre-conditions</th><th>CWE</th><th>CVSSv4</th></tr>
  ${row(['CVE-2026-19489', 'Memory overflow vulnerability leading to Denial of Service', 'SIP ALG should be enabled', 'CWE-119', 'CVSS v4.0 Base Score: 8.8<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/<br>VC:L/VI:L/VA:H/SC:N/SI:N/SA:L)'])}
  ${row(['CVE-2026-19490', 'Authentication bypass using an alternate path', 'The appliance must be configured as a Gateway', 'CWE-288', 'CVSS v4.0 Base Score: 9.3<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/<br>VC:H/VI:H/VA:H/SC:L/SI:L/SA:L)'])}
</table>`;

const RECENT = bulletin(
  'NetScaler ADC and NetScaler Gateway Security Bulletin for CVE-2026-19489 and CVE-2026-19490',
  `<p>Severity of Bulletin: Critical</p>
   <p>Affected Versions:</p>
   <p>The following supported versions of NetScaler ADC and NetScaler Gateway are affected by the vulnerabilities:</p>
   <p>NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-73.32</p>
   <p>NetScaler ADC and NetScaler Gateway 13.1 BEFORE 13.1-63.21</p>
   <p>NetScaler ADC FIPS BEFORE 14.1-73.32 FIPS</p>
   <p>NetScaler ADC FIPS and NDcPP BEFORE 13.1-37.277</p>
   <p>Note: NetScaler ADC and NetScaler Gateway versions 12.1 and 13.0 are now End Of Life (EOL) and are vulnerable.</p>`,
  CVE_TABLE + `<p>What Customers Should Do</p><p>Install the relevant updated versions as soon as possible.</p>`,
);

describe('htmlToLines', () => {
  it('breaks lines at block ends, folds non-breaking spaces and decodes entities', () => {
    expect(htmlToLines('<p>NetScaler&nbsp;ADC 14.1</p><p>a &amp; b</p>')).toEqual(['NetScaler ADC 14.1', 'a & b']);
  });

  it('decodes an entity once: text that shows one stays text', () => {
    expect(htmlToLines('<p>set &amp;lt;name&amp;gt; &lt;x&gt; &amp;amp; &amp;#39;</p>')).toEqual(["set &lt;name&gt; <x> &amp; &#39;"]);
  });
});

describe('productNames', () => {
  it('splits "A and B" and gives the old Citrix names their NetScaler name', () => {
    expect(productNames('NetScaler ADC and NetScaler Gateway', false)).toEqual(['NetScaler ADC', 'NetScaler Gateway']);
    expect(productNames('Citrix ADC and Citrix Gateway', false)).toEqual(['NetScaler ADC', 'NetScaler Gateway']);
  });

  it('files the FIPS / NDcPP builds under a product of their own, since they run on their own numbering', () => {
    expect(productNames('NetScaler ADC', true)).toEqual(['NetScaler ADC FIPS and NDcPP']);
    // Only the ADC has FIPS builds.
    expect(productNames('NetScaler ADC and NetScaler Gateway', true)).toEqual(['NetScaler ADC FIPS and NDcPP', 'NetScaler Gateway']);
  });

  it('finds the product behind a lead-in, and the Console / Agent / SDX products', () => {
    expect(productNames('Note: NetScaler ADC and NetScaler Gateway', false)).toEqual(['NetScaler ADC', 'NetScaler Gateway']);
    expect(productNames('NetScaler Console', false)).toEqual(['NetScaler Console']);
    expect(productNames('NetScaler SDX (SVM)', false)).toEqual(['NetScaler SDX (SVM)']);
    expect(productNames('NetScaler Agent', false)).toEqual(['NetScaler Agent']);
  });
});

describe('parseAffectedLines', () => {
  it('reads "<products> <branch> BEFORE <fixed build>", in either case', () => {
    const { affected } = parseAffectedLines([
      'NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-73.32',
      'Citrix ADC and Citrix Gateway 13.0 before 13.0-85.19',
    ]);
    expect(affected).toEqual([
      { product: 'NetScaler ADC', branch: '14.1', fixed: '14.1-73.32', cves: undefined },
      { product: 'NetScaler Gateway', branch: '14.1', fixed: '14.1-73.32', cves: undefined },
      { product: 'NetScaler ADC', branch: '13.0', fixed: '13.0-85.19', cves: undefined },
      { product: 'NetScaler Gateway', branch: '13.0', fixed: '13.0-85.19', cves: undefined },
    ]);
  });

  it('reads a fixed build written with a dot (12.1.65.21) as 12.1-65.21', () => {
    const { affected } = parseAffectedLines(['Citrix ADC and Citrix Gateway 12.1 before 12.1.65.21']);
    expect(affected.map(a => `${a.product}|${a.branch}|${a.fixed}`)).toEqual([
      'NetScaler ADC|12.1|12.1-65.21',
      'NetScaler Gateway|12.1|12.1-65.21',
    ]);
  });

  it('limits the lines under a "CVE-x:" heading to that CVE and reads a single affected build', () => {
    const { affected } = parseAffectedLines([
      'CVE-2026-3055:',
      'NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-60.58',
      'CVE-2026-4368:',
      'NetScaler ADC and NetScaler Gateway 14.1-66.54',
      'Note : CVE-2026-4368 only impacts build version 14.1-66.54.',
      'What Customers Should Do',
      'NetScaler ADC and NetScaler Gateway 14.1-66.59',
    ]);
    expect(affected).toEqual([
      { product: 'NetScaler ADC', branch: '14.1', fixed: '14.1-60.58', cves: ['CVE-2026-3055'] },
      { product: 'NetScaler Gateway', branch: '14.1', fixed: '14.1-60.58', cves: ['CVE-2026-3055'] },
      { product: 'NetScaler ADC', branch: '14.1', fixed: '14.1-66.54', cves: ['CVE-2026-4368'], onlyBuild: '14.1-66.54' },
      { product: 'NetScaler Gateway', branch: '14.1', fixed: '14.1-66.54', cves: ['CVE-2026-4368'], onlyBuild: '14.1-66.54' },
    ]);
  });

  it('reads the FIPS / NDcPP lines, with or without a branch in front and a label after', () => {
    const { affected } = parseAffectedLines([
      'NetScaler ADC 13.1-FIPS before 13.1-37.159',
      'NetScaler ADC 12.1-NDcPP before 12.1-55.297',
      'NetScaler ADC FIPS BEFORE 14.1-73.32 FIPS',
      'NetScaler ADC 13.1-FIPS and NDcPP BEFORE 13.1-37.235-FIPS and NDcPP',
    ]);
    expect(affected.map(a => `${a.product}|${a.branch}|${a.fixed}`)).toEqual([
      'NetScaler ADC FIPS and NDcPP|13.1|13.1-37.159',
      'NetScaler ADC FIPS and NDcPP|12.1|12.1-55.297',
      'NetScaler ADC FIPS and NDcPP|14.1|14.1-73.32',
      'NetScaler ADC FIPS and NDcPP|13.1|13.1-37.235',
    ]);
  });

  it('ignores lines that are not about a NetScaler product or have no fixed build', () => {
    const { affected } = parseAffectedLines([
      'The following supported versions of NetScaler ADC are affected by the vulnerabilities:',
      'Citrix Workspace app 2307 before 2307.1',
      'Customers should upgrade before 2026-10-01',
      'NetScaler ADC and NetScaler Gateway version 13.1 is unaffected',
    ]);
    expect(affected).toEqual([]);
  });

  it('reads an end-of-life branch the bulletin calls vulnerable', () => {
    const { endOfLife } = parseAffectedLines([
      'Note: NetScaler ADC and NetScaler Gateway versions 12.1 and 13.0 are now End Of Life (EOL) and are vulnerable.',
    ]);
    expect(endOfLife.map(e => `${e.product}|${e.branch}`)).toEqual([
      'NetScaler ADC|12.1', 'NetScaler ADC|13.0', 'NetScaler Gateway|12.1', 'NetScaler Gateway|13.0',
    ]);
  });

  it('limits the lines after "affected by CVE-x :" to those CVEs (the Console bulletin)', () => {
    const { affected } = parseAffectedLines([
      'The following supported version of NetScaler Console (formerly NetScaler ADM) is affected by CVE-2024-6235 :',
      'NetScaler Console 14.1 before 14.1-25.53',
      'The following supported versions of NetScaler Console, NetScaler Agent and NetScaler SDX (SVM) are affected by CVE-2024-6236 :',
      'NetScaler Console 13.1 before 13.1-53.22',
      'NetScaler SDX (SVM) 13.1 before 13.1-53.17',
    ]);
    expect(affected).toEqual([
      { product: 'NetScaler Console', branch: '14.1', fixed: '14.1-25.53', cves: ['CVE-2024-6235'] },
      { product: 'NetScaler Console', branch: '13.1', fixed: '13.1-53.22', cves: ['CVE-2024-6236'] },
      { product: 'NetScaler SDX (SVM)', branch: '13.1', fixed: '13.1-53.17', cves: ['CVE-2024-6236'] },
    ]);
  });
});

describe('parseCveTable', () => {
  it('reads the CVE, description, CVSS v4 score and vector', () => {
    expect(parseCveTable(RECENT)).toEqual([
      { cve: 'CVE-2026-19489', description: 'Memory overflow vulnerability leading to Denial of Service', score: 8.8, vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:H/SC:N/SI:N/SA:L' },
      { cve: 'CVE-2026-19490', description: 'Authentication bypass using an alternate path', score: 9.3, vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L' },
    ]);
  });

  it('reads a table without a CVSS column (older bulletins)', () => {
    const html = `<table><tr><th>CVE-ID</th><th>Description</th><th>CWE</th></tr>${row(['CVE-2022-27510', 'Unauthorized access to Gateway user capabilities', 'CWE-288'])}</table>`;
    expect(parseCveTable(html)).toEqual([{ cve: 'CVE-2022-27510', description: 'Unauthorized access to Gateway user capabilities', score: undefined, vector: undefined }]);
  });
});

describe('buildCitrixAdvisories', () => {
  const advisories = buildCitrixAdvisories({ id: 'CTX696939', url: 'https://support.citrix.com/external/article/CTX696939/x.html', html: RECENT });

  it('builds one advisory per CVE with the bulletin\'s title, score, severity and link', () => {
    expect(advisories.map(a => a.externalId)).toEqual(['CTX696939/CVE-2026-19489', 'CTX696939/CVE-2026-19490']);
    expect(advisories[1]).toMatchObject({
      cveId: 'CVE-2026-19490', cvssScore: 9.3, severity: 'CRITICAL',
      summary: 'NetScaler ADC and NetScaler Gateway Security Bulletin for CVE-2026-19489 and CVE-2026-19490',
      url: 'https://support.citrix.com/external/article/CTX696939/x.html',
    });
    expect(advisories[0].severity).toBe('HIGH');
  });

  it('gives each product and branch its first fixed build as the end of the range', () => {
    const rows = advisories[0].affectedProducts.filter(p => p.versionFixed);
    expect(rows.map(r => `${r.product}|${r.versionStart}|${r.versionFixed}`)).toEqual([
      'NetScaler ADC|14.1|14.1-73.32',
      'NetScaler Gateway|14.1|14.1-73.32',
      'NetScaler ADC|13.1|13.1-63.21',
      'NetScaler Gateway|13.1|13.1-63.21',
      'NetScaler ADC FIPS and NDcPP|14.1|14.1-73.32',
      'NetScaler ADC FIPS and NDcPP|13.1|13.1-37.277',
    ]);
    expect(rows.every(r => r.vendor === 'citrix' && r.patchAvailable === true)).toBe(true);
  });

  it('marks an end-of-life branch as affected with no fix, and does not mark the branch of a supported line', () => {
    const eol = advisories[0].affectedProducts.filter(p => p.fixStatus === 'out_of_support');
    expect(eol.map(r => `${r.product}|${r.versionStart}..${r.versionEnd}`)).toEqual([
      'NetScaler ADC|12.1..12.2', 'NetScaler ADC|13.0..13.1', 'NetScaler Gateway|12.1..12.2', 'NetScaler Gateway|13.0..13.1',
    ]);
    expect(eol.every(r => r.versionFixed === undefined)).toBe(true);
  });

  it('gives each CVE only the lines meant for it (Console bulletin)', () => {
    const html = bulletin(
      'NetScaler Console, Agent and SDX (SVM) Security Bulletin for CVE-2024-6235 and CVE-2024-6236',
      `<p>The following supported version of NetScaler Console is affected by CVE-2024-6235 :</p>
       <p>NetScaler Console 14.1 before 14.1-25.53</p>
       <p>The following supported versions of NetScaler Console and NetScaler SDX (SVM) are affected by CVE-2024-6236 :</p>
       <p>NetScaler Console 13.1 before 13.1-53.22</p>
       <p>NetScaler SDX (SVM) 13.1 before 13.1-53.17</p>`,
      `<table><tr><th>CVE-ID</th><th>Description</th></tr>${row(['CVE-2024-6235', 'Sensitive information disclosure'])}${row(['CVE-2024-6236', 'Denial of service'])}</table>`,
    );
    const [a, b] = buildCitrixAdvisories({ id: 'CTX677998', url: 'u', html });
    expect(a.affectedProducts.map(p => `${p.product}|${p.versionFixed}`)).toEqual(['NetScaler Console|14.1-25.53']);
    expect(b.affectedProducts.map(p => `${p.product}|${p.versionFixed}|${p.fixStatus ?? ''}`)).toEqual(['NetScaler Console|13.1-53.22|', 'NetScaler SDX (SVM)|13.1-53.17|']);
  });

  it('falls back to the CVEs in the title when the page has no CVE table, and to the bulletin severity', () => {
    const html = bulletin('Citrix ADC and Citrix Gateway Security Bulletin for CVE-2023-3519', '<p>Severity of Bulletin: Critical</p><p>Citrix ADC and Citrix Gateway 13.1 before 13.1-49.13</p>');
    const [a] = buildCitrixAdvisories({ id: 'CTX561482', url: 'u', html });
    expect(a).toMatchObject({ cveId: 'CVE-2023-3519', severity: 'CRITICAL', cvssScore: undefined });
    expect(a.affectedProducts).toHaveLength(2);
  });

  it('yields nothing for a page that names no CVE', () => {
    expect(buildCitrixAdvisories({ id: 'CTX1', url: 'u', html: bulletin('NetScaler release notes', '<p>NetScaler ADC 14.1 before 14.1-1.1</p>') })).toEqual([]);
  });

  it('writes versions the NetScaler order can encode, which keeps the fixed build out of its own range', () => {
    const r = advisories[0].affectedProducts.find(p => p.product === 'NetScaler ADC' && p.versionFixed === '14.1-73.32')!;
    const fixed = citrixVersionToInt(r.versionFixed!)!;
    const start = citrixVersionToInt(r.versionStart!)!;
    expect(citrixVersionToInt('14.1-73.31')!).toBeLessThan(fixed);
    expect(citrixVersionToInt('14.1-73.31')!).toBeGreaterThanOrEqual(start);
    expect(fixed).not.toBeLessThan(fixed);
  });
});

describe('articleTitle', () => {
  it('takes the page title, or the first "Security Bulletin" line when the title is empty', () => {
    expect(articleTitle('<title> Citrix ADC Security Update (CVE-2019-0140) </title>', [])).toBe('Citrix ADC Security Update (CVE-2019-0140)');
    expect(articleTitle('<title></title>', ['x', 'NetScaler Security Bulletin for CVE-2025-1'])).toBe('NetScaler Security Bulletin for CVE-2025-1');
  });
});

// The slugs of the real sitemap (support.citrix.com, 2026-11-12): a title cut at about 40 characters.
describe('isCandidateSlug', () => {
  it('takes every NetScaler article, whatever word the cut of the title ends on', () => {
    for (const slug of [
      'netscaler-adc-and-netscaler-gateway-secu',
      'citrix-adc-and-citrix-gateway-security-b',
      'netscaler-console-agent-and-sdx-svm-secu',
      'citrix-netscaler-console-security-bullet',
      // "Citrix NetScaler ADC and Citrix NetScaler Gateway Security Bulletin ...", cut before "security":
      // CTX697096, 697174, 697191 and 697305 (38 CVEs) were never fetched for it.
      'citrix-netscaler-adc-and-citrix-netscale',
    ]) expect(isCandidateSlug(slug), slug).toBe(true);
  });

  it('leaves the other Citrix products out', () => {
    for (const slug of [
      'citrix-workspace-app-for-windows-securit',
      'citrix-hypervisor-security-update',
      'xenserver-and-citrix-hypervisor-security',
      'citrix-storefront-security-bulletin-for',
      'citrix-sdwan-security-bulletin-for-cve20',
      'citrix-gateway-plugin-for-windows-securi',
      'citrix-secure-access-client-for-windows',
    ]) expect(isCandidateSlug(slug), slug).toBe(false);
  });
});

describe('isBulletinTitle', () => {
  it('takes a security bulletin, in every wording of its title', () => {
    for (const title of [
      'NetScaler ADC and NetScaler Gateway Security Bulletin for CVE-2026-19489 and CVE-2026-19490',
      'Citrix ADC and Citrix Gateway Security Bulletin for CVE-2023-3519, CVE-2023-3466 and CVE-2023-3467',
      'Citrix NetScaler ADC and Citrix NetScaler Gateway Security Bulletin',
      'Citrix NetScaler Console Security Bulletin for CVE-2026-120869',
    ]) expect(isBulletinTitle(title), title).toBe(true);
  });

  it('leaves out how-to, FAQ and guide pages, and a 2019 "Security Update" with no range to read', () => {
    for (const title of [
      'NetScaler Fails Secure Cookie Security Vulnerability Scan When Using useSecuredPersistence',
      'Netscaler CVE & Security Guide',
      'NetScaler GUI shows Security Updates Alert',
      'NetScaler ADC: WAF Cookie Hijacking Security Check Malfunctioning After Upgrade to 14.1 Build 66.59.nc',
      'Citrix ADC and Citrix Gateway Security Update (CVE-2019-0140)',
    ]) expect(isBulletinTitle(title), title).toBe(false);
  });
});

// CTX697320, published 2026-11-12, in the shape of the real page: its title is not one of the
// "<products> Security Bulletin" titles the earlier slug list knew, but the page reads like the others.
describe('the NetScaler Console bulletin of November 2026', () => {
  const html = bulletin(
    'Citrix NetScaler Console Security Bulletin for CVE-2026-120869',
    `<p>Citrix NetScaler Console is affected by the vulnerability identified below</p>`,
    `<table>
      <tr><th>CVE-ID</th><th>Description</th><th>Pre-conditions</th><th>CWE</th><th>CVSSv4</th></tr>
      ${row(['CVE-2026-120869', 'An unauthenticated attacker can bypass authentication controls to access restricted resources on the appliance', 'Access to Citrix NetScaler Console IP', 'CWE-287 - Improper Authentication', 'CVSS v4.0 Base Score: 9.4<br>(CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H)'])}
    </table>
    <p>What Customers Should Do</p>
    <p>Citrix NetScaler Console 14.1-74.34 and later releases</p>
    <p>Severity - Critical</p>
    <p>Affected Versions</p>
    <p>The following supported versions of Citrix NetScaler Console are affected by the vulnerabilities:</p>
    <p>Citrix NetScaler Console 14.1 BEFORE 14.1-74.34</p>`,
  );

  it('is read: its CVE with the CVSS v4 score and vector, and Console 14.1 before 14.1-74.34', () => {
    const [a, ...rest] = buildCitrixAdvisories({ id: 'CTX697320', url: 'https://support.citrix.com/external/article/CTX697320/citrix-netscaler-console-security-bullet.html', html });
    expect(rest).toEqual([]);
    expect(a).toMatchObject({
      externalId: 'CTX697320/CVE-2026-120869', cveId: 'CVE-2026-120869', severity: 'CRITICAL', cvssScore: 9.4,
      cvssVector: 'CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H',
    });
    expect(a.affectedProducts).toEqual([
      { vendor: 'citrix', product: 'NetScaler Console', versionStart: '14.1', versionFixed: '14.1-74.34', patchAvailable: true },
    ]);
  });

  it('is found by its slug and its title', () => {
    expect(isCandidateSlug('citrix-netscaler-console-security-bullet')).toBe(true);
    expect(isBulletinTitle('Citrix NetScaler Console Security Bulletin for CVE-2026-120869')).toBe(true);
  });
});

// CTX697305, published 2026-11-12: 28 CVEs in one bulletin, three of them here, with the wording of
// the real page, whose title carries no CVE and whose slug ("citrix-netscaler-adc-and-citrix-netscale")
// was cut before "security". It was never fetched.
describe('the NetScaler ADC and Gateway bulletin of November 2026', () => {
  const table = `<table>
    <tr><th>CVE-ID</th><th>Description</th><th>Pre-conditions</th><th>CWE</th><th>CVSSv4</th></tr>
    ${row(['CVE-2026-120868', 'Memory overflow in Packet Processing can lead&nbsp; to unpredictable or erroneous behavior or Denial of Service', 'All NetScaler ADC and NetScaler Gateway deployments', 'CWE-119', 'CVSS v4.0 Base Score: 9.3<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L)'])}
    ${row(['CVE-2026-107412', 'Multiple Memory overflow vulnerabilities can lead&nbsp; to unpredictable or erroneous behavior and Denial of Service', 'NetScaler configured as a Gateway or an AAA virtual server', 'CWE-119', 'CVSS v4.0 Base Score: 9.5<br>(CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H)'])}
    ${row(['CVE-2026-111344', 'Memory overflow in Endpoint Analysis (EPA/EPAS) can lead to unpredictable or erroneous behavior or Denial of Service', 'NetScaler configured as a VPN virtual server or an authentication (AAA) virtual server with Endpoint Analysis', 'CWE-119', 'CVSS v4.0 Base Score: 9.3<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L)'])}
  </table>`;
  const html = bulletin(
    'Citrix NetScaler ADC and Citrix NetScaler Gateway Security Bulletin',
    `<p>Severity - Critical</p>
     <p>The following supported versions of Citrix NetScaler ADC and Citrix NetScaler Gateway are affected by the vulnerabilities:</p>
     <p>Citrix NetScaler ADC and Citrix NetScaler Gateway 14.1 BEFORE 14.1-73.57</p>
     <p>Citrix NetScaler ADC and Citrix NetScaler Gateway 13.1 BEFORE 13.1-64.39</p>
     <p>Citrix NetScaler ADC FIPS BEFORE 14.1-73.58 FIPS</p>
     <p>Citrix NetScaler ADC FIPS and NDcPP BEFORE 13.1-37.293</p>`,
    table,
  );
  const advisories = buildCitrixAdvisories({ id: 'CTX697305', url: 'https://support.citrix.com/external/article/CTX697305/citrix-netscaler-adc-and-citrix-netscale.html', html });

  it('gives each CVE its CVSS v4 score and the same ranges, one per product and branch, with the Citrix-prefixed names read as NetScaler', () => {
    expect(advisories.map(a => `${a.cveId} ${a.cvssScore} ${a.severity}`)).toEqual([
      'CVE-2026-120868 9.3 CRITICAL', 'CVE-2026-107412 9.5 CRITICAL', 'CVE-2026-111344 9.3 CRITICAL',
    ]);
    for (const a of advisories) {
      expect(a.affectedProducts.map(p => `${p.product} ${p.versionStart}..${p.versionFixed}`)).toEqual([
        'NetScaler ADC 14.1..14.1-73.57', 'NetScaler Gateway 14.1..14.1-73.57',
        'NetScaler ADC 13.1..13.1-64.39', 'NetScaler Gateway 13.1..13.1-64.39',
        'NetScaler ADC FIPS and NDcPP 14.1..14.1-73.58', 'NetScaler ADC FIPS and NDcPP 13.1..13.1-37.293',
      ]);
    }
  });

  it('is a candidate by its slug and a bulletin by its title, though neither says "CVE" or "security" in the slug', () => {
    expect(isCandidateSlug('citrix-netscaler-adc-and-citrix-netscale')).toBe(true);
    expect(isBulletinTitle(articleTitle(html, htmlToLines(html)))).toBe(true);
  });
});

// CTX696604 (2026-07-20) and CTX694938 (2025-08-26): "CVE-x:" headings in "What Customers Should Do" tell
// how to see whether an appliance is configured for that CVE; the ranges come much later, under
// "The following supported versions ... are affected by the vulnerabilities:", and are the whole
// bulletin's. The headings used to keep limiting them, so only the last heading's CVE had a range.
describe('a bulletin whose CVE headings explain a configuration, not a range', () => {
  const table = `<table>
    <tr><th>CVE-ID</th><th>Description</th><th>Pre-conditions</th><th>CWE</th><th>CVSSv4</th></tr>
    ${row(['CVE-2026-8451', 'Insufficient input validation leading to memory overread', 'NetScaler ADC or NetScaler Gateway must be configured as a SAML IDP', 'CWE-125', 'CVSS v4.0 Base Score: 8.8<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N)'])}
    ${row(['CVE-2026-8452', 'Memory overflow vulnerability leading to Denial of Service', 'Gateway or AAA virtual server', 'CWE-119', 'CVSS v4.0 Base Score: 8.8<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:L/SI:L/SA:L)'])}
    ${row(['CVE-2026-13474', 'Out-of-bounds write', 'LB virtual server', 'CWE-787', 'CVSS v4.0 Base Score: 9.3<br>(CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L)'])}
  </table>`;
  const html = bulletin(
    'NetScaler ADC and NetScaler Gateway Security Bulletin for CVE-2026-8451, CVE-2026-8452 and CVE-2026-13474',
    `<p>NetScaler ADC and NetScaler Gateway are affected by the vulnerabilities mentioned below:</p>`,
    table + `
    <p>What Customers Should Do</p>
    <p>CVE-2026-8451:</p>
    <p>Customers can determine if they have an appliance configured as a SAML IDP by inspecting the configuration</p>
    <p>add authentication samlIdPProfile .*</p>
    <p>CVE-2026-13474:</p>
    <p>Customers can determine if they have a load balancing virtual server</p>
    <p>Affected Versions:</p>
    <p>The following supported versions of NetScaler ADC and NetScaler Gateway are affected by the vulnerabilities:</p>
    <p>NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-72.61</p>
    <p>NetScaler ADC and NetScaler Gateway 13.1 BEFORE 13.1-63.18</p>
    <p>NetScaler ADC FIPS BEFORE 14.1-72.61 FIPS</p>
    <p>NetScaler ADC FIPS and NDcPP BEFORE 13.1-37.272</p>`,
  );

  it('gives every CVE of the bulletin the ranges, not only the CVE of the last heading', () => {
    const advisories = buildCitrixAdvisories({ id: 'CTX696604', url: 'u', html });
    expect(advisories.map(a => a.cveId)).toEqual(['CVE-2026-8451', 'CVE-2026-8452', 'CVE-2026-13474']);
    for (const a of advisories) {
      expect(a.affectedProducts.map(p => `${p.product} ${p.versionStart}..${p.versionFixed}`), a.cveId).toEqual([
        'NetScaler ADC 14.1..14.1-72.61', 'NetScaler Gateway 14.1..14.1-72.61',
        'NetScaler ADC 13.1..13.1-63.18', 'NetScaler Gateway 13.1..13.1-63.18',
        'NetScaler ADC FIPS and NDcPP 14.1..14.1-72.61', 'NetScaler ADC FIPS and NDcPP 13.1..13.1-37.272',
      ]);
    }
  });

  it('still limits the lines under "affected by CVE-x :" to the CVE it names, and leaves the lines after "the vulnerabilities" to all', () => {
    const scoped = bulletin(
      'NetScaler Console Security Bulletin for CVE-2024-6235 and CVE-2024-6236',
      `<p>The following supported version of NetScaler Console is affected by CVE-2024-6235 :</p>
       <p>NetScaler Console 14.1 before 14.1-25.53</p>
       <p>The following supported versions of NetScaler Console are affected by the vulnerabilities:</p>
       <p>NetScaler Console 13.1 before 13.1-53.22</p>`,
      `<table><tr><th>CVE-ID</th><th>Description</th></tr>${row(['CVE-2024-6235', 'x'])}${row(['CVE-2024-6236', 'y'])}</table>`,
    );
    const [a, b] = buildCitrixAdvisories({ id: 'CTX1', url: 'u', html: scoped });
    expect(a.affectedProducts.map(p => `${p.versionStart}..${p.versionFixed}`)).toEqual(['14.1..14.1-25.53', '13.1..13.1-53.22']);
    expect(b.affectedProducts.map(p => `${p.versionStart}..${p.versionFixed}`)).toEqual(['13.1..13.1-53.22']);
  });
});
