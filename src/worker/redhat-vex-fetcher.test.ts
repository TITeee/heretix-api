import { describe, it, expect } from 'vitest';
import {
  mapSeverity,
  buildRhelComponentMap,
  extractUnfixedComponents,
  parseVexVulnerability,
  normalizeVexDoc,
  parseArchiveDate,
  parseChanges,
  applyVexChanges,
  vexChangeOf,
  type VexChange,
} from './redhat-vex-fetcher.js';
import type { NormalizedAdvisory } from './advisory-fetcher.js';

describe('mapSeverity', () => {
  it('maps known CVSS baseSeverity names', () => {
    expect(mapSeverity('CRITICAL')).toBe('CRITICAL');
    expect(mapSeverity('HIGH')).toBe('HIGH');
    expect(mapSeverity('MEDIUM')).toBe('MEDIUM');
    expect(mapSeverity('LOW')).toBe('LOW');
  });

  it('maps Red Hat threat_severity-style names too', () => {
    expect(mapSeverity('important')).toBe('HIGH');
    expect(mapSeverity('moderate')).toBe('MEDIUM');
  });

  it('returns undefined for empty/nullish input', () => {
    expect(mapSeverity(undefined)).toBeUndefined();
    expect(mapSeverity(null)).toBeUndefined();
    expect(mapSeverity('')).toBeUndefined();
  });
});

describe('buildRhelComponentMap', () => {
  it('maps a default_component_of relationship onto a bare RHEL major to (major, package)', () => {
    const relationships = [
      {
        category: 'default_component_of',
        full_product_name: { name: 'bzip2-libs as a component of Red Hat Enterprise Linux 9', product_id: 'red_hat_enterprise_linux_9:bzip2-libs' },
        product_reference: 'bzip2-libs',
        relates_to_product_reference: 'red_hat_enterprise_linux_9',
      },
    ];
    const map = buildRhelComponentMap(relationships);
    expect(map.get('red_hat_enterprise_linux_9:bzip2-libs')).toEqual({ major: '9', pkg: 'bzip2-libs' });
  });

  it('ignores relationships onto non-RHEL or non-bare-major products (container images, product families)', () => {
    const relationships = [
      {
        category: 'default_component_of',
        full_product_name: { product_id: 'confidential_compute_attestation:openshift-sandboxed-containers/osc-podvm-payload-rhel9' },
        product_reference: 'openshift-sandboxed-containers/osc-podvm-payload-rhel9',
        relates_to_product_reference: 'confidential_compute_attestation',
      },
      {
        category: 'default_component_of',
        full_product_name: { product_id: 'red_hat_ansible_automation_platform_2:ee-supported-rhel9' },
        product_reference: 'ee-supported-rhel9',
        relates_to_product_reference: 'red_hat_ansible_automation_platform_2',
      },
    ];
    expect(buildRhelComponentMap(relationships).size).toBe(0);
  });

  it('strips a ".src" suffix to recover the real installable package name (real CVE-2026-5958/sed shape)', () => {
    // Some CVEs record only the source RPM ("sed.src") with no separate
    // relationship for its own same-named binary output ("sed") -- nothing
    // installed on a running system is ever named "foo.src", so left as-is
    // this component could never match an SBOM's installed package list.
    const relationships = [{
      category: 'default_component_of',
      full_product_name: { product_id: 'red_hat_enterprise_linux_9:sed.src' },
      product_reference: 'sed.src',
      relates_to_product_reference: 'red_hat_enterprise_linux_9',
    }];
    const map = buildRhelComponentMap(relationships);
    expect(map.get('red_hat_enterprise_linux_9:sed.src')).toEqual({ major: '9', pkg: 'sed' });
  });

  it('ignores RHEL majors outside the currently supported set (8, 9, 10)', () => {
    // The archive tracks every RHEL major back to 5; only supported majors
    // are worth the memory to carry through a full-archive run (see git
    // history: unrestricted majors was a direct contributor to an OOM crash).
    const relationships = ['5', '6', '7'].map(major => ({
      category: 'default_component_of',
      full_product_name: { product_id: `red_hat_enterprise_linux_${major}:bzip2-libs` },
      product_reference: 'bzip2-libs',
      relates_to_product_reference: `red_hat_enterprise_linux_${major}`,
    }));
    expect(buildRhelComponentMap(relationships).size).toBe(0);
  });

  it('ignores non-"default_component_of" relationship categories', () => {
    const relationships = [
      {
        category: 'installed_on',
        full_product_name: { product_id: 'red_hat_enterprise_linux_9:bzip2-libs' },
        product_reference: 'bzip2-libs',
        relates_to_product_reference: 'red_hat_enterprise_linux_9',
      },
    ];
    expect(buildRhelComponentMap(relationships).size).toBe(0);
  });

  it('returns an empty map for non-array input', () => {
    expect(buildRhelComponentMap(undefined).size).toBe(0);
    expect(buildRhelComponentMap(null).size).toBe(0);
  });
});

describe('extractUnfixedComponents', () => {
  const componentMap = buildRhelComponentMap([
    {
      category: 'default_component_of',
      full_product_name: { product_id: 'red_hat_enterprise_linux_9:bzip2-libs' },
      product_reference: 'bzip2-libs',
      relates_to_product_reference: 'red_hat_enterprise_linux_9',
    },
    {
      category: 'default_component_of',
      full_product_name: { product_id: 'red_hat_enterprise_linux_9:bzip2' },
      product_reference: 'bzip2',
      relates_to_product_reference: 'red_hat_enterprise_linux_9',
    },
  ]);

  it('returns a component that is known_affected and not in fixed (real CVE-2026-42250/bzip2-libs shape)', () => {
    const productStatus = {
      fixed: ['Red Hat Hardened Images:bzip2-main@x86_64'],
      known_affected: ['red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([{ major: '9', pkg: 'bzip2-libs', fixStatus: 'affected', fixStatusDetail: null }]);
  });

  it('excludes a component that appears in both known_affected and fixed', () => {
    const productStatus = {
      fixed: ['red_hat_enterprise_linux_9:bzip2-libs'],
      known_affected: ['red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([]);
  });

  it('excludes a known_affected id with no entry in the component map (non-RHEL product)', () => {
    const productStatus = {
      fixed: [],
      known_affected: ['confidential_compute_attestation:openshift-sandboxed-containers/osc-podvm-payload-rhel9'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([]);
  });

  it('deduplicates repeated (major, package) pairs', () => {
    const productStatus = {
      fixed: [],
      known_affected: ['red_hat_enterprise_linux_9:bzip2-libs', 'red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([{ major: '9', pkg: 'bzip2-libs', fixStatus: 'affected', fixStatusDetail: null }]);
  });

  it('returns a component listed under under_investigation, not just known_affected (real CVE-2026-56403/expat shape)', () => {
    // Red Hat hasn't confirmed impact either way yet -- narrower confidence
    // than known_affected, but not "ruled out" either, so it's surfaced the
    // same way rather than silently dropped pending a triage that may take a
    // while to land.
    const productStatus = {
      fixed: [],
      known_affected: [],
      under_investigation: ['red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([{ major: '9', pkg: 'bzip2-libs', fixStatus: 'under_investigation', fixStatusDetail: null }]);
  });

  it('excludes an under_investigation id that also appears in fixed', () => {
    const productStatus = {
      fixed: ['red_hat_enterprise_linux_9:bzip2-libs'],
      under_investigation: ['red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([]);
  });

  it('deduplicates a component listed in both known_affected and under_investigation', () => {
    const productStatus = {
      fixed: [],
      known_affected: ['red_hat_enterprise_linux_9:bzip2-libs'],
      under_investigation: ['red_hat_enterprise_linux_9:bzip2-libs'],
    };
    expect(extractUnfixedComponents(productStatus, componentMap)).toEqual([{ major: '9', pkg: 'bzip2-libs', fixStatus: 'affected', fixStatusDetail: null }]);
  });

  it('carries Red Hat\x27s stated reason from remediations (real VEX category/details pairs)', () => {
    const productStatus = { known_affected: ['red_hat_enterprise_linux_9:bzip2-libs', 'red_hat_enterprise_linux_9:bzip2'] };
    const remediations = [
      { category: 'no_fix_planned', details: 'Will not fix', product_ids: ['red_hat_enterprise_linux_9:bzip2-libs'] },
      { category: 'none_available', details: 'Fix deferred', product_ids: ['red_hat_enterprise_linux_9:bzip2'] },
      // A workaround says nothing about whether a fix will come.
      { category: 'workaround', details: 'Do not process untrusted files.', product_ids: ['red_hat_enterprise_linux_9:bzip2'] },
    ];
    expect(extractUnfixedComponents(productStatus, componentMap, remediations)).toEqual([
      { major: '9', pkg: 'bzip2-libs', fixStatus: 'will_not_fix', fixStatusDetail: 'Will not fix' },
      { major: '9', pkg: 'bzip2', fixStatus: 'deferred', fixStatusDetail: 'Fix deferred' },
    ]);
  });

  it('returns an empty array when product_status is missing or malformed', () => {
    expect(extractUnfixedComponents(undefined, componentMap)).toEqual([]);
    expect(extractUnfixedComponents({}, componentMap)).toEqual([]);
  });
});

describe('parseVexVulnerability', () => {
  it('parses cve id, title, and CVSS v3 fields from a real-shaped entry', () => {
    const vuln = {
      cve: 'CVE-2026-42250',
      title: 'bzip2: Denial of Service in bzip2recover via a specially crafted file',
      scores: [{ cvss_v3: { baseScore: 5, baseSeverity: 'MEDIUM', vectorString: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:H' } }],
    };
    expect(parseVexVulnerability(vuln)).toEqual({
      cve: 'CVE-2026-42250',
      title: 'bzip2: Denial of Service in bzip2recover via a specially crafted file',
      severity: 'MEDIUM',
      cvssScore: 5,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:H',
    });
  });

  it('reads Red Hat\'s own impact rating from the impact threat, separately from the CVSS severity', () => {
    const vuln = {
      cve: 'CVE-2026-42250',
      scores: [{ cvss_v3: { baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' } }],
      threats: [{ category: 'exploit_status', details: 'none' }, { category: 'impact', details: 'Moderate' }],
    };
    expect(parseVexVulnerability(vuln)).toMatchObject({ severity: 'HIGH', impact: 'moderate' });
  });

  it('returns null for a non-CVE or missing cve field', () => {
    expect(parseVexVulnerability({ cve: 'not-a-cve' })).toBeNull();
    expect(parseVexVulnerability({})).toBeNull();
  });

  it('returns null for non-object input', () => {
    expect(parseVexVulnerability(null)).toBeNull();
    expect(parseVexVulnerability('CVE-2026-1234')).toBeNull();
  });

  it('tolerates a missing scores array', () => {
    expect(parseVexVulnerability({ cve: 'CVE-2026-1234' })).toEqual({
      cve: 'CVE-2026-1234',
      title: undefined,
      severity: undefined,
      cvssScore: undefined,
      cvssVector: undefined,
    });
  });
});

describe('normalizeVexDoc', () => {
  function buildDoc(overrides: { knownAffected?: string[]; fixed?: string[] } = {}) {
    return {
      product_tree: {
        relationships: [
          {
            category: 'default_component_of',
            full_product_name: { product_id: 'red_hat_enterprise_linux_9:bzip2-libs' },
            product_reference: 'bzip2-libs',
            relates_to_product_reference: 'red_hat_enterprise_linux_9',
          },
        ],
      },
      vulnerabilities: [
        {
          cve: 'CVE-2026-42250',
          title: 'bzip2: Denial of Service in bzip2recover via a specially crafted file',
          scores: [{ cvss_v3: { baseScore: 5, baseSeverity: 'MEDIUM', vectorString: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:H' } }],
          product_status: {
            fixed: overrides.fixed ?? [],
            known_affected: overrides.knownAffected ?? ['red_hat_enterprise_linux_9:bzip2-libs'],
          },
        },
      ],
    };
  }

  it('builds a NormalizedAdvisory with one patchAvailable:false, range-less affectedProduct (real CVE-2026-42250 shape)', () => {
    const result = normalizeVexDoc(buildDoc());
    expect(result).toEqual({
      externalId: 'CVE-2026-42250',
      cveId: 'CVE-2026-42250',
      summary: 'bzip2: Denial of Service in bzip2recover via a specially crafted file',
      severity: 'MEDIUM',
      cvssScore: 5,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:H',
      affectedProducts: [{ vendor: 'red-hat-9', product: 'bzip2-libs', patchAvailable: false, fixStatus: 'affected', fixStatusDetail: null }],
      rawData: { source: 'redhat-vex', cve: 'CVE-2026-42250' },
    });
  });

  it('bounds the major-level unfixed row by the newest fix the document records for that major (real CVE-2022-42895 shape)', () => {
    // Red Hat states "unfixed" per major but "fixed" per release stream: the
    // same document calls RHEL 9 bzip2-libs affected and fixed in 9.2 EUS and 9.3 GA.
    const doc = buildDoc({
      fixed: [
        'AppStream-9.2.0.Z.EUS:bzip2-libs-0:1.0.8-8.el9_2.1.x86_64',
        'BaseOS-9.3.0.GA:bzip2-libs-0:1.0.8-10.el9_3.x86_64',
        'BaseOS-8.9.0.GA:bzip2-libs-0:1.0.6-27.el8_9.x86_64', // another major: ignored
      ],
    }) as { product_tree: { relationships: unknown[] } };
    for (const [stream, nevra] of [
      ['AppStream-9.2.0.Z.EUS', 'bzip2-libs-0:1.0.8-8.el9_2.1.x86_64'],
      ['BaseOS-9.3.0.GA', 'bzip2-libs-0:1.0.8-10.el9_3.x86_64'],
      ['BaseOS-8.9.0.GA', 'bzip2-libs-0:1.0.6-27.el8_9.x86_64'],
    ]) {
      doc.product_tree.relationships.push({
        category: 'default_component_of',
        full_product_name: { product_id: `${stream}:${nevra}` },
        product_reference: nevra,
        relates_to_product_reference: stream,
      });
    }

    expect(normalizeVexDoc(doc)?.affectedProducts).toEqual([
      { vendor: 'red-hat-9', product: 'bzip2-libs', versionEnd: '0:1.0.8-10.el9_3', patchAvailable: false, fixStatus: 'affected', fixStatusDetail: null, streamFixes: ['0:1.0.8-8.el9_2.1', '0:1.0.8-10.el9_3'] },
    ]);
  });

  it('keeps only the newest fix of each stream, and none for a build with no stream tag', () => {
    const doc = buildDoc({
      fixed: [
        'BaseOS-9.2.0.Z.EUS:bzip2-libs-0:1.0.8-8.el9_2.1.x86_64',
        'BaseOS-9.2.0.Z.E4S:bzip2-libs-0:1.0.8-8.el9_2.2.x86_64',
        'BaseOS-9.2.0.Z.EUS:bzip2-libs-0:1.0.8-8.el9_2.1.aarch64',
        'BaseOS-9.0.0.GA:bzip2-libs-0:1.0.8-6.el9.x86_64',
      ],
    }) as { product_tree: { relationships: unknown[] } };
    for (const [stream, nevra] of [
      ['BaseOS-9.2.0.Z.EUS', 'bzip2-libs-0:1.0.8-8.el9_2.1.x86_64'],
      ['BaseOS-9.2.0.Z.E4S', 'bzip2-libs-0:1.0.8-8.el9_2.2.x86_64'],
      ['BaseOS-9.2.0.Z.EUS', 'bzip2-libs-0:1.0.8-8.el9_2.1.aarch64'],
      ['BaseOS-9.0.0.GA', 'bzip2-libs-0:1.0.8-6.el9.x86_64'],
    ]) {
      doc.product_tree.relationships.push({
        category: 'default_component_of',
        full_product_name: { product_id: `${stream}:${nevra}` },
        product_reference: nevra,
        relates_to_product_reference: stream,
      });
    }

    const [row] = normalizeVexDoc(doc)!.affectedProducts;
    expect(row.versionEnd).toBe('0:1.0.8-8.el9_2.2');
    expect(row.streamFixes).toEqual(['0:1.0.8-8.el9_2.2']);
  });

  it('leaves the module stream named after the architecture out of the fix', () => {
    // Real shape (CVE-2026-47023): a stream with a dot in its name, "mariadb:10.11".
    const nevra = 'bzip2-libs-3:10.11.19-1.module+el9.9.0+25318+9e24b01e.x86_64::mariadb:10.11';
    const doc = buildDoc({ fixed: [`AppStream-9.9.0.Z.MAIN:${nevra}`] }) as { product_tree: { relationships: unknown[] } };
    doc.product_tree.relationships.push({
      category: 'default_component_of',
      full_product_name: { product_id: `AppStream-9.9.0.Z.MAIN:${nevra}` },
      product_reference: nevra,
      relates_to_product_reference: 'AppStream-9.9.0.Z.MAIN',
    });

    const [row] = normalizeVexDoc(doc)!.affectedProducts;
    expect(row.versionEnd).toBe('3:10.11.19-1.module+el9.9.0+25318+9e24b01e');
    expect(row).not.toHaveProperty('streamFixes');
  });

  it('records no stream fixes for a row that has no fix at all', () => {
    expect(normalizeVexDoc(buildDoc())?.affectedProducts[0]).not.toHaveProperty('streamFixes');
  });

  it('carries the remediation reason onto the affected product', () => {
    const doc = buildDoc() as { vulnerabilities: Array<Record<string, unknown>> };
    doc.vulnerabilities[0].remediations = [
      { category: 'no_fix_planned', details: 'Out of support scope', product_ids: ['red_hat_enterprise_linux_9:bzip2-libs'] },
    ];
    expect(normalizeVexDoc(doc)?.affectedProducts).toEqual([
      { vendor: 'red-hat-9', product: 'bzip2-libs', patchAvailable: false, fixStatus: 'out_of_support', fixStatusDetail: 'Out of support scope' },
    ]);
  });

  // Real CVE-2025-32462 shape: RHEL 10 fixes are recorded per release stream
  // only, with no major-level "red_hat_enterprise_linux_10" relationship.
  function rhel10FixedDoc(fixed: Array<[string, string]>, extra: Record<string, unknown> = {}) {
    return {
      product_tree: {
        relationships: fixed.map(([stream, nevra]) => ({
          category: 'default_component_of',
          full_product_name: { product_id: `${stream}:${nevra}` },
          product_reference: nevra,
          relates_to_product_reference: stream,
        })),
      },
      vulnerabilities: [{
        cve: 'CVE-2025-32462',
        title: 'sudo: LPE via host option',
        product_status: { fixed: fixed.map(([stream, nevra]) => `${stream}:${nevra}`), ...extra },
      }],
    };
  }

  it('emits fixed rows for RHEL 10, which has no OVAL feed, bounded by the newest fix', () => {
    const result = normalizeVexDoc(rhel10FixedDoc([
      ['BaseOS-10.0.Z', 'sudo-0:1.9.15-8.p5.el10_0.2.x86_64'],
      ['BaseOS-10.0.Z', 'sudo-0:1.9.15-8.p5.el10_0.2.src'],
      ['BaseOS-10.0.Z', 'sudo-debuginfo-0:1.9.15-8.p5.el10_0.2.x86_64'], // debug package: no row
      ['BaseOS-10.1.GA', 'sudo-0:1.9.17-1.el10_1.x86_64'],
      ['BaseOS-9.6.0.Z.MAIN', 'sudo-0:1.9.5p2-10.el9_6.1.x86_64'], // OVAL-covered major: no row
    ]));
    expect(result?.affectedProducts).toEqual([
      { vendor: 'red-hat-10', product: 'sudo', versionEnd: '0:1.9.17-1.el10_1', patchAvailable: true },
    ]);
  });

  it('returns null when only OVAL-covered majors are fixed', () => {
    expect(normalizeVexDoc(rhel10FixedDoc([['BaseOS-9.6.0.Z.MAIN', 'sudo-0:1.9.5p2-10.el9_6.1.x86_64']]))).toBeNull();
  });

  it('keeps a single unfixed row when a RHEL 10 component is both affected and fixed in some stream', () => {
    const doc = rhel10FixedDoc(
      [['AppStream-10.0.Z', 'sudo-0:1.9.15-8.p5.el10_0.2.x86_64']],
      { known_affected: ['red_hat_enterprise_linux_10:sudo'] },
    );
    doc.product_tree.relationships.push({
      category: 'default_component_of',
      full_product_name: { product_id: 'red_hat_enterprise_linux_10:sudo' },
      product_reference: 'sudo',
      relates_to_product_reference: 'red_hat_enterprise_linux_10',
    });
    expect(normalizeVexDoc(doc)?.affectedProducts).toEqual([
      { vendor: 'red-hat-10', product: 'sudo', versionEnd: '0:1.9.15-8.p5.el10_0.2', patchAvailable: false, fixStatus: 'affected', fixStatusDetail: null, streamFixes: ['0:1.9.15-8.p5.el10_0.2'] },
    ]);
  });

  it('returns null when the only known_affected component is already fixed', () => {
    expect(normalizeVexDoc(buildDoc({ fixed: ['red_hat_enterprise_linux_9:bzip2-libs'] }))).toBeNull();
  });

  it('returns null when known_affected has no RHEL-mapped component at all', () => {
    expect(normalizeVexDoc(buildDoc({ knownAffected: ['some_other_product:thing'] }))).toBeNull();
  });

  it('returns null for a document with no product_tree or no vulnerabilities', () => {
    expect(normalizeVexDoc({ vulnerabilities: [] })).toBeNull();
    expect(normalizeVexDoc({ product_tree: {} })).toBeNull();
  });

  it('returns null for non-object input', () => {
    expect(normalizeVexDoc(null)).toBeNull();
    expect(normalizeVexDoc(undefined)).toBeNull();
  });

  const STOCK_TEXT = 'Mitigation for this issue is either not available or the currently available options do not meet the Red Hat Product Security criteria comprising ease of use and deployment, applicability to widespread installation base, or stability.';

  it('carries Red Hat\'s workaround for RHEL, its stock text included, once', () => {
    const doc = buildDoc() as { vulnerabilities: Array<Record<string, unknown>> };
    doc.vulnerabilities[0].remediations = [
      { category: 'workaround', details: `${STOCK_TEXT}\n`, product_ids: ['red_hat_enterprise_linux_9:bzip2-libs'] },
      { category: 'workaround', details: STOCK_TEXT, product_ids: ['red_hat_enterprise_linux_9:bzip2-libs'] },
    ];
    expect(normalizeVexDoc(doc)?.workaround).toBe(STOCK_TEXT);
  });

  it('leaves out a workaround written only for another product', () => {
    const doc = buildDoc() as { vulnerabilities: Array<Record<string, unknown>> };
    doc.vulnerabilities[0].remediations = [
      { category: 'workaround', details: 'Scale the operator down.', product_ids: ['red_hat_openshift_container_platform_4:thing'] },
      { category: 'mitigation', details: 'Blacklist the bzip2 module.', product_ids: ['red_hat_enterprise_linux_9:bzip2-libs'] },
    ];
    expect(normalizeVexDoc(doc)?.workaround).toBe('Blacklist the bzip2 module.');
  });

  it('keeps a CVE fixed on every OVAL-covered major, with no affected products, when it has a workaround for RHEL', () => {
    const doc = rhel10FixedDoc([['BaseOS-9.6.0.Z.MAIN', 'sudo-0:1.9.5p2-10.el9_6.1.x86_64']]) as unknown as { vulnerabilities: Array<Record<string, unknown>> };
    doc.vulnerabilities[0].remediations = [
      { category: 'workaround', details: 'Do not grant host-restricted sudo rules.', product_ids: ['BaseOS-9.6.0.Z.MAIN:sudo-0:1.9.5p2-10.el9_6.1.x86_64'] },
    ];
    const result = normalizeVexDoc(doc);
    expect(result?.affectedProducts).toEqual([]);
    expect(result?.workaround).toBe('Do not grant host-restricted sudo rules.');
  });

  it('still returns null for a workaround on a document that concerns no RHEL 8-10 component', () => {
    const doc = buildDoc({ knownAffected: ['some_other_product:thing'] }) as { product_tree: { relationships: Array<Record<string, unknown>> }; vulnerabilities: Array<Record<string, unknown>> };
    doc.product_tree.relationships[0].relates_to_product_reference = 'red_hat_enterprise_linux_7';
    doc.vulnerabilities[0].remediations = [{ category: 'workaround', details: 'Disable the service.' }];
    expect(normalizeVexDoc(doc)).toBeNull();
  });
});

describe('parseArchiveDate', () => {
  it('reads the date in the archive name as midnight UTC', () => {
    expect(parseArchiveDate('csaf_vex_2026-10-11.tar.zst')?.toISOString()).toBe('2026-10-11T00:00:00.000Z');
  });

  it('is null when the name has no date', () => {
    expect(parseArchiveDate('latest.tar.zst')).toBeNull();
    expect(parseArchiveDate('csaf_vex_2026-13-45.tar.zst')).toBeNull();
  });
});

describe('parseChanges', () => {
  const csv = [
    '"2021/cve-2021-20329.json","2026-10-17T10:23:18+00:00"',
    '"2026/cve-2026-71556.json","2026-10-17T08:36:25+00:00"',
    '"2024/cve-2024-24786.json","2026-10-12T05:14:50+00:00"',
    '"2025/cve-2025-00001.json","2026-10-10T23:59:59+00:00"',
    '"2025/cve-2025-00002.json","2026-10-10T00:00:00+00:00"',
    '"2025/not-a-cve.json","2026-10-17T00:00:00+00:00"',
    'garbage',
    '',
  ].join('\n');

  it('lists the CVE files changed after the given time, in the file\'s order', () => {
    expect(parseChanges(csv, new Date('2026-10-10T00:00:00Z'))).toEqual([
      '2021/cve-2021-20329.json',
      '2026/cve-2026-71556.json',
      '2024/cve-2024-24786.json',
      '2025/cve-2025-00001.json',
    ]);
  });

  it('leaves out what changed at or before that time, and lines that are not a CVE file', () => {
    expect(parseChanges(csv, new Date('2026-10-17T09:00:00Z'))).toEqual(['2021/cve-2021-20329.json']);
    expect(parseChanges(csv, new Date('2027-01-01T00:00:00Z'))).toEqual([]);
  });
});

describe('applyVexChanges', () => {
  const applyChangedDocs = (map: Map<string, NormalizedAdvisory>, docs: unknown[]) =>
    applyVexChanges(map, docs.map(vexChangeOf).filter((c): c is VexChange => c !== undefined));

  function vexDoc(cve: string, knownAffected: string[]) {
    return {
      product_tree: {
        relationships: [
          {
            category: 'default_component_of',
            full_product_name: { product_id: 'red_hat_enterprise_linux_9:bzip2-libs' },
            product_reference: 'bzip2-libs',
            relates_to_product_reference: 'red_hat_enterprise_linux_9',
          },
        ],
      },
      vulnerabilities: [{ cve, title: `title of ${cve}`, product_status: { known_affected: knownAffected } }],
    };
  }
  const affected = ['red_hat_enterprise_linux_9:bzip2-libs'];
  const advisory = (cve: string, summary: string) =>
    ({ externalId: cve, cveId: cve, summary, affectedProducts: [], rawData: {} }) as NormalizedAdvisory;

  it('adds a CVE the archive does not have', () => {
    const map = new Map<string, NormalizedAdvisory>();
    expect(applyChangedDocs(map, [vexDoc('CVE-2026-90001', affected)])).toEqual({ added: 1, replaced: 0, removed: 0 });
    expect(map.get('CVE-2026-90001')?.affectedProducts).toHaveLength(1);
  });

  it('replaces what the archive has with the newer document', () => {
    const map = new Map([['CVE-2026-90002', advisory('CVE-2026-90002', 'old')]]);
    expect(applyChangedDocs(map, [vexDoc('CVE-2026-90002', affected)])).toEqual({ added: 0, replaced: 1, removed: 0 });
    expect(map.get('CVE-2026-90002')?.summary).toBe('title of CVE-2026-90002');
  });

  it('removes a CVE the newer document no longer lists as unfixed', () => {
    const map = new Map([['CVE-2026-90003', advisory('CVE-2026-90003', 'was unfixed')]]);
    // Fixed everywhere now: nothing affected remains.
    expect(applyChangedDocs(map, [vexDoc('CVE-2026-90003', [])])).toEqual({ added: 0, replaced: 0, removed: 1 });
    expect(map.has('CVE-2026-90003')).toBe(false);
  });

  it('ignores a document that is not about a CVE, and one for a CVE it never had', () => {
    const map = new Map([['CVE-2026-90004', advisory('CVE-2026-90004', 'kept')]]);
    expect(applyChangedDocs(map, [{}, { vulnerabilities: [] }, null, vexDoc('CVE-2026-90005', [])])).toEqual({ added: 0, replaced: 0, removed: 0 });
    expect([...map.keys()]).toEqual(['CVE-2026-90004']);
  });
});
