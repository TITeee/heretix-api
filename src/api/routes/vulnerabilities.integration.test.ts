import { describe, it, expect, beforeEach, afterAll, beforeAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { prisma } from '../../db/client.js';
import { resetDb } from '../../test-utils/db.js';
import { createServer } from '../server.js';
import { importAdvisoryData } from '../../worker/advisory-fetcher.js';
import { importOSVData } from '../../worker/osv-fetcher.js';
import { importCveRecords } from '../../worker/cna-importer.js';
import { parseCsaf } from '../../worker/oracle-cpu-fetcher.js';
import { normalizeVersion } from '../../utils/version.js';
import { resetOsvCoverageCache } from '../../utils/osv-coverage.js';

const API_KEY = 'test-api-key'; // matches vitest.integration.config.ts

async function search(app: FastifyInstance, query: string) {
  const res = await app.inject({
    method: 'GET',
    url: `/api/v1/vulnerabilities/search?${query}`,
    headers: { 'x-api-key': API_KEY },
  });
  return { status: res.statusCode, body: res.json() };
}

describe('GET /api/v1/vulnerabilities/search', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  it('rejects requests without a valid x-api-key', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/vulnerabilities/search?package=lodash&version=4.17.20' });
    expect(res.statusCode).toBe(401);
  });

  it('deduplicates the same CVE seeded across OSV, NVD, and Advisory into one result', async () => {
    // No ecosystem is passed in the query: a language ecosystem (e.g. "npm")
    // would make searchVulnerabilities skip NVD/Advisory entirely (they're
    // known to carry false-positive C-library/OS entries for language
    // packages), which would defeat this test's purpose.
    const master = await prisma.vulnerability.create({
      data: { cveId: 'CVE-2026-5555', severity: 'CRITICAL', cvssScore: 9.8 },
    });

    const osv = await prisma.oSVVulnerability.create({
      data: {
        osvId: 'GHSA-dedup-0001',
        cveId: 'CVE-2026-5555',
        source: 'osv',
        rawData: {},
        masterVulnId: master.id,
      },
    });
    await prisma.oSVAffectedPackage.create({
      data: { vulnerabilityId: osv.id, ecosystem: 'npm', packageName: 'dedup-pkg' },
    });

    const nvd = await prisma.nVDVulnerability.create({
      data: { cveId: 'CVE-2026-5555', source: 'nvd', rawData: {}, masterVulnId: master.id },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:a:vendor:dedup-pkg:*:*:*:*:*:*:*:*', vendor: 'vendor', packageName: 'dedup-pkg' },
    });

    const advisory = await prisma.advisoryVulnerability.create({
      data: { source: 'fortinet', externalId: 'FG-IR-dedup-0001', cveId: 'CVE-2026-5555', rawData: {}, masterVulnId: master.id },
    });
    await prisma.advisoryAffectedProduct.create({
      data: { advisoryId: advisory.id, vendor: 'fortinet', product: 'dedup-pkg' },
    });

    const { status, body } = await search(app, 'package=dedup-pkg');
    expect(status).toBe(200);
    expect(body.results).toHaveLength(1);
    expect(body.results[0].externalId).toBe('CVE-2026-5555');
    expect(body.results[0].sources.sort()).toEqual(['fortinet', 'nvd', 'osv']);
  });

  it('finds a PyPI package by any spelling of its name, and other ecosystems by the exact one', async () => {
    const seed = async (osvId: string, ecosystem: string, name: string) => {
      const master = await prisma.vulnerability.create({ data: { osvId } });
      const osv = await prisma.oSVVulnerability.create({ data: { osvId, source: 'osv', rawData: {}, masterVulnId: master.id } });
      await prisma.oSVAffectedPackage.create({
        data: {
          vulnerabilityId: osv.id, ecosystem, packageName: name, introducedVersion: '0', fixedVersion: '3.1.6',
          introducedInt: 0n, fixedInt: normalizeVersion('3.1.6'),
        },
      });
    };
    await seed('GHSA-name-0001', 'PyPI', 'flask-sqlalchemy');
    await seed('GHSA-name-0002', 'npm', 'flask-sqlalchemy');

    const names = ['flask-sqlalchemy', 'Flask-SQLAlchemy', 'flask_sqlalchemy', 'Flask.SQLAlchemy'];
    for (const name of names) {
      const { body } = await search(app, `package=${name}&version=3.1.3&ecosystem=PyPI`);
      expect(body.results.map((r: { externalId: string }) => r.externalId)).toEqual(['GHSA-name-0001']);
    }
    expect((await search(app, 'package=Flask-SQLAlchemy&version=3.1.6&ecosystem=PyPI')).body.results).toEqual([]);
    expect((await search(app, 'package=Flask-SQLAlchemy&version=3.1.3&ecosystem=npm')).body.results).toEqual([]);

    // A batch answers under the name it was asked for.
    const batch = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: names.map((name) => ({ package: name, version: '3.1.3', ecosystem: 'PyPI' })) },
    });
    const { results } = batch.json();
    expect(results.map((r: { package: string }) => r.package)).toEqual(names);
    for (const r of results) expect(r.vulnerabilities).toHaveLength(1);
  });

  it('finds the records of a NuGet package under every casing of its name', async () => {
    const seed = async (osvId: string, ecosystem: string, name: string) => {
      const master = await prisma.vulnerability.create({ data: { osvId } });
      const osv = await prisma.oSVVulnerability.create({ data: { osvId, source: 'osv', rawData: {}, masterVulnId: master.id } });
      await prisma.oSVAffectedPackage.create({
        data: {
          vulnerabilityId: osv.id, ecosystem, packageName: name, introducedVersion: '0', fixedVersion: '3.5.0',
          introducedInt: 0n, fixedInt: normalizeVersion('3.5.0'),
        },
      });
    };
    await seed('GHSA-nuget-0001', 'NuGet', 'jQuery');
    await seed('GHSA-nuget-0002', 'NuGet', 'jquery');
    await seed('GHSA-nuget-0003', 'npm', 'jquery');
    await seed('GHSA-nuget-0004', 'NuGet', 'jquery_ui');

    const ids = async (query: string) =>
      (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId).sort();
    for (const name of ['jQuery', 'jquery', 'JQUERY']) {
      expect(await ids(`package=${name}&version=3.4.1&ecosystem=NuGet`)).toEqual(['GHSA-nuget-0001', 'GHSA-nuget-0002']);
    }
    expect(await ids('package=jquery&version=3.5.0&ecosystem=NuGet')).toEqual([]);
    expect(await ids('package=jQuery&version=3.4.1&ecosystem=npm')).toEqual([]);
    // The name is compared as it is, not as a pattern or as SQL.
    for (const name of ['jquery%', 'jquery-ui', "jquery' OR '1'='1"]) {
      expect(await ids(`package=${encodeURIComponent(name)}&version=3.4.1&ecosystem=NuGet`)).toEqual([]);
    }
  });

  it('returns the KEV date and CISA\'s SSVC answers in every kind of search, null where there are none', async () => {
    const seed = async (cveId: string, data: object) => {
      const master = await prisma.vulnerability.create({ data: { cveId, ...data } });
      const nvd = await prisma.nVDVulnerability.create({ data: { cveId, source: 'nvd', rawData: {}, masterVulnId: master.id } });
      await prisma.nVDAffectedPackage.create({
        data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:a:vendor:ssvc-pkg:*:*:*:*:*:*:*:*', vendor: 'vendor', packageName: 'ssvc-pkg' },
      });
    };
    await seed('CVE-2026-6101', {
      isKev: true, kevDateAdded: new Date('2026-06-20'),
      ssvcExploitation: 'active', ssvcAutomatable: 'yes', ssvcTechnicalImpact: 'total',
    });
    await seed('CVE-2026-6102', {});

    const batch = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'ssvc-pkg', version: '1.0' }] },
    });
    const single = await search(app, 'package=ssvc-pkg&version=1.0');
    const cpe = await app.inject({
      method: 'GET',
      url: '/api/v1/vulnerabilities/search/cpe?cpe=cpe:2.3:a:vendor:ssvc-pkg:1.0:*:*:*:*:*:*:*',
      headers: { 'x-api-key': API_KEY },
    });
    for (const found of [single.body.results, batch.json().results[0].vulnerabilities, cpe.json().results]) {
      const byId = new Map((found as { externalId: string }[]).map((v) => [v.externalId, v]));
      expect(byId.get('CVE-2026-6101')).toMatchObject({
        isKev: true, kevDateAdded: '2026-06-20T00:00:00.000Z', ssvcAutomatable: 'yes', ssvcTechnicalImpact: 'total',
      });
      expect(byId.get('CVE-2026-6102')).toMatchObject({
        isKev: false, kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null,
      });
    }
  });

  it('filters by severity, accepting both a single value and repeated values', async () => {
    for (const [id, severity] of [['CVE-2026-6001', 'CRITICAL'], ['CVE-2026-6002', 'HIGH'], ['CVE-2026-6003', 'MEDIUM']] as const) {
      const master = await prisma.vulnerability.create({ data: { cveId: id, severity } });
      const nvd = await prisma.nVDVulnerability.create({
        data: { cveId: id, source: 'nvd', rawData: {}, masterVulnId: master.id },
      });
      await prisma.nVDAffectedPackage.create({
        data: { vulnerabilityId: nvd.id, cpe: `cpe:2.3:a:vendor:severity-pkg:*:*:*:*:*:*:*:*`, vendor: 'vendor', packageName: 'severity-pkg' },
      });
    }

    // A single occurrence (?severity=X) comes through Fastify's query parser
    // as a bare string, not an array -- the schema must still accept it.
    const single = await search(app, 'package=severity-pkg&severity=CRITICAL');
    expect(single.body.results.map((r: { externalId: string }) => r.externalId)).toEqual(['CVE-2026-6001']);

    const repeated = await search(app, 'package=severity-pkg&severity=CRITICAL&severity=HIGH');
    expect(repeated.body.results.map((r: { externalId: string }) => r.externalId).sort()).toEqual(['CVE-2026-6001', 'CVE-2026-6002']);

    const none = await search(app, 'package=severity-pkg');
    expect(none.body.results).toHaveLength(3);
  });

  it('filters OSV results by version range boundaries (introducedInt/fixedInt)', async () => {
    const master = await prisma.vulnerability.create({ data: { osvId: 'GHSA-range-0001' } });
    const osv = await prisma.oSVVulnerability.create({
      data: { osvId: 'GHSA-range-0001', source: 'osv', rawData: {}, masterVulnId: master.id },
    });
    await prisma.oSVAffectedPackage.create({
      data: {
        vulnerabilityId: osv.id,
        ecosystem: 'npm',
        packageName: 'range-pkg',
        introducedInt: normalizeVersion('1.0.0'),
        fixedInt: normalizeVersion('2.0.0'), // exclusive
      },
    });

    const inRange = await search(app, 'package=range-pkg&version=1.5.0&ecosystem=npm');
    expect(inRange.body.results).toHaveLength(1);

    const beforeRange = await search(app, 'package=range-pkg&version=0.9.0&ecosystem=npm');
    expect(beforeRange.body.results).toHaveLength(0);

    const atFixedBoundary = await search(app, 'package=range-pkg&version=2.0.0&ecosystem=npm');
    expect(atFixedBoundary.body.results).toHaveLength(0);
  });

  it('matches the ecosystem by prefix, with a typed % or _ taken as itself', async () => {
    // A "%" made the prefix match every row (all 4M in production), compared
    // with the wrong version scheme for the distro rows among them.
    const master = await prisma.vulnerability.create({ data: { osvId: 'GHSA-like-0001' } });
    const osv = await prisma.oSVVulnerability.create({
      data: { osvId: 'GHSA-like-0001', source: 'osv', rawData: {}, masterVulnId: master.id },
    });
    await prisma.oSVAffectedPackage.create({
      data: { vulnerabilityId: osv.id, ecosystem: 'npm', packageName: 'like-pkg', introducedInt: 0n },
    });

    expect((await search(app, 'package=like-pkg&version=1.0.0&ecosystem=np')).body.results).toHaveLength(1);
    expect((await search(app, 'package=like-pkg&version=1.0.0&ecosystem=%25')).body.results).toHaveLength(0);
    expect((await search(app, 'package=like-pkg&version=1.0.0&ecosystem=n_m')).body.results).toHaveLength(0);
  });

  it('resolves a Debian binary package name to its source name via DebianSourcePackage', async () => {
    // OSVAffectedPackage is keyed by the Debian source name ("gnupg2"), but
    // the query below uses the installed binary name ("gpgv") -- the two
    // differ because Debian builds many binaries from one source package.
    const master = await prisma.vulnerability.create({ data: { osvId: 'GHSA-debian-0001' } });
    const osv = await prisma.oSVVulnerability.create({
      data: { osvId: 'GHSA-debian-0001', ecosystem: 'Debian:12', source: 'osv', rawData: {}, masterVulnId: master.id },
    });
    await prisma.oSVAffectedPackage.create({
      data: { vulnerabilityId: osv.id, ecosystem: 'Debian:12', packageName: 'gnupg2', affectedVersions: ['2.2.40-1.1'] },
    });
    await prisma.debianSourcePackage.create({
      data: { ecosystem: 'Debian:12', binaryName: 'gpgv', sourceName: 'gnupg2' },
    });

    const byBinaryName = await search(app, 'package=gpgv&version=2.2.40-1.1&ecosystem=Debian:12');
    expect(byBinaryName.body.results).toHaveLength(1);
    expect(byBinaryName.body.results[0].externalId).toBe('GHSA-debian-0001');

    // The source name itself must still work directly (no mapping needed).
    const bySourceName = await search(app, 'package=gnupg2&version=2.2.40-1.1&ecosystem=Debian:12');
    expect(bySourceName.body.results).toHaveLength(1);

    // An unrelated binary name with no mapping row must not match anything.
    const noMapping = await search(app, 'package=unrelated-binary&version=2.2.40-1.1&ecosystem=Debian:12');
    expect(noMapping.body.results).toHaveLength(0);
  });

  it('keeps a confirmed-unfixed RPM-vendor advisory row out of the vendor-blind product search', async () => {
    // Shape RedHatVexFetcher writes for a CVE with no fix yet: no version
    // range at all, patchAvailable: false -- matches unconditionally via
    // matchesRpmVersionRange()'s "no versionEnd" branch, which is exactly why
    // it must never be reachable through a query that doesn't name the RHEL
    // ecosystem explicitly (confirmed live: package=php&ecosystem=bitnami
    // surfaced RHEL9's unfixed CVE-2023-0568 for an unrelated container image).
    const advisory = await prisma.advisoryVulnerability.create({
      data: { source: 'red-hat-vex', externalId: 'CVE-2023-0568', cveId: 'CVE-2023-0568', rawData: {} },
    });
    await prisma.advisoryAffectedProduct.create({
      data: { advisoryId: advisory.id, vendor: 'red-hat-9', product: 'php', patchAvailable: false },
    });

    // Unrelated ecosystem, or none at all: must not surface the RHEL-only row.
    const noEcosystem = await search(app, 'package=php');
    expect(noEcosystem.body.results).toHaveLength(0);

    const unrelatedEcosystem = await search(app, 'package=php&ecosystem=bitnami');
    expect(unrelatedEcosystem.body.results).toHaveLength(0);

    // The RHEL ecosystem, explicitly named, must still find it via searchAdvisoryRpm().
    const rhelEcosystem = await search(app, 'package=php&ecosystem=Red%20Hat:9');
    expect(rhelEcosystem.body.results).toHaveLength(1);
    expect(rhelEcosystem.body.results[0].externalId).toBe('CVE-2023-0568');
  });

  it('keeps a UEK fix off a stock-kernel build of a package both kernels ship, and a stock fix off a UEK build', async () => {
    // Oracle Linux 8: the UEK advisories list bpftool too (fixed in a UEK build), as the stock kernel's do,
    // one of them with no CVE id at all. A fully updated stock bpftool matched every UEK fix by version
    // alone (4.18.0 < 5.15.0): 3,724 results on live data.
    const add = async (externalId: string, cveId: string | null, versionEnd: string) => {
      const advisory = await prisma.advisoryVulnerability.create({ data: { source: 'oracle-linux', externalId, cveId, rawData: {} } });
      await prisma.advisoryAffectedProduct.create({ data: { advisoryId: advisory.id, vendor: 'oracle-linux-8', product: 'bpftool', versionEnd } });
    };
    await add('ELSA-2022-26385', null, '0:5.15.0-100.76.15.el8uek');
    await add('ELSA-2025-1001', 'CVE-2025-1001', '0:5.15.0-200.1.el8uek');
    await add('ELSA-2025-2002', 'CVE-2025-2002', '0:4.18.0-553.200.1.el8_10');
    const ids = async (version: string) =>
      ((await search(app, `package=bpftool&version=${encodeURIComponent(version)}&ecosystem=${encodeURIComponent('Oracle Linux:8')}`)).body.results as { externalId: string }[])
        .map((r) => r.externalId).sort();

    // Stock kernel: only the stock fix, whether or not it is behind.
    expect(await ids('0:4.18.0-553.198.1.el8_10')).toEqual(['ELSA-2025-2002']);
    expect(await ids('0:4.18.0-553.200.1.el8_10')).toEqual([]);
    // UEK build: only the UEK fixes, the one with no CVE id included.
    expect(await ids('0:5.15.0-100.76.14.el8uek')).toEqual(['ELSA-2022-26385', 'ELSA-2025-1001']);
    expect(await ids('0:5.15.0-100.76.15.el8uek')).toEqual(['ELSA-2025-1001']);
  });

  it('finds an unfixed CVE on AlmaLinux/Rocky by borrowing Red Hat\'s own rows (ordinary package, and an unconditional VEX row on a module build)', async () => {
    // AlmaLinux and Rocky publish no unfixed/deferred status of their own
    // (confirmed 2026-11-26 against errata.almalinux.org / errata.rockylinux.org);
    // rpmAdvisoryVendor() routes their queries to the same red-hat-9 rows RHEL
    // itself searches, as a best-effort proxy -- see its comment on
    // RPM_ECOSYSTEM_VENDOR in search-helpers.ts.
    const advisory = await prisma.advisoryVulnerability.create({
      data: { source: 'red-hat-vex', externalId: 'CVE-2026-90001', cveId: 'CVE-2026-90001', rawData: {} },
    });
    await prisma.advisoryAffectedProduct.create({
      data: { advisoryId: advisory.id, vendor: 'red-hat-9', product: 'tftp', patchAvailable: false },
    });

    const almaOrdinary = await search(app, 'package=tftp&version=5.2-50.el9&ecosystem=AlmaLinux:9');
    expect(almaOrdinary.body.results).toHaveLength(1);
    expect(almaOrdinary.body.results[0].externalId).toBe('CVE-2026-90001');
    expect(almaOrdinary.body.results[0].source).toBe('red-hat-vex');

    const rockyOrdinary = await search(app, 'package=tftp&version=5.2-50.el9&ecosystem=Rocky%20Linux:9');
    expect(rockyOrdinary.body.results).toHaveLength(1);

    // An unconditional "confirmed unfixed" row makes no per-stream claim at
    // all (matchesBorrowedModuleBuild()'s comment), so it applies to a
    // module-build query too, same as an ordinary one.
    const almaModule = await search(app, 'package=tftp&version=5.2-50.module_el9.2.0%2B24%2Bca6bd7c2&ecosystem=AlmaLinux:9');
    expect(almaModule.body.results).toHaveLength(1);

    // The native RHEL ecosystem is unaffected by the AlmaLinux/Rocky routing.
    const rhel = await search(app, 'package=tftp&version=5.2-50.el9&ecosystem=Red%20Hat:9');
    expect(rhel.body.results).toHaveLength(1);
  });

  it('finds an unfixed CVE on an AlmaLinux module-build query, normalizing the vendor build+hash trailer and respecting the module stream', async () => {
    // Real NVRs from the 2026-11-26 measurement (php:8.1 on RHEL 9): the same
    // fix, AlmaLinux's own build counter vs Red Hat's.
    const advisory = await prisma.advisoryVulnerability.create({
      data: { source: 'red-hat', externalId: 'CVE-2022-31628', cveId: 'CVE-2022-31628', rawData: {} },
    });
    await prisma.advisoryAffectedProduct.create({
      data: { advisoryId: advisory.id, vendor: 'red-hat-9', product: 'php-module-test', versionStart: '8.0', versionEnd: '0:8.0.27-1.el9_1' },
    });
    await prisma.advisoryAffectedProduct.create({
      data: { advisoryId: advisory.id, vendor: 'red-hat-9', product: 'php-module-test', versionStart: '8.1', versionEnd: '0:8.1.14-1.module+el9.2.0+17911+b059dfc2' },
    });

    // One build before AlmaLinux's own 8.1 fix: affected.
    const before = await search(app, 'package=php-module-test&version=8.1.13-1.module_el9.2.0%2B20%2Baaaaaaaa&ecosystem=AlmaLinux:9');
    expect(before.body.results).toHaveLength(1);
    expect(before.body.results[0].externalId).toBe('CVE-2022-31628');

    // AlmaLinux's own fixed build (its own build counter, not Red Hat's) --
    // not found, despite never numerically matching Red Hat's build+hash.
    const fixed = await search(app, 'package=php-module-test&version=8.1.14-1.module_el9.2.0%2B24%2Bca6bd7c2&ecosystem=AlmaLinux:9');
    expect(fixed.body.results).toHaveLength(0);

    // The unrelated php:8.0 stream's row must not apply to an 8.1 query, even
    // though 8.1 > 8.0 would otherwise look "already past" that row's own fix.
    const stream81 = await search(app, 'package=php-module-test&version=8.1.0-1.module_el9.2.0%2B10%2Baaaaaaaa&ecosystem=AlmaLinux:9');
    expect(stream81.body.results).toHaveLength(1);
    expect(stream81.body.results[0].externalId).toBe('CVE-2022-31628');
  });

  it('does not apply Red Hat\'s borrowed rows to what AlmaLinux\'s own records call fixed for the build', async () => {
    // Real shapes from an AlmaLinux 8.10 host (2026-12-24): Red Hat VEX calls each unfixed, and
    // AlmaLinux's own advisory fixed it at a build the host is past.
    const unfixedByRedHat = (cve: string, product: string) => importAdvisoryData({
      externalId: cve, cveId: cve, rawData: {},
      affectedProducts: [{ vendor: 'red-hat-8', product, patchAvailable: false, fixStatus: 'affected' }],
    }, 'red-hat-vex');
    const fixedByAlma = (id: string, cve: string, name: string, fixed: string) => importOSVData({
      id, modified: '2026-01-01T00:00:00Z', aliases: [], upstream: [cve],
      affected: [{ package: { ecosystem: 'AlmaLinux:8', name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
    });
    // AlmaLinux fixed the kernel CVE ahead of Red Hat (an "A" advisory).
    await unfixedByRedHat('CVE-2026-98276', 'kernel');
    await fixedByAlma('ALSA-2026:A026', 'CVE-2026-98276', 'kernel', '4.18.0-553.184.2.el8_10');
    // A module build: AlmaLinux's fix of the same upstream line (1.33).
    await unfixedByRedHat('CVE-2024-24786', 'buildah');
    await fixedByAlma('ALSA-2024:4246', 'CVE-2024-24786', 'buildah', '2:1.33.8-1.module_el8.10.0+3862+c5a22a8d');
    // A module build of another line (php 8.2 against AlmaLinux's 8.0 fix) is not called fixed.
    await unfixedByRedHat('CVE-2023-0568', 'php');
    await fixedByAlma('ALSA-2023:5926', 'CVE-2023-0568', 'php', '0:8.0.30-1.module_el8.8.0+3640+bc2a9ef3');

    const ids = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    expect(await ids('package=kernel&version=4.18.0-553.190.1.el8_10&ecosystem=AlmaLinux:8')).toEqual([]);
    expect(await ids('package=buildah&version=2:1.33.15-2.module_el8.10.0%2B4327%2Bab8e4068&ecosystem=AlmaLinux:8')).toEqual([]);
    expect(await ids('package=php&version=0:8.2.30-1.module_el8.10.0%2B4100%2Baaaaaaaa&ecosystem=AlmaLinux:8')).toEqual(['CVE-2023-0568']);
    // Before AlmaLinux's fix, AlmaLinux's record itself matches, Red Hat's too.
    expect(await ids('package=kernel&version=4.18.0-553.100.1.el8_10&ecosystem=AlmaLinux:8')).toEqual(['CVE-2026-98276']);
    // RHEL itself is judged by Red Hat's data alone.
    expect(await ids('package=kernel&version=4.18.0-553.190.1.el8_10&ecosystem=Red%20Hat:8')).toEqual(['CVE-2026-98276']);
    // Rocky Linux: the same rule, with its own records.
    await importOSVData({
      id: 'RLSA-2026:A026', modified: '2026-01-01T00:00:00Z', aliases: [], upstream: ['CVE-2026-98276'],
      affected: [{ package: { ecosystem: 'Rocky Linux:8', name: 'kernel' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.18.0-553.184.2.el8_10' }] }] }],
    });
    expect(await ids('package=kernel&version=4.18.0-553.190.1.el8_10&ecosystem=Rocky%20Linux:8')).toEqual([]);

    // The scan asks through the batch search, which shares the lookup.
    const batch = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [
        { package: 'kernel', version: '4.18.0-553.190.1.el8_10', ecosystem: 'AlmaLinux:8' },
        { package: 'kernel', version: '4.18.0-553.190.1.el8_10', ecosystem: 'Red Hat:8' },
      ] },
    });
    expect(batch.json().results.map((r: { vulnerabilities: { externalId: string }[] }) => r.vulnerabilities.map((v) => v.externalId)))
      .toEqual([[], ['CVE-2026-98276']]);
  });

  it('keeps Red Hat\'s rows when the distribution\'s records still match, or Red Hat has a fix of its own', async () => {
    // Two AlmaLinux advisories for one CVE: the first fix is reached, the second (a fix of an
    // incomplete one) is not. The distribution still calls the build affected, so Red Hat's
    // statement stays beside its record.
    await importAdvisoryData({
      externalId: 'CVE-2026-98301', cveId: 'CVE-2026-98301', rawData: {},
      affectedProducts: [{ vendor: 'red-hat-8', product: 'libfoo', patchAvailable: false, fixStatus: 'affected' }],
    }, 'red-hat-vex');
    for (const [id, fixed] of [['ALSA-2026:1001', '1.0-2.el8_10'], ['ALSA-2026:1002', '1.0-4.el8_10']]) {
      await importOSVData({
        id, modified: '2026-01-01T00:00:00Z', aliases: [], upstream: ['CVE-2026-98301'],
        affected: [{ package: { ecosystem: 'AlmaLinux:8', name: 'libfoo' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
      });
    }
    const libfoo = (await search(app, 'package=libfoo&version=1.0-3.el8_10&ecosystem=AlmaLinux:8')).body.results;
    expect(libfoo.map((r: { externalId: string }) => r.externalId)).toEqual(['CVE-2026-98301']);
    expect(libfoo[0].sources).toEqual(expect.arrayContaining(['osv', 'red-hat-vex']));

    // Red Hat fixed it again later (an RHSA newer than AlmaLinux's only advisory): that fix is
    // one AlmaLinux may not have shipped yet, so it is not set aside.
    await importAdvisoryData({
      externalId: 'RHSA-2026:9002', cveId: 'CVE-2026-98302', rawData: {},
      affectedProducts: [{ vendor: 'red-hat-8', product: 'libbar', versionEnd: '0:2.0-5.el8_10', patchAvailable: true }],
    }, 'red-hat');
    await importOSVData({
      id: 'ALSA-2026:1003', modified: '2026-01-01T00:00:00Z', aliases: [], upstream: ['CVE-2026-98302'],
      affected: [{ package: { ecosystem: 'AlmaLinux:8', name: 'libbar' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0:2.0-3.el8_10' }] }] }],
    });
    const libbar = (await search(app, 'package=libbar&version=0:2.0-4.el8_10&ecosystem=AlmaLinux:8')).body.results;
    expect(libbar.map((r: { externalId: string }) => r.externalId)).toEqual(['CVE-2026-98302']);
    expect(libbar[0].fixedVersion).toBe('0:2.0-5.el8_10');
  });

  it('reports every CVE of an AlmaLinux advisory, for the installed module stream only', async () => {
    const alsa = (id: string, stream: string, fixed: string, upstream: string[], ecosystem = 'AlmaLinux:9') => importOSVData({
      id, modified: '2026-01-01T00:00:00Z', summary: `Important: ${stream} security update`, aliases: [], upstream,
      affected: [{ package: { ecosystem, name: 'postgresql-server' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
    });
    await alsa('ALSA-2026:2001', 'postgresql:15', '0:15.8-1.module_el9.4.0+100+aaaaaaaa', ['CVE-2026-70001', 'CVE-2026-70002']);
    await alsa('ALSA-2026:2002', 'postgresql:16', '0:16.4-1.module_el9.4.0+101+bbbbbbbb', ['CVE-2026-70002', 'CVE-2026-70003']);
    // Red Hat: a fix of the 15 stream in a later point release, and an "unfixed" statement
    // about the second CVE of an advisory the later build below has reached.
    await importAdvisoryData({
      externalId: 'RHSA-2026:2003', cveId: 'CVE-2026-70004', rawData: {},
      affectedProducts: [{ vendor: 'red-hat-9', product: 'postgresql-server', versionStart: '15.0', versionEnd: '0:15.10-1.module+el9.5.0+22000+cccccccc', patchAvailable: true }],
    }, 'red-hat');
    await importAdvisoryData({
      externalId: 'CVE-2026-70002', cveId: 'CVE-2026-70002', rawData: {},
      affectedProducts: [{ vendor: 'red-hat-9', product: 'postgresql-server', patchAvailable: false, fixStatus: 'affected' }],
    }, 'red-hat-vex');

    const find = async (version: string, ecosystem = 'AlmaLinux:9') => {
      const { body } = await search(app, `package=postgresql-server&version=${encodeURIComponent(version)}&ecosystem=${encodeURIComponent(ecosystem)}`);
      return new Map<string, { fixedVersion: string | null; aliases: string[] }>(body.results.map((r: { externalId: string }) => [r.externalId, r]));
    };
    const old = await find('0:15.3-1.module_el9.2.0+40+dddddddd');
    expect([...old.keys()].sort()).toEqual(['CVE-2026-70001', 'CVE-2026-70002', 'CVE-2026-70004']);
    expect(old.get('CVE-2026-70002')).toMatchObject({ fixedVersion: '0:15.8-1.module_el9.4.0+100+aaaaaaaa' });
    expect(old.get('CVE-2026-70002')!.aliases).toContain('ALSA-2026:2001');

    // Past the 15 stream's fixes: neither the 16 stream's nor Red Hat's statement is left.
    expect([...(await find('0:15.10-1.module_el9.5.0+120+eeeeeeee')).keys()]).toEqual([]);

    // Rocky Linux names one stream only; AlmaLinux's advisories tell the other.
    await alsa('RLSA-2026:2002', 'postgresql:16', '0:16.4-1.module+el9.4.0+201+bbbbbbbb', ['CVE-2026-70003'], 'Rocky Linux:9');
    expect([...(await find('0:15.10-1.module+el9.5.0+220+eeeeeeee', 'Rocky Linux:9')).keys()]).toEqual(['CVE-2026-70002']);

    // The detail of a CVE that is not the advisory's first still shows the advisory.
    const detail = await app.inject({ method: 'GET', url: '/api/v1/vulnerabilities/CVE-2026-70002', headers: { 'x-api-key': API_KEY } });
    expect(detail.json().osvVulnerabilities.map((v: { osvId: string }) => v.osvId).sort()).toEqual(['ALSA-2026:2001', 'ALSA-2026:2002']);
  });

  it("gives an AlmaLinux or Rocky Linux module build a fix their repositories can offer", async () => {
    const own = (id: string, cve: string, ecosystem: string, fixed: string) => importOSVData({
      id, modified: '2026-01-01T00:00:00Z', summary: 'Important: container-tools:rhel8 security update', aliases: [], upstream: [cve],
      affected: [{ package: { ecosystem, name: 'podman' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
    });
    const redHat = (id: string, cve: string, release: number) => importAdvisoryData({
      externalId: id, cveId: cve, rawData: {},
      affectedProducts: [{ vendor: 'red-hat-8', product: 'podman', versionEnd: `4:4.9.4-${release}.module+el8.10.0+25615+6af25571`, patchAvailable: true }],
    }, 'red-hat');
    await own('ALSA-2026:3001', 'CVE-2026-71001', 'AlmaLinux:8', '4:4.9.4-40.module_el8.10.0+4433+ea999944');
    await own('RLSA-2026:3001', 'CVE-2026-71001', 'Rocky Linux:8', '4:4.9.4-40.module+el8.10.0+2100+ea999944');
    await redHat('RHSA-2026:3001', 'CVE-2026-71001', 40);
    // Only Red Hat's advisory names this one.
    await redHat('RHSA-2026:3002', 'CVE-2026-71002', 41);

    const fixes = async (version: string, ecosystem: string) => {
      const { body } = await search(app, `package=podman&version=${encodeURIComponent(version)}&ecosystem=${encodeURIComponent(ecosystem)}`);
      return Object.fromEntries(body.results.map((r: { externalId: string; fixedVersion: string | null }) => [r.externalId, r.fixedVersion]));
    };
    expect(await fixes('4:4.9.4-39.module_el8.10.0+4382+a1d09433', 'AlmaLinux:8')).toEqual({
      'CVE-2026-71001': '4:4.9.4-40.module_el8.10.0+4433+ea999944',
      'CVE-2026-71002': '4:4.9.4-41.module+el8.10.0',
    });
    expect(await fixes('4:4.9.4-39.module+el8.10.0+2000+a1d09433', 'Rocky Linux:8')).toEqual({
      'CVE-2026-71001': '4:4.9.4-40.module+el8.10.0+2100+ea999944',
      'CVE-2026-71002': '4:4.9.4-41.module+el8.10.0',
    });
    // The distribution's build of the fix clears it; Red Hat's own hosts keep Red Hat's number.
    expect(await fixes('4:4.9.4-41.module_el8.10.0+4440+2cd220d6', 'AlmaLinux:8')).toEqual({});
    expect(await fixes('4:4.9.4-40.module+el8.10.0+25615+6af25571', 'Red Hat:8')).toEqual({
      'CVE-2026-71002': '4:4.9.4-41.module+el8.10.0+25615+6af25571',
    });
  });

  it('compares PAN rows in hotfix order, and every other vendor as before', async () => {
    // One PAN-OS maintenance-release range as parseCsaf() now writes it
    // (CVE-2025-0126's 10.2 line: 10.2.5 up to, not including, 10.2.9-h13).
    await importAdvisoryData({
      externalId: 'CVE-2026-7001',
      cveId: 'CVE-2026-7001',
      rawData: {},
      affectedProducts: [
        { vendor: 'paloalto', product: 'PAN-OS', versionStart: '10.2.5', versionEnd: '10.2.9-h13', versionFixed: '10.2.9-h13', patchAvailable: true },
      ],
    }, 'paloalto');
    // A non-PAN vendor whose "-<letter>" suffix still means a pre-release.
    await importAdvisoryData({
      externalId: 'CVE-2026-7002',
      cveId: 'CVE-2026-7002',
      rawData: {},
      affectedProducts: [{ vendor: 'examplevendor', product: 'example-product', versionEnd: '2.0.0', patchAvailable: true }],
    }, 'advisory-example');

    const hits = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    for (const affected of ['10.2.5', '10.2.9', '10.2.9-h1', '10.2.9-h12']) {
      expect(await hits(`package=PAN-OS&version=${affected}`), affected).toEqual(['CVE-2026-7001']);
    }
    // With normalizeVersion() the bound "10.2.9-h13" encoded below 10.2.9, so
    // 10.2.9 itself fell outside the range and the fixed hotfix was not
    // distinguishable from the ones before it.
    for (const unaffected of ['10.2.4', '10.2.4-h30', '10.2.9-h13', '10.2.9-h14', '10.2.10']) {
      expect(await hits(`package=PAN-OS&version=${unaffected}`), unaffected).toEqual([]);
    }

    const pan = await search(app, 'package=PAN-OS&version=10.2.9-h1');
    expect(pan.body.results[0]).toMatchObject({ fixedVersion: '10.2.9-h13', approximateMatch: false });

    expect(await hits('package=example-product&version=2.0.0-beta')).toEqual(['CVE-2026-7002']);
    expect(await hits('package=example-product&version=2.0.0')).toEqual([]);
  });

  it('matches Oracle rows by their ranges and lines, in Oracle\'s version order', async () => {
    // Rows as parseCsaf() writes them from a CSPU (oracle-version.ts).
    const csaf = (cve: string, products: Array<[string, string, string]>) => ({
      document: { title: 't', tracking: { id: 'cspunov2026csaf' } },
      product_tree: { branches: [{ category: 'vendor', name: 'Oracle', branches: products.map(([id, product, version]) => ({
        category: 'product_name', name: product,
        branches: [version.startsWith('>=')
          ? { category: 'product_version_range', name: version, product: { name: product, product_id: id } }
          : { category: 'product_version', name: `${product} Version ${version}`, product: { name: `${product} Version ${version}`, product_id: id } }],
      })) }] },
      vulnerabilities: [{ cve, product_status: { known_affected: products.map(([id]) => id) } }],
    });
    for (const adv of [
      ...parseCsaf(csaf('CVE-2026-7101', [['J21', 'Oracle Java SE', '21.0.13.0.3'], ['J8', 'Oracle Java SE', '8u511b33']]), 'cspunov2026'),
      ...parseCsaf(csaf('CVE-2026-7102', [['DB', 'Oracle Database Server', '>=19.3|<=19.32']]), 'cspunov2026'),
      ...parseCsaf(csaf('CVE-2026-7103', [['WLS', 'Oracle WebLogic Server', '12.2.1.4.0']]), 'cspunov2026'),
    ]) {
      await importAdvisoryData(adv, 'advisory-oracle-cpu');
    }
    const hits = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    // Java: every update of the 21 line up to the CSPU build, and Java 8 however it is written.
    for (const affected of ['21', '21.0.10', '21.0.13', '21.0.13%2B11-LTS-250', '21.0.13.0.2', '8u401', '1.8.0_511']) {
      expect(await hits(`package=Java%20SE&version=${affected}`), affected).toEqual(['CVE-2026-7101']);
    }
    for (const unaffected of ['21.0.14', '17.0.20', '25.0.1', '8u521', '1.8.0_521']) {
      expect(await hits(`package=Java%20SE&version=${unaffected}`), unaffected).toEqual([]);
    }

    // Database: the range, both ends included, whichever way the release update is written.
    for (const affected of ['19.3', '19.30', '19.32', '19.32.0.0.0']) {
      expect(await hits(`package=Database&version=${affected}`), affected).toEqual(['CVE-2026-7102']);
    }
    for (const unaffected of ['19.33', '19.2', '21.3']) {
      expect(await hits(`package=Database&version=${unaffected}`), unaffected).toEqual([]);
    }

    // WebLogic: the release only, and the match is approximate since its patch level is unknown.
    for (const affected of ['12.2.1.4.0', '12.2.1.4']) {
      expect(await hits(`package=WebLogic%20Server&version=${affected}`), affected).toEqual(['CVE-2026-7103']);
    }
    for (const unaffected of ['12.2.1.3.0', '14.1.1.0.0']) {
      expect(await hits(`package=WebLogic%20Server&version=${unaffected}`), unaffected).toEqual([]);
    }
    const weblogic = await search(app, 'package=WebLogic%20Server&version=12.2.1.4.0');
    expect(weblogic.body.results[0]).toMatchObject({ approximateMatch: true, fixedVersion: null });
    const java = await search(app, 'package=Java%20SE&version=21.0.10');
    expect(java.body.results[0]).toMatchObject({ approximateMatch: false, fixedVersion: null });
  });

  it('does not offer the end heretix set on an open CNA range as the fix, and still offers the CNA\'s own fix', async () => {
    // CVE-2026-123637's shape: every BIG-IP branch "lessThan: *", none fixed.
    await importCveRecords([{
      cveMetadata: { cveId: 'CVE-2026-7401', datePublished: '2026-11-18T00:00:00Z' },
      containers: { cna: { providerMetadata: { shortName: 'f5' }, affected: [{
        vendor: 'F5', product: 'BIG-IP', defaultStatus: 'unknown',
        versions: [
          { version: '21.1.0', lessThan: '*', status: 'affected', versionType: 'custom' },
          { version: '17.5.0', lessThan: '*', status: 'affected', versionType: 'custom' },
          { version: '17.1.0', lessThan: '*', status: 'affected', versionType: 'custom' },
        ],
      }] } },
    }, {
      cveMetadata: { cveId: 'CVE-2026-7402', datePublished: '2026-11-17T00:00:00Z' },
      containers: { cna: { providerMetadata: { shortName: 'f5' }, affected: [{
        vendor: 'F5', product: 'BIG-IP',
        versions: [{ version: '17.1.0', lessThan: '17.1.3', status: 'affected', versionType: 'custom' }],
      }] } },
    }]);

    const fixes = async (version: string) => Object.fromEntries(
      (await search(app, `package=F5%20BIG-IP&version=${version}`)).body.results
        .map((r: { externalId: string; fixedVersion: string | null }) => [r.externalId, r.fixedVersion]),
    );
    expect(await fixes('17.1.1')).toEqual({ 'CVE-2026-7401': null, 'CVE-2026-7402': '17.1.3' });
    expect(await fixes('17.5.1')).toEqual({ 'CVE-2026-7401': null });
  });

  it("returns F5's Engineering Hotfixes with the CVE's affected ranges, and no fixed version for them", async () => {
    await importCveRecords([{
      cveMetadata: { cveId: 'CVE-2026-7403', datePublished: '2026-11-18T00:00:00Z' },
      containers: { cna: { providerMetadata: { shortName: 'f5' }, affected: [{
        vendor: 'F5', product: 'BIG-IP',
        versions: [{ version: '17.1.0', lessThan: '*', status: 'affected', versionType: 'custom',
          changes: [{ at: 'BIGIP-17.1.3.7.0.21.4-ENG', status: 'unaffected' }] }],
      }] } },
    }]);

    const res = await app.inject({ method: 'GET', url: '/api/v1/vulnerabilities/CVE-2026-7403', headers: { 'x-api-key': API_KEY } });
    const ranges = res.json().cnaVulnerability.affectedProducts;
    expect(ranges.map((r: { versionStart: string; hotfixes: string[] }) => [r.versionStart, r.hotfixes])).toEqual([['17.1.0', ['BIGIP-17.1.3.7.0.21.4-ENG']]]);

    const found = await search(app, 'package=F5%20BIG-IP&version=17.1.3.7');
    expect(found.body.results.find((r: { externalId: string }) => r.externalId === 'CVE-2026-7403')).toMatchObject({ fixedVersion: null });
  });

  it('returns a search newest published first, the undated last, and pages from that order', async () => {
    const dates: Array<[string, string | undefined]> = [
      ['CVE-2026-7301', '2020-01-01T00:00:00Z'],
      ['CVE-2026-7302', undefined],
      ['CVE-2026-7303', '2026-11-18T00:00:00Z'],
      ['CVE-2026-7304', '2024-05-05T00:00:00Z'],
    ];
    for (const [cve, date] of dates) {
      await importAdvisoryData({
        externalId: cve,
        cveId: cve,
        rawData: {},
        ...(date && { publishedAt: new Date(date) }),
        affectedProducts: [{ vendor: 'examplevendor', product: 'dated-widget', versionEnd: '2.0.0', patchAvailable: true }],
      }, 'advisory-example');
    }
    const ids = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    expect(await ids('package=dated-widget')).toEqual(['CVE-2026-7303', 'CVE-2026-7304', 'CVE-2026-7301', 'CVE-2026-7302']);
    expect(await ids('package=dated-widget&limit=2')).toEqual(['CVE-2026-7303', 'CVE-2026-7304']);
    expect(await ids('package=dated-widget&limit=2&offset=2')).toEqual(['CVE-2026-7301', 'CVE-2026-7302']);
  });

  it('finds a CNA product whatever case the record wrote and the package is typed in', async () => {
    // CVE-2026-115560's shape: the PHP Group writes "PHP", and a package is typed as NVD's CPE has it ("php").
    await importCveRecords([{
      cveMetadata: { cveId: 'CVE-2026-7601', datePublished: '2026-11-19T00:00:00Z' },
      containers: { cna: { providerMetadata: { shortName: 'php' }, affected: [{
        vendor: 'PHP Group', product: 'PHP', defaultStatus: 'unaffected',
        versions: [
          { version: '0', lessThan: '8.2.36', status: 'affected', versionType: 'semver' },
          { version: '8.3.0', lessThan: '8.3.37', status: 'affected', versionType: 'semver' },
        ],
      }] } },
    }, {
      // A product another vendor names alike but is not the same word: not found by "php".
      cveMetadata: { cveId: 'CVE-2026-7602', datePublished: '2026-11-19T00:00:00Z' },
      containers: { cna: { providerMetadata: { shortName: 'acme' }, affected: [{
        vendor: 'Acme', product: 'PHPMonitor', defaultStatus: 'unaffected',
        versions: [{ version: '0', lessThan: '9.9', status: 'affected', versionType: 'semver' }],
      }] } },
    }]);

    const found = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    for (const pkg of ['php', 'PHP', 'Php']) {
      expect(await found(`package=${pkg}&version=8.2.1`), pkg).toEqual(['CVE-2026-7601']);
    }
    expect(await found('package=php&version=8.3.40')).toEqual([]);
    expect(await found('package=php&version=8.3.36')).toEqual(['CVE-2026-7601']);
    const hit = (await search(app, 'package=php&version=8.2.1')).body.results[0];
    expect(hit).toMatchObject({ sources: ['cna'], fixedVersion: '8.2.36', approximateMatch: false });

    // The scan asks through the batch search, which shares the lookup.
    const batch = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'php', version: '8.2.1' }, { package: 'PHP', version: '8.2.1' }] },
    });
    expect(batch.statusCode).toBe(200);
    for (const r of batch.json().results) {
      expect(r.vulnerabilities.map((v: { externalId: string }) => v.externalId), r.package).toEqual(['CVE-2026-7601']);
    }
  });

  it('says which Windows builds it cannot judge, instead of an empty result alone', async () => {
    const unjudged = async (packages: { package: string; version: string; ecosystem?: string }[]) => {
      const res = await app.inject({
        method: 'POST', url: '/api/v1/vulnerabilities/search/batch', headers: { 'x-api-key': API_KEY }, payload: { packages },
      });
      expect(res.statusCode).toBe(200);
      return Object.fromEntries((res.json().coverage.unknownBuild ?? []).map((u: { package: string; reason: string }) => [u.package, u.reason]));
    };
    const ask = (product: string, version: string) => ({ package: product, version, ecosystem: 'advisory' });
    // Builds no other test asks about: search results are cached across tests.
    const server2022 = ask('Windows Server 2022', '10.0.20348.7777');

    // Nothing of Microsoft's loaded: none of its products can be judged.
    const before = await unjudged([server2022, ask('Microsoft Exchange Server', '15.2.1544.7')]);
    expect(before['Windows Server 2022']).toMatch(/not loaded/);
    expect(before['Microsoft Exchange Server']).toMatch(/not loaded/);

    const releases: [string, number][] = [['2016', 14393], ['2019', 17763], ['2022', 20348], ['2025', 26100]];
    await importAdvisoryData({
      externalId: 'CVE-2026-7012', cveId: 'CVE-2026-7012', rawData: {},
      affectedProducts: [
        ...releases.flatMap(([release, build]) => [`Windows Server ${release}`, `Windows Server ${release} (Server Core installation)`]
          .map(product => ({ vendor: 'microsoft', product, versionEnd: `10.0.${build}.6000`, versionFixed: `10.0.${build}.6000`, patchAvailable: true }))),
        { vendor: 'microsoft', product: 'Microsoft .NET Framework 4.8 on Windows Server 2022', versionEnd: '4.8.4700.0', versionFixed: '4.8.4700.0', patchAvailable: true },
      ],
    }, 'advisory-microsoft');

    // One request for all of them: the batch search is rate limited, across the tests of this file.
    // Judged: every covered release, behind on updates and past every fix alike, and a package
    // that only shares the word, in another ecosystem.
    const judged = [
      ...releases.flatMap(([release, build]) => [`Windows Server ${release}`, `Windows Server ${release} (Server Core installation)`]
        .flatMap(product => [ask(product, `10.0.${build}.7`), ask(product, `10.0.${build}.9999`)])),
      ask('Microsoft .NET Framework 4.8 on Windows Server 2022', '4.8.4800.0'),
      { package: 'windows', version: '1.0.0', ecosystem: 'npm' },
      { package: 'sql server', version: '1.0.0', ecosystem: 'npm' },
      ask('MySQL Server', '8.0.1'),
    ];
    expect(await unjudged(judged)).toEqual({});

    expect(await unjudged([
      ask('Windows Server 2012 R2', '6.3.9600.22000'),
      ask('Windows 11', '10.0.22631.1'),
      ask('Microsoft .NET Framework 4.8 on Windows Server 2012 R2', '4.8.4700.0'),
      // Windows Server 2025's build under 2022's name is past every 2022 fix.
      ask('Windows Server 2022', '10.0.26100.1'),
      ask('Windows Server 2019', '1809'),
      // Not the names these are stored under.
      ask('windows server 2025', '10.0.26100.1'),
      ask('.NET Framework 4.8', '4.8.4600.0'),
      ask('SQL Server', '16.0.4000.1'),
      ask('microsoft sql server', '16.0.4000.1'),
      ask('Exchange Server 2019', '15.2.1544.25'),
      ask('Exchange 2019', '15.2.1544.25'),
    ])).toEqual({
      'Windows Server 2012 R2': expect.stringMatching(/no data for this product/),
      'Windows 11': expect.stringMatching(/no data for this product/),
      'Microsoft .NET Framework 4.8 on Windows Server 2012 R2': expect.stringMatching(/no data for this product/),
      'Windows Server 2022': expect.stringMatching(/not one of this Windows Server release/),
      'Windows Server 2019': expect.stringMatching(/not a full build number/),
      'windows server 2025': expect.stringMatching(/"Windows Server 2022"/),
      '.NET Framework 4.8': expect.stringMatching(/"Microsoft .NET Framework 4.8 on Windows Server 2022"/),
      'SQL Server': expect.stringMatching(/"Microsoft SQL Server"/),
      'microsoft sql server': expect.stringMatching(/"Microsoft SQL Server"/),
      'Exchange Server 2019': expect.stringMatching(/"Microsoft Exchange Server"/),
      'Exchange 2019': expect.stringMatching(/"Microsoft Exchange Server"/),
    });

    // The single search says the same, and without a version only what has no data at all.
    const single = async (query: string) => (await search(app, `${query}&ecosystem=advisory`)).body.coverage;
    expect(await single('package=Windows%20Server%202022&version=21H2')).toEqual({
      noData: [], unknownBuild: [{ package: 'Windows Server 2022', version: '21H2', reason: expect.stringMatching(/not a full build number/) }],
    });
    expect(await single('package=Windows%20Server%202022&version=10.0.20348.7')).toEqual({ noData: [] });
    expect(await single('package=Windows%20Server%202022')).toEqual({ noData: [] });
    expect(await single('package=Windows%2011')).toEqual({
      noData: [], unknownBuild: [{ package: 'Windows 11', version: '', reason: expect.stringMatching(/no data for this product/) }],
    });
    expect(await single('package=SQL%20Server')).toEqual({
      noData: [], unknownBuild: [{ package: 'SQL Server', version: '', reason: expect.stringMatching(/"Microsoft SQL Server"/) }],
    });
    // An ecosystem that is not loaded, too.
    expect((await search(app, 'package=lodash&version=4.17.20&ecosystem=npm')).body.coverage).toEqual({ noData: [{ ecosystem: 'npm', packages: 1 }] });
  });

  it('judges an Exchange build by its cumulative update, and warns when it has none on record', async () => {
    // Shape MsrcFetcher writes: one row per cumulative update, from the update's first build.
    await importAdvisoryData({
      externalId: 'CVE-2026-7010',
      cveId: 'CVE-2026-7010',
      severity: 'HIGH',
      rawData: {},
      affectedProducts: [
        { vendor: 'microsoft', product: 'Microsoft Exchange Server', versionStart: '15.2.1544.0', versionEnd: '15.02.1544.033', versionFixed: '15.02.1544.033', patchAvailable: true },
        { vendor: 'microsoft', product: 'Microsoft Exchange Server', versionStart: '15.2.2562.0', versionEnd: '15.02.2562.020', versionFixed: '15.02.2562.020', patchAvailable: true },
      ],
    }, 'advisory-microsoft');

    const hits = async (version: string) =>
      (await search(app, `package=Microsoft%20Exchange%20Server&version=${version}&ecosystem=advisory`)).body.results.map((r: { externalId: string }) => r.externalId);
    expect(await hits('15.2.1544.25')).toEqual(['CVE-2026-7010']);
    expect(await hits('15.2.1544.33')).toEqual([]);
    // Another cumulative update is bounded by its own fix only.
    expect(await hits('15.2.2562.10')).toEqual(['CVE-2026-7010']);
    expect(await hits('15.2.2562.20')).toEqual([]);
    // A fix of 1544 says nothing about a build of 2562 above it.
    expect(await hits('15.2.2562.30')).toEqual([]);

    const batch = (version: string) => app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'Microsoft Exchange Server', version, ecosystem: 'advisory' }] },
    });
    expect((await batch('15.2.1544.25')).json().coverage.unknownBuild).toBeUndefined();
    // 15.2.1748 (2019 CU15) has no row here, and 15.1.2375 (2016 CU21) is long out of support.
    for (const version of ['15.2.1748.10', '15.1.2375.7']) {
      const body = (await batch(version)).json();
      expect(body.results[0].vulnerabilities, version).toEqual([]);
      expect(body.coverage.unknownBuild, version).toEqual([expect.objectContaining({ package: 'Microsoft Exchange Server', version })]);
    }
  });

  it('judges a SQL Server build by its own track, and warns for a release with no fix on record', async () => {
    // Shape MsrcFetcher writes: the GDR track from the release, the cumulative updates from their thousand.
    await importAdvisoryData({
      externalId: 'CVE-2026-7020',
      cveId: 'CVE-2026-7020',
      severity: 'HIGH',
      rawData: {},
      affectedProducts: [
        { vendor: 'microsoft', product: 'Microsoft SQL Server', versionStart: '16.0.0.0', versionEnd: '16.0.1230.4', versionFixed: '16.0.1230.4', patchAvailable: true },
        { vendor: 'microsoft', product: 'Microsoft SQL Server', versionStart: '16.0.4000.0', versionEnd: '16.0.4335.5', versionFixed: '16.0.4335.5', patchAvailable: true },
        { vendor: 'microsoft', product: 'Microsoft SQL Server', versionStart: '15.0.0.0', versionEnd: '15.0.2220.5', versionFixed: '15.0.2220.5', patchAvailable: true },
      ],
    }, 'advisory-microsoft');

    const hits = async (version: string) =>
      (await search(app, `package=Microsoft%20SQL%20Server&version=${version}&ecosystem=advisory`)).body.results.map((r: { externalId: string }) => r.externalId);
    // 2022 on the GDR track and on the cumulative updates, each bounded by its own fix.
    expect(await hits('16.0.1000.6')).toEqual(['CVE-2026-7020']);
    expect(await hits('16.0.1230.4')).toEqual([]);
    expect(await hits('16.0.4200.1')).toEqual(['CVE-2026-7020']);
    expect(await hits('16.0.4335.5')).toEqual([]);
    // Another release's fix says nothing about this one: a 2017 build (14.x) is not judged by the 2019 rows (15.x).
    expect(await hits('14.0.1000.169')).toEqual([]);

    const batch = (version: string) => app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'Microsoft SQL Server', version, ecosystem: 'advisory' }] },
    });
    expect((await batch('16.0.4200.1')).json().coverage.unknownBuild).toBeUndefined();
    // 2014 (12.x) is out of support: no row of its release.
    const body = (await batch('12.0.6024.0')).json();
    expect(body.results[0].vulnerabilities).toEqual([]);
    expect(body.coverage.unknownBuild).toEqual([expect.objectContaining({ package: 'Microsoft SQL Server', version: '12.0.6024.0' })]);
  });

  it('reads a Windows Server at a hotpatch build as fixed for its hotpatch month, and leaves every other build to the regular updates', async () => {
    // WS2025 builds as MSRC lays them out: regular 33,822 < hotpatch 33,917 < regular 33,991 (utils/hotpatch.ts).
    const hotpatch = (build: string) => ({ product: 'Windows Server 2025', kb: '1', fixedBuild: build, buildKind: 'OS build', subType: 'Security Hotpatch Update' });
    const add = (cve: string, regular: string, hotpatchBuilds: string[], rawExtra: object = {}) =>
      importAdvisoryData({
        externalId: cve,
        cveId: cve,
        severity: 'HIGH',
        rawData: { hotpatchFixes: hotpatchBuilds.map(hotpatch), ...rawExtra },
        affectedProducts: [{ vendor: 'microsoft', product: 'Windows Server 2025', versionEnd: regular, versionFixed: regular, patchAvailable: true }],
      }, 'advisory-microsoft');
    // Fixed in the hotpatch month (regular 33,991, hotpatch 33,917), by a later out-of-band hotpatch,
    // by a regular update only, and one the regular update fixed before.
    await add('CVE-2026-9001', '10.0.26100.33991', ['10.0.26100.33917']);
    await add('CVE-2026-9002', '10.0.26100.33991', ['10.0.26100.33922']);
    await add('CVE-2026-9003', '10.0.26100.34029', []);
    await add('CVE-2026-9004', '10.0.26100.33822', []);
    // A build that is a regular update's and also a hotpatch's names no track.
    await add('CVE-2026-9005', '10.0.26100.33991', ['10.0.26100.33822']);
    // The spellings of an older MSRC document ("SecurityHotpatchUpdate") and Azure's count as hotpatches.
    await add('CVE-2026-9007', '10.0.26100.33991', ['10.0.26100.33910'], {});
    await prisma.advisoryVulnerability.updateMany({ where: { externalId: 'CVE-2026-9007' }, data: { rawData: { hotpatchFixes: [{ ...hotpatch('10.0.26100.33910'), subType: 'SecurityHotpatchUpdate' }] } } });
    // MSRC kinds that are no hotpatch ("Monthly Rollup") do not make a build one.
    await importAdvisoryData({
      externalId: 'CVE-2026-9006', cveId: 'CVE-2026-9006', severity: 'HIGH',
      rawData: { hotpatchFixes: [{ ...hotpatch('10.0.26100.33900'), subType: 'Monthly Rollup' }] },
      affectedProducts: [{ vendor: 'microsoft', product: 'Windows Server 2025', versionEnd: '10.0.26100.33991', versionFixed: '10.0.26100.33991', patchAvailable: true }],
    }, 'advisory-microsoft');

    const hits = async (build: string) =>
      ((await search(app, `package=Windows%20Server%202025&version=${build}&ecosystem=advisory`)).body.results as { externalId: string }[]).map(r => r.externalId).sort();

    // The hotpatch build 33,917 reached the hotpatch fixes at or below it (9001, and 9005's at 33,822); the later
    // hotpatch's (9002), the regular-only one (9003) and the kind that is no hotpatch (9006) are still open.
    expect(await hits('10.0.26100.33917')).toEqual(['CVE-2026-9002', 'CVE-2026-9003', 'CVE-2026-9006']);
    // (9007's hotpatch fix at 33,910, in the older spelling, is cleared too.)
    // The later hotpatch build clears 9002 too.
    expect(await hits('10.0.26100.33922')).toEqual(['CVE-2026-9003', 'CVE-2026-9006']);
    // The regular builds, as before: 33,822 is also a hotpatch build here (CVE-2026-9005) and so names no track.
    expect(await hits('10.0.26100.33822')).toEqual(['CVE-2026-9001', 'CVE-2026-9002', 'CVE-2026-9003', 'CVE-2026-9005', 'CVE-2026-9006', 'CVE-2026-9007']);
    expect(await hits('10.0.26100.33991')).toEqual(['CVE-2026-9003']);
    // A build between the regular ones that no hotpatch has (a preview update, say) keeps the regular comparison.
    expect(await hits('10.0.26100.33950')).toEqual(['CVE-2026-9001', 'CVE-2026-9002', 'CVE-2026-9003', 'CVE-2026-9005', 'CVE-2026-9006', 'CVE-2026-9007']);
  });

  it('compares Windows Server builds by build and UBR, and returns Microsoft\'s rating', async () => {
    // Shape MsrcFetcher writes: affected below the October 2026 update's build.
    await importAdvisoryData({
      externalId: 'CVE-2026-7003',
      cveId: 'CVE-2026-7003',
      severity: 'HIGH',
      distroPriority: 'Important',
      rawData: {},
      affectedProducts: [
        { vendor: 'microsoft', product: 'Windows Server 2022', versionEnd: '10.0.20348.5761', versionFixed: '10.0.20348.5761', patchAvailable: true },
      ],
    }, 'advisory-microsoft');

    const hits = async (query: string) => (await search(app, query)).body.results.map((r: { externalId: string }) => r.externalId);

    // normalizeVersion() clamps every component to 999, so all of these used
    // to compare equal to the bound.
    for (const affected of ['10.0.20348.1', '10.0.20348.999', '10.0.20348.5622', '10.0.20348.5760']) {
      expect(await hits(`package=Windows%20Server%202022&version=${affected}&ecosystem=advisory`), affected).toEqual(['CVE-2026-7003']);
    }
    for (const unaffected of ['10.0.20348.5761', '10.0.20348.10000']) {
      expect(await hits(`package=Windows%20Server%202022&version=${unaffected}&ecosystem=advisory`), unaffected).toEqual([]);
    }
    // Server Core is its own MSRC product name.
    expect(await hits('package=Windows%20Server%202022%20(Server%20Core%20installation)&version=10.0.20348.1&ecosystem=advisory')).toEqual([]);

    const res = await search(app, 'package=Windows%20Server%202022&version=10.0.20348.5622&ecosystem=advisory');
    expect(res.body.results[0]).toMatchObject({
      sources: ['advisory-microsoft'],
      severity: 'HIGH',
      distroPriority: 'Important',
      fixedVersion: '10.0.20348.5761',
      approximateMatch: false,
    });
    // MSRC tagged it with no role, so it applies to every server (this one has no tag at all).
    expect(res.body.results[0]).not.toHaveProperty('requiresFeatures');
    expect(res.body.results[0]).not.toHaveProperty('component');
  });

  it('names the Windows features a finding in an optional server role needs, in the batch search too', async () => {
    const windows = (externalId: string, component: string) => importAdvisoryData({
      externalId,
      cveId: externalId,
      component,
      rawData: {},
      affectedProducts: [
        { vendor: 'microsoft', product: 'Windows Server 2022', versionEnd: '10.0.20348.5761', versionFixed: '10.0.20348.5761', patchAvailable: true },
      ],
    }, 'advisory-microsoft');
    await windows('CVE-2026-7004', 'Role: DNS Server');
    await windows('CVE-2026-7005', 'Windows Kernel');

    const byId = (results: Array<{ externalId: string; requiresFeatures?: string[]; component?: string }>) =>
      Object.fromEntries(results.map(r => [r.externalId, [r.component ?? null, r.requiresFeatures ?? null]]));
    // The component is returned for every finding that has one; the features only for a role.
    const want = { 'CVE-2026-7004': ['Role: DNS Server', ['DNS-Server-Full-Role']], 'CVE-2026-7005': ['Windows Kernel', null] };

    // A version no other test searches: results are cached per (package, version, ecosystem) for 30 s.
    const single = await search(app, 'package=Windows%20Server%202022&version=10.0.20348.5000&ecosystem=advisory');
    expect(byId(single.body.results)).toEqual(want);

    const batch = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'Windows Server 2022', version: '10.0.20348.5000', ecosystem: 'advisory' }] },
    });
    expect(byId(batch.json().results[0].vulnerabilities)).toEqual(want);
  });
});

describe('GET /api/v1/vulnerabilities/search — distroPriority', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  it('returns Ubuntu\'s own priority next to the CVE-wide severity, only for the Ubuntu match', async () => {
    // NVD rates the CVE HIGH; Ubuntu rates it negligible for its package.
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-6161', severity: 'HIGH', cvssScore: 7.5 } });
    await importOSVData({
      id: 'UBUNTU-CVE-2026-6161',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-6161'],
      severity: [
        { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
        { type: 'Ubuntu', score: 'negligible' },
      ],
      affected: [{ package: { ecosystem: 'Ubuntu:24.04:LTS', name: 'demo-pkg' }, versions: ['1.0-1'] }],
    });
    await importOSVData({
      id: 'GHSA-demo-0001',
      modified: '2026-01-01T00:00:00Z',
      aliases: ['CVE-2026-6161'],
      affected: [{ package: { ecosystem: 'npm', name: 'demo-pkg' }, versions: ['1.0.0'] }],
    });

    const ubuntu = await search(app, 'package=demo-pkg&version=1.0-1&ecosystem=Ubuntu:24.04:LTS');
    expect(ubuntu.body.results).toHaveLength(1);
    expect(ubuntu.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6161', severity: 'HIGH', distroPriority: 'negligible' });

    const npm = await search(app, 'package=demo-pkg&version=1.0.0&ecosystem=npm');
    expect(npm.body.results).toHaveLength(1);
    expect(npm.body.results[0]).toMatchObject({ severity: 'HIGH', distroPriority: null });
  });

  it('returns Debian\'s urgency for the queried release, which can differ between releases', async () => {
    await importOSVData({
      id: 'DEBIAN-CVE-2026-6262',
      modified: '2026-01-01T00:00:00Z',
      upstream: ['CVE-2026-6262'],
      affected: [
        { package: { ecosystem: 'Debian:12', name: 'demo-src' }, versions: ['1.0-1'], ecosystem_specific: { urgency: 'unimportant' } },
        { package: { ecosystem: 'Debian:13', name: 'demo-src' }, versions: ['1.0-1'], ecosystem_specific: { urgency: 'low' } },
      ],
    });

    const bookworm = await search(app, 'package=demo-src&version=1.0-1&ecosystem=Debian:12');
    expect(bookworm.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6262', distroPriority: 'unimportant' });
    const trixie = await search(app, 'package=demo-src&version=1.0-1&ecosystem=Debian:13');
    expect(trixie.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6262', distroPriority: 'low' });
  });

  it('returns the Debian security tracker\'s no-dsa status as fixStatus for an unfixed Debian match', async () => {
    await importOSVData({
      id: 'DEBIAN-CVE-2026-6565',
      modified: '2026-01-01T00:00:00Z',
      upstream: ['CVE-2026-6565'],
      affected: [
        { package: { ecosystem: 'Debian:12', name: 'demo-deb' }, versions: ['1.0-1'], ecosystem_specific: { urgency: 'not yet assigned' } },
      ],
    });
    await prisma.debianTrackerStatus.create({
      data: { ecosystem: 'Debian:12', sourcePackage: 'demo-deb', vulnId: 'CVE-2026-6565', status: 'open', urgency: 'not yet assigned', nodsa: 'Minor issue', nodsaReason: 'ignored' },
    });

    const res = await search(app, 'package=demo-deb&version=1.0-1&ecosystem=Debian:12');
    expect(res.body.results).toHaveLength(1);
    expect(res.body.results[0]).toMatchObject({
      externalId: 'CVE-2026-6565',
      distroPriority: 'not yet assigned',
      fixStatus: 'will_not_fix',
      fixStatusDetail: 'ignored: Minor issue',
    });
  });

  it('returns Red Hat\'s reason for a missing fix as fixStatus, next to its impact', async () => {
    // Shape RedHatVexFetcher writes for an unfixed CVE Red Hat will not fix.
    await importAdvisoryData({
      externalId: 'CVE-2026-6464',
      cveId: 'CVE-2026-6464',
      distroPriority: 'moderate',
      rawData: {},
      affectedProducts: [{
        vendor: 'red-hat-9', product: 'demo-unfixed', patchAvailable: false,
        fixStatus: 'will_not_fix', fixStatusDetail: 'Will not fix',
      }],
    }, 'red-hat-vex');

    const rhel = await search(app, 'package=demo-unfixed&version=0:2.0-1.el9&ecosystem=Red%20Hat:9');
    expect(rhel.body.results).toHaveLength(1);
    expect(rhel.body.results[0]).toMatchObject({
      externalId: 'CVE-2026-6464',
      fixedVersion: null,
      distroPriority: 'moderate',
      fixStatus: 'will_not_fix',
      fixStatusDetail: 'Will not fix',
    });
  });

  it('leaves out low-priority unfixed findings from a batch that asks, and names them', async () => {
    const unfixed = (externalId: string, distroPriority: string) => importAdvisoryData({
      externalId, cveId: externalId, distroPriority, rawData: {},
      affectedProducts: [{
        vendor: 'red-hat-9', product: 'demo-deferred', patchAvailable: false,
        fixStatus: 'deferred', fixStatusDetail: 'Fix deferred',
      }],
    }, 'red-hat-vex');
    await unfixed('CVE-2026-6465', 'moderate');
    await unfixed('CVE-2026-6466', 'important');

    const batch = async (excludeUnfixed?: boolean) => (await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'demo-deferred', version: '0:2.0-1.el9', ecosystem: 'Red Hat:9' }], excludeUnfixed },
    })).json().results[0];
    const ids = (r: { vulnerabilities: { externalId: string }[] }) => r.vulnerabilities.map(v => v.externalId).sort();

    const all = await batch();
    expect(ids(all)).toEqual(['CVE-2026-6465', 'CVE-2026-6466']);
    expect(all.excludedIds).toBeUndefined();

    const left = await batch(true);
    expect(ids(left)).toEqual(['CVE-2026-6466']);
    expect(left).toMatchObject({ total: 1, truncated: false, excluded: 1, excludedIds: ['CVE-2026-6465'] });
    // The cached search itself is untouched.
    expect(ids(await batch())).toEqual(['CVE-2026-6465', 'CVE-2026-6466']);
  });

  // RHEL 9 kernel known_affected, fixed only in 9.2 E4S: the row is bounded by that older build,
  // which a 9.8 host cannot update to.
  it('gives no fixed version older than the installed build for an unfixed RHEL row', async () => {
    await importAdvisoryData({
      externalId: 'CVE-2026-6262',
      cveId: 'CVE-2026-6262',
      rawData: {},
      affectedProducts: [{
        vendor: 'red-hat-9', product: 'demo-kernel', versionEnd: '0:5.14.0-284.200.1.el9_2',
        streamFixes: ['0:5.14.0-284.200.1.el9_2'], patchAvailable: false,
        fixStatus: 'affected', fixStatusDetail: 'Affected',
      }],
    }, 'red-hat-vex');

    const [current, eus] = await Promise.all([
      search(app, 'package=demo-kernel&version=5.14.0-687.58.1.el9_8&ecosystem=Red%20Hat:9'),
      search(app, 'package=demo-kernel&version=5.14.0-284.190.1.el9_2&ecosystem=Red%20Hat:9'),
    ]);
    expect(current.body.results).toHaveLength(1);
    expect(current.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6262', fixedVersion: null, fixStatus: 'affected' });
    // A build behind the fix of its own stream still gets that fix.
    expect(eus.body.results).toHaveLength(1);
    expect(eus.body.results[0]).toMatchObject({ fixedVersion: '0:5.14.0-284.200.1.el9_2' });
  });

  // One SonicWall row lists affected versions from two release lines but names the older
  // line's fix, which is below a 6.5 installation.
  it('gives no vendor fixed version below the installed version', async () => {
    await importAdvisoryData({
      externalId: 'CVE-2026-6161',
      cveId: 'CVE-2026-6161',
      rawData: {},
      affectedProducts: [{
        vendor: 'sonicwall', product: 'demo-sonicos', affectedVersions: ['6.2.7.9', '6.5.2.2'],
        versionFixed: '6.2.7.10', patchAvailable: true,
      }],
    }, 'advisory-sonicwall');

    const [newer, older] = await Promise.all([
      search(app, 'package=demo-sonicos&version=6.5.2.2'),
      search(app, 'package=demo-sonicos&version=6.2.7.9'),
    ]);
    expect(newer.body.results).toHaveLength(1);
    expect(newer.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6161', fixedVersion: null });
    expect(older.body.results[0]).toMatchObject({ fixedVersion: '6.2.7.10' });
  });

  it('returns Red Hat\'s per-CVE impact for an RHEL match', async () => {
    await importAdvisoryData({
      externalId: 'RHSA-2026:0001/CVE-2026-6363',
      cveId: 'CVE-2026-6363',
      severity: 'HIGH', // the whole RHSA's rating
      distroPriority: 'low', // this CVE's own impact
      rawData: {},
      affectedProducts: [{ vendor: 'red-hat-9', product: 'demo-rpm', versionEnd: '0:1.0-2.el9' }],
    }, 'red-hat');

    const rhel = await search(app, 'package=demo-rpm&version=0:1.0-1.el9&ecosystem=Red%20Hat:9');
    expect(rhel.body.results).toHaveLength(1);
    expect(rhel.body.results[0]).toMatchObject({ externalId: 'CVE-2026-6363', distroPriority: 'low' });
  });
});

describe('GET /api/v1/vulnerabilities/search/cpe', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
  });

  // Each test has a product of its own: the search keeps its results for a moment.
  async function seed(cveId: string, product: string, rows: object[], publishedAt?: Date) {
    const master = await prisma.vulnerability.create({ data: { cveId, publishedAt } });
    const nvd = await prisma.nVDVulnerability.create({ data: { cveId, source: 'nvd', rawData: {}, publishedAt, masterVulnId: master.id } });
    await prisma.nVDAffectedPackage.createMany({
      data: rows.map((r) => ({ vulnerabilityId: nvd.id, vendor: 'acme', packageName: product, ...r })),
    });
  }

  async function searchCpe(product: string, version: string, query = '') {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/vulnerabilities/search/cpe?cpe=cpe:2.3:o:acme:${product}:${version}:*:*:*:*:*:*:*${query}`,
      headers: { 'x-api-key': API_KEY },
    });
    expect(res.statusCode).toBe(200);
    return res.json() as { results: { externalId: string; fixedVersion: string | null }[]; total: number; truncated: boolean };
  }

  it('pages through every CVE once, newest first, and says when there are more', async () => {
    const ids = Array.from({ length: 120 }, (_, i) => `CVE-2026-${7000 + i}`);
    for (const [i, id] of ids.entries()) {
      // Two rows each, and pairs of equal dates: neither may repeat a CVE or leave one out.
      await seed(id, 'paged-os', [{}, {}], new Date(Date.UTC(2026, 0, 1 + Math.floor(i / 2))));
    }

    const first = await searchCpe('paged-os', '1.0');
    expect(first).toMatchObject({ total: 120, truncated: true });
    expect(first.results).toHaveLength(50);
    expect(first.results[0].externalId).toBe('CVE-2026-7118');

    const pages = [
      await searchCpe('paged-os', '1.0', '&limit=100'),
      await searchCpe('paged-os', '1.0', '&limit=100&offset=100'),
    ];
    expect(pages.map((p) => p.truncated)).toEqual([true, false]);
    const found = pages.flatMap((p) => p.results.map((r) => r.externalId));
    expect(found).toHaveLength(120);
    expect([...found].sort()).toEqual(ids);

    // A page that ends exactly at the last result has nothing after it.
    expect(await searchCpe('paged-os', '1.0', '&limit=60&offset=60')).toMatchObject({ total: 120, truncated: false });
  });

  it('matches a version it cannot order only when it is the one asked for', async () => {
    await seed('CVE-2026-7201', 'exact-os', [{ exactVersion: 'v200r007c00spcb00' }]);
    await seed('CVE-2026-7202', 'exact-os', [{ introducedInt: normalizeVersion('1.0'), fixedInt: normalizeVersion('3.0'), versionEndExcluding: '3.0' }]);

    expect((await searchCpe('exact-os', '2.0')).results.map((r) => r.externalId)).toEqual(['CVE-2026-7202']);
    expect((await searchCpe('exact-os', '4.0')).results).toEqual([]);
  });

  it('names the fix that is above the installed version', async () => {
    await seed('CVE-2026-7301', 'fixed-os', [
      { versionEndExcluding: '2.5', fixedInt: null },
      { introducedInt: normalizeVersion('3.0'), fixedInt: normalizeVersion('3.4'), versionEndExcluding: '3.4' },
    ]);
    expect((await searchCpe('fixed-os', '3.1')).results).toMatchObject([{ externalId: 'CVE-2026-7301', fixedVersion: '3.4' }]);
  });
});

describe('GET /api/v1/vulnerabilities/:id/cpe', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  async function getCpe(app: FastifyInstance, id: string, product: string) {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/vulnerabilities/${encodeURIComponent(id)}/cpe?product=${encodeURIComponent(product)}`,
      headers: { 'x-api-key': API_KEY },
    });
    return { status: res.statusCode, body: res.json() };
  }

  it('resolves a vendor-bulletin product label to its NVD CPE vendor:product', async () => {
    const nvd = await prisma.nVDVulnerability.create({
      data: { cveId: 'CVE-2026-1001', source: 'nvd', rawData: {} },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:o:paloaltonetworks:pan-os:10.2.7:h1:*:*:*:*:*:*', vendor: 'paloaltonetworks', packageName: 'pan-os' },
    });

    const { status, body } = await getCpe(app, 'CVE-2026-1001', 'PAN-OS');
    expect(status).toBe(200);
    expect(body).toEqual({
      cpe: 'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*',
      vendor: 'paloaltonetworks',
      product: 'pan-os',
    });
  });

  it('matches a spaced product label against an underscored CPE product token', async () => {
    const nvd = await prisma.nVDVulnerability.create({
      data: { cveId: 'CVE-2026-1002', source: 'nvd', rawData: {} },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:a:cisco:firepower_management_center:7.2:*:*:*:*:*:*:*', vendor: 'cisco', packageName: 'firepower_management_center' },
    });

    const { status, body } = await getCpe(app, 'CVE-2026-1002', 'Firepower Management Center');
    expect(status).toBe(200);
    expect(body.vendor).toBe('cisco');
    expect(body.product).toBe('firepower_management_center');
  });

  it('picks the vendor the caller asked about when a shared-component CVE spans multiple vendors', async () => {
    const nvd = await prisma.nVDVulnerability.create({
      data: { cveId: 'CVE-2026-1003', source: 'nvd', rawData: {} },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*', vendor: 'paloaltonetworks', packageName: 'pan-os' },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:o:siemens:ruggedcom_ape1808_firmware:-:*:*:*:*:*:*:*', vendor: 'siemens', packageName: 'ruggedcom_ape1808_firmware' },
    });

    const { status, body } = await getCpe(app, 'CVE-2026-1003', 'PAN-OS');
    expect(status).toBe(200);
    expect(body.vendor).toBe('paloaltonetworks');
  });

  it('returns 404 when the CVE has no CPE configuration data at all', async () => {
    await prisma.nVDVulnerability.create({ data: { cveId: 'CVE-2026-1004', source: 'nvd', rawData: {} } });

    const { status } = await getCpe(app, 'CVE-2026-1004', 'PAN-OS');
    expect(status).toBe(404);
  });

  it('returns 404 for an unknown CVE', async () => {
    const { status } = await getCpe(app, 'CVE-2026-9999', 'PAN-OS');
    expect(status).toBe(404);
  });

  it('returns 404 rather than guessing when the product label matches more than one distinct vendor:product', async () => {
    const nvd = await prisma.nVDVulnerability.create({
      data: { cveId: 'CVE-2026-1005', source: 'nvd', rawData: {} },
    });
    // Same product name string, two different vendors — an ambiguous match
    // that must not be resolved arbitrarily.
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:a:vendor-a:ambiguous_tool:*:*:*:*:*:*:*:*', vendor: 'vendor-a', packageName: 'ambiguous_tool' },
    });
    await prisma.nVDAffectedPackage.create({
      data: { vulnerabilityId: nvd.id, cpe: 'cpe:2.3:a:vendor-b:ambiguous_tool:*:*:*:*:*:*:*:*', vendor: 'vendor-b', packageName: 'ambiguous_tool' },
    });

    const { status } = await getCpe(app, 'CVE-2026-1005', 'ambiguous tool');
    expect(status).toBe(404);
  });
});

describe('GET /api/v1/vulnerabilities/suggest', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  async function suggest(query: string) {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/vulnerabilities/suggest?${query}`,
      headers: { 'x-api-key': API_KEY },
    });
    return res.json() as {
      suggestions: string[];
      details: { name: string; sources: string[]; vendors: string[]; ecosystems: string[]; matchedBy: string }[];
    };
  }

  async function seedNvd(cveId: string, rows: { vendor: string; packageName: string; ecosystem?: string }[]) {
    const nvd = await prisma.nVDVulnerability.create({ data: { cveId, source: 'nvd', rawData: {} } });
    for (const r of rows) {
      await prisma.nVDAffectedPackage.create({
        data: { vulnerabilityId: nvd.id, cpe: `cpe:2.3:a:${r.vendor}:${r.packageName}:*:*:*:*:*:*:*:*`, ...r },
      });
    }
  }

  async function seedCna(cveId: string, products: { vendor: string; product: string }[]) {
    const cna = await prisma.cnaVulnerability.create({ data: { cveId, cnaShortName: 'test', rawAffected: [] } });
    for (const p of products) {
      await prisma.cnaAffectedProduct.create({ data: { vulnerabilityId: cna.id, ...p } });
    }
  }

  it('still completes a prefix typed the way the name is stored', async () => {
    await seedNvd('CVE-2026-7001', [{ vendor: 'apache', packageName: 'http_server' }, { vendor: 'apache', packageName: 'tomcat' }]);
    const body = await suggest('q=http_s');
    expect(body.suggestions).toEqual(['http_server']);
    expect(body.details[0]).toEqual({ name: 'http_server', sources: ['nvd'], vendors: ['apache'], ecosystems: [], matchedBy: 'name' });
  });

  it('ignores case and treats a space like the underscore or hyphen the name is stored with', async () => {
    await seedNvd('CVE-2026-7002', [{ vendor: 'ivanti', packageName: 'connect_secure' }, { vendor: 'f5', packageName: 'big-ip_access_policy_manager' }]);
    await seedCna('CVE-2026-7003', [{ vendor: 'brother', product: 'BR-6208AC' }, { vendor: 'x', product: 'Connect Secure Gateway' }]);

    expect((await suggest('q=CONNECT_S')).suggestions).toEqual(['connect_secure']);
    expect((await suggest('q=Connect%20secure')).suggestions).toEqual(['Connect Secure Gateway', 'connect_secure']);
    expect((await suggest('q=big%20ip')).suggestions).toEqual(['big-ip_access_policy_manager']);
    expect((await suggest('q=br-6208')).suggestions).toEqual(['BR-6208AC']);
  });

  it('lists a vendor\'s products after the names that match what was typed, saying which vendor they came from', async () => {
    await seedNvd('CVE-2026-7004', [
      { vendor: 'ivanti', packageName: 'connect_secure' },
      { vendor: 'ivanti', packageName: 'endpoint_manager' },
      { vendor: 'someone', packageName: 'ivanti_helper' },
    ]);
    const body = await suggest('q=ivanti');
    expect(body.suggestions).toEqual(['ivanti_helper', 'connect_secure', 'endpoint_manager']);
    expect(body.details.map((d) => [d.name, d.matchedBy, d.vendors])).toEqual([
      ['ivanti_helper', 'name', ['someone']],
      ['connect_secure', 'vendor', ['ivanti']],
      ['endpoint_manager', 'vendor', ['ivanti']],
    ]);
  });

  it('puts the exact name before longer names, and keeps one entry per name with every source it came from', async () => {
    await seedNvd('CVE-2026-7005', [{ vendor: 'a', packageName: 'nginx' }, { vendor: 'a', packageName: 'nginx_agent' }]);
    await seedCna('CVE-2026-7006', [{ vendor: 'f5', product: 'nginx' }]);
    const body = await suggest('q=Nginx');
    expect(body.suggestions).toEqual(['nginx', 'nginx_agent']);
    expect(body.details[0].sources).toEqual(['nvd', 'cna']);
    // The vendors of both sources, alphabetical.
    expect(body.details[0].vendors).toEqual(['a', 'f5']);
  });

  it('says whose product every suggestion is, not only the ones matched through a vendor: all its vendors, and the ecosystem families of its OSV packages', async () => {
    await seedNvd('CVE-2026-7010', [
      { vendor: 'oracle', packageName: 'http_server' },
      { vendor: 'apache', packageName: 'http_server' },
      { vendor: 'ibm', packageName: 'http_server' },
    ]);
    await seedCna('CVE-2026-7011', [{ vendor: 'brother', product: 'BR-6208AC' }]);
    const osv = await prisma.oSVVulnerability.create({ data: { osvId: 'GHSA-sugg-0001', source: 'osv', rawData: {} } });
    for (const ecosystem of ['npm', 'Debian:12', 'Debian:11']) {
      await prisma.oSVAffectedPackage.create({ data: { vulnerabilityId: osv.id, ecosystem, packageName: 'sugg-lib' } });
    }

    const nvd = await suggest('q=http_s');
    expect(nvd.details[0].vendors).toEqual(['apache', 'ibm', 'oracle']);

    const cna = await suggest('q=br-6208');
    expect(cna.details[0]).toMatchObject({ name: 'BR-6208AC', sources: ['cna'], vendors: ['brother'], ecosystems: [] });

    const lib = await suggest('q=sugg');
    expect(lib.details[0]).toMatchObject({ name: 'sugg-lib', sources: ['osv'], vendors: [], ecosystems: ['Debian', 'npm'] });
  });

  it('keeps the vendor the typed text matched first, then the others alphabetically', async () => {
    await seedNvd('CVE-2026-7012', [
      { vendor: 'zeta', packageName: 'shared_product' },
      { vendor: 'alpha', packageName: 'shared_product' },
      { vendor: 'mid', packageName: 'shared_product' },
    ]);
    const body = await suggest('q=mid');
    expect(body.details.find((d) => d.name === 'shared_product')).toMatchObject({ matchedBy: 'vendor', vendors: ['mid', 'alpha', 'zeta'] });
  });

  it('does not use the CPE vendor or CNA products when an ecosystem narrows the search', async () => {
    await seedNvd('CVE-2026-7007', [{ vendor: 'ivanti', packageName: 'connect_secure', ecosystem: 'Debian:12' }]);
    await seedCna('CVE-2026-7008', [{ vendor: 'x', product: 'Debian Thing' }]);
    expect((await suggest('q=ivanti&ecosystem=Debian')).suggestions).toEqual([]);
    expect((await suggest('q=debian&ecosystem=Debian')).suggestions).toEqual([]);
    expect((await suggest('q=connect&ecosystem=Debian')).suggestions).toEqual(['connect_secure']);
  });

  it('treats a typed % or _ as itself', async () => {
    await seedNvd('CVE-2026-7009', [{ vendor: 'ivanti', packageName: 'connect_secure' }, { vendor: 'ivanti2', packageName: 'other' }]);
    expect((await suggest('q=iv%25')).suggestions).toEqual([]);
    expect((await suggest('q=ivanti_')).suggestions).toEqual([]);
  });
});

describe('GET /api/v1/vulnerabilities/search with a product catalog name', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  async function ids(query: string): Promise<string[]> {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/vulnerabilities/search?${query}`,
      headers: { 'x-api-key': API_KEY },
    });
    return (res.json().results as { externalId: string }[]).map((r) => r.externalId).sort();
  }

  async function seedNvd(cveId: string, rows: { vendor: string; packageName: string }[]) {
    const master = await prisma.vulnerability.create({ data: { cveId, severity: 'HIGH', cvssScore: 7.5 } });
    const nvd = await prisma.nVDVulnerability.create({ data: { cveId, source: 'nvd', rawData: {}, masterVulnId: master.id } });
    for (const r of rows) {
      await prisma.nVDAffectedPackage.create({
        data: { vulnerabilityId: nvd.id, cpe: `cpe:2.3:a:${r.vendor}:${r.packageName}:*:*:*:*:*:*:*:*`, ...r },
      });
    }
  }

  async function seedCna(cveId: string, vendor: string, product: string) {
    const master = await prisma.vulnerability.create({ data: { cveId, severity: 'HIGH', cvssScore: 7.5 } });
    const cna = await prisma.cnaVulnerability.create({
      data: { cveId, cnaShortName: 'test', rawAffected: [], masterVulnId: master.id },
    });
    await prisma.cnaAffectedProduct.create({ data: { vulnerabilityId: cna.id, vendor, product } });
  }

  it('keeps one vendor\'s product apart from another vendor\'s of the same name', async () => {
    await seedNvd('CVE-2026-8001', [{ vendor: 'ivanti', packageName: 'automation' }]);
    await seedNvd('CVE-2026-8002', [{ vendor: 'nintex', packageName: 'automation' }]);

    expect(await ids('package=Ivanti%20Automation')).toEqual(['CVE-2026-8001']);
    expect(await ids('package=Nintex%20Automation')).toEqual(['CVE-2026-8002']);
  });

  it('leaves a plain product name searched as before, so existing registrations keep their results', async () => {
    await seedNvd('CVE-2026-8003', [{ vendor: 'ivanti', packageName: 'automation' }]);
    await seedNvd('CVE-2026-8004', [{ vendor: 'nintex', packageName: 'automation' }]);

    expect(await ids('package=automation')).toEqual(['CVE-2026-8003', 'CVE-2026-8004']);
    // The catalog name is matched exactly: another case is just a product name nobody has.
    expect(await ids('package=ivanti%20automation')).toEqual([]);
  });

  it('reaches a product family by prefix, but not the excluded next-generation line', async () => {
    await seedNvd('CVE-2026-8005', [{ vendor: 'f5', packageName: 'big-ip_local_traffic_manager' }]);
    await seedNvd('CVE-2026-8006', [{ vendor: 'f5', packageName: 'big-ip_i5600_firmware' }]);
    await seedNvd('CVE-2026-8007', [{ vendor: 'f5', packageName: 'big-ip_next_central_manager' }]);
    await seedNvd('CVE-2026-8008', [{ vendor: 'f5', packageName: 'nginx' }]);
    await seedNvd('CVE-2026-8009', [{ vendor: 'someone_else', packageName: 'big-ip_local_traffic_manager' }]);

    expect(await ids('package=F5%20BIG-IP')).toEqual(['CVE-2026-8005', 'CVE-2026-8006']);
  });

  it('searches the CVE records by the vendor spellings and products the entry lists', async () => {
    await seedCna('CVE-2026-8010', 'MongoDB, Inc.', 'MongoDB Server');
    await seedCna('CVE-2026-8011', 'MongoDB Inc', 'MongoDB Server');
    await seedCna('CVE-2026-8012', 'MongoDB', 'MongoDB Compass');
    await seedCna('CVE-2026-8013', 'Other Vendor', 'MongoDB Server');

    expect(await ids('package=MongoDB%20Server')).toEqual(['CVE-2026-8010', 'CVE-2026-8011']);
  });

  it('asks neither OSV nor the vendor advisories about a catalog name', async () => {
    const master = await prisma.vulnerability.create({ data: { cveId: 'CVE-2026-8014', severity: 'HIGH', cvssScore: 7.5 } });
    const advisory = await prisma.advisoryVulnerability.create({
      data: { source: 'fortinet', externalId: 'FG-IR-cat-0001', cveId: 'CVE-2026-8014', rawData: {}, masterVulnId: master.id },
    });
    await prisma.advisoryAffectedProduct.create({ data: { advisoryId: advisory.id, vendor: 'fortinet', product: 'Jenkins' } });

    expect(await ids('package=Jenkins')).toEqual([]);
  });

  it('is used by the batch search too', async () => {
    await seedNvd('CVE-2026-8015', [{ vendor: 'ivanti', packageName: 'automation' }]);
    await seedNvd('CVE-2026-8016', [{ vendor: 'nintex', packageName: 'automation' }]);
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'Ivanti Automation', version: '2023.1' }] },
    });
    const found = (res.json().results[0].vulnerabilities as { externalId: string }[]).map((v) => v.externalId);
    expect(found).toEqual(['CVE-2026-8015']);
    expect(res.json().results[0]).toMatchObject({ total: 1, truncated: false });
  });

  it('searches a product found outside any package manager (ecosystem "product") in NVD and the CVE records', async () => {
    await seedNvd('CVE-2026-8017', [{ vendor: 'python', packageName: 'python' }]);
    await seedCna('CVE-2026-8018', 'Python Software Foundation', 'CPython');
    // A CVE record's row is matched by its version range (an open one matches nothing).
    await prisma.cnaAffectedProduct.updateMany({
      where: { product: 'CPython' },
      data: { versionStart: '3.12.0', versionStartInt: normalizeVersion('3.12.0'), versionEnd: '3.12.11', versionEndInt: normalizeVersion('3.12.11') },
    });
    await seedNvd('CVE-2026-8019', [{ vendor: 'nodejs', packageName: 'node.js' }]);

    expect(await ids('package=Python&version=3.12.4&ecosystem=product')).toEqual(['CVE-2026-8017', 'CVE-2026-8018']);
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages: [{ package: 'Node.js', version: '20.11.1', ecosystem: 'product' }] },
    });
    expect((res.json().results[0].vulnerabilities as { externalId: string }[]).map((v) => v.externalId)).toEqual(['CVE-2026-8019']);
  });
});

describe('GET /api/v1/catalog', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  async function catalog(query = '', headers: Record<string, string> = { 'x-api-key': API_KEY }) {
    const res = await app.inject({ method: 'GET', url: `/api/v1/catalog${query ? `?${query}` : ''}`, headers });
    return { status: res.statusCode, body: res.json() };
  }

  it('requires the API key', async () => {
    expect((await catalog('', {})).status).toBe(401);
  });

  it('lists the entries, each saying where a search by its name looks', async () => {
    const { status, body } = await catalog();
    expect(status).toBe(200);
    expect(body.total).toBe(body.entries.length);
    const nintex = body.entries.find((e: { name: string }) => e.name === 'Nintex Automation');
    expect(nintex).toMatchObject({
      vendor: 'Nintex', product: 'Automation', category: 'application', sources: ['nvd', 'cna'],
      nvd: [{ vendor: 'nintex', products: ['automation'] }],
    });
  });

  it('finds an entry by a vendor, an alias or text with the separators changed, ignoring case', async () => {
    expect((await catalog('q=Ivanti')).body.entries.map((e: { name: string }) => e.name)).toEqual(['Ivanti Automation']);
    expect((await catalog('q=big%20ip')).body.entries.map((e: { name: string }) => e.name)).toEqual(['F5 BIG-IP']);
    expect((await catalog('q=postgres')).body.entries.map((e: { name: string }) => e.name)).toEqual(['PostgreSQL']);
  });

  it('filters by category, and limits how many entries come back while still saying how many matched', async () => {
    const db = await catalog('category=database');
    expect(db.body.entries.every((e: { category: string }) => e.category === 'database')).toBe(true);
    const one = await catalog('category=database&limit=1');
    expect(one.body.entries).toHaveLength(1);
    expect(one.body.total).toBe(db.body.total);
  });
});

describe('search by source package and source version (Debian, Ubuntu, Alpine)', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  const fixedIn = (id: string, ecosystem: string, name: string, fixed: string) => importOSVData({
    id,
    modified: '2026-01-01T00:00:00Z',
    aliases: [],
    upstream: [id.replace(/^(DEBIAN|UBUNTU)-/, '')],
    affected: [{ package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
  });

  const batch = async (packages: object[]) => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages },
    });
    expect(res.statusCode).toBe(200);
    return res.json().results as Array<{ package: string; version: string; total: number; vulnerabilities: Array<{ externalId: string }> }>;
  };

  // Debian 13: util-linux 2.41-5 builds bsdutils 1:2.41-5 and login 1:4.16.0-2+really2.41-5. The
  // fix is the source version 2.41.5-0+deb13u1, which both binary versions sort above.
  it('compares the source version, which a binary version can differ from in epoch or in scheme', async () => {
    await fixedIn('DEBIAN-CVE-2026-53612', 'Debian:13', 'util-linux', '2.41.5-0+deb13u1');
    await prisma.debianSourcePackage.createMany({ data: [
      { ecosystem: 'Debian:13', binaryName: 'bsdutils', sourceName: 'util-linux' },
      { ecosystem: 'Debian:13', binaryName: 'login', sourceName: 'util-linux' },
    ] });

    const results = await batch([
      { package: 'bsdutils', version: '1:2.41-5', ecosystem: 'Debian:13' },
      { package: 'bsdutils', version: '1:2.41-5', ecosystem: 'Debian:13', sourcePackage: 'util-linux', sourceVersion: '2.41-5' },
      { package: 'login', version: '1:4.16.0-2+really2.41-5', ecosystem: 'Debian:13', sourcePackage: 'util-linux', sourceVersion: '2.41-5' },
      { package: 'bsdutils', version: '1:2.41.5-0+deb13u1', ecosystem: 'Debian:13', sourcePackage: 'util-linux', sourceVersion: '2.41.5-0+deb13u1' },
    ]);

    expect(results.map((r) => r.total)).toEqual([0, 1, 1, 0]);
    // The response still names the installed binary package and its version.
    expect(results[2]).toMatchObject({ package: 'login', version: '1:4.16.0-2+really2.41-5' });
  });

  // dmsetup 2:1.02.205-2 is built from lvm2 2.03.31-2: compared by its own version it sorts above
  // every lvm2 version, so it could never match an lvm2 advisory.
  it('matches a binary whose own version sorts above every source version', async () => {
    await fixedIn('DEBIAN-CVE-2026-0101', 'Debian:13', 'lvm2', '2.03.32-1');
    await fixedIn('DEBIAN-CVE-2010-2526', 'Debian:13', 'lvm2', '2.02.66-3');
    await prisma.debianSourcePackage.create({ data: { ecosystem: 'Debian:13', binaryName: 'dmsetup', sourceName: 'lvm2' } });

    const [own, bySource] = await batch([
      { package: 'dmsetup', version: '2:1.02.205-2', ecosystem: 'Debian:13' },
      { package: 'dmsetup', version: '2:1.02.205-2', ecosystem: 'Debian:13', sourcePackage: 'lvm2', sourceVersion: '2.03.31-2' },
    ]);

    expect(own.total).toBe(0);
    expect(bySource.vulnerabilities.map((v) => v.externalId)).toEqual(['CVE-2026-0101']);
  });

  // Only Debian has a binary-to-source table; an Ubuntu binary named unlike its source (libssl3
  // from openssl) was found by nothing.
  it('finds an Ubuntu or Alpine binary named unlike its source by the source name it is given', async () => {
    await fixedIn('UBUNTU-CVE-2026-0202', 'Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.19');
    await importOSVData({
      id: 'ALPINE-CVE-2026-0303',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-0303'],
      affected: [{ package: { ecosystem: 'Alpine:v3.22', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.5.4-r0' }] }] }],
    });

    const results = await batch([
      { package: 'libssl3', version: '3.0.2-0ubuntu1.10', ecosystem: 'Ubuntu:22.04:LTS' },
      { package: 'libssl3', version: '3.0.2-0ubuntu1.10', ecosystem: 'Ubuntu:22.04:LTS', sourcePackage: 'openssl', sourceVersion: '3.0.2-0ubuntu1.10' },
      { package: 'libcrypto3', version: '3.5.1-r0', ecosystem: 'Alpine:v3.22', sourcePackage: 'openssl', sourceVersion: '3.5.1-r0' },
    ]);

    expect(results.map((r) => r.total)).toEqual([0, 1, 1]);
  });

  // The meta package linux-aws (built from linux-meta-aws-7.0) shares its name with the source
  // linux-aws, the 6.8-series kernel. Naming the source keeps the unrelated records off it.
  it('does not search the binary name as a source when the client names a different source', async () => {
    await importOSVData({
      id: 'UBUNTU-CVE-2026-0505',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-0505'],
      affected: [{ package: { ecosystem: 'Ubuntu:24.04:LTS', name: 'linux-aws' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }],
    });
    const meta = { package: 'linux-aws', version: '7.0.0-1014.14~24.04.1', ecosystem: 'Ubuntu:24.04:LTS' };

    const results = await batch([
      { ...meta, sourcePackage: 'linux-meta-aws-7.0', sourceVersion: '7.0.0-1014.14~24.04.1' },
      meta,
      { ...meta, sourcePackage: 'linux-aws', sourceVersion: '7.0.0-1014.14~24.04.1' },
    ]);

    expect(results.map((r) => r.total)).toEqual([0, 1, 1]);
  });

  // Alpine:v3.21 openssl records carry {introduced 3.4.0} {fixed 3.3.7-r1}: a start above the fix,
  // which matched nothing. The release's own fix still bounds the range.
  it('finds an Alpine package through a range that starts above its fixed version', async () => {
    await importOSVData({
      id: 'ALPINE-CVE-2026-0606',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-0606'],
      affected: [{ package: { ecosystem: 'Alpine:v3.21', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.4.0' }, { fixed: '3.3.7-r1' }] }] }],
    });
    const libssl = { package: 'libssl3', ecosystem: 'Alpine:v3.21', sourcePackage: 'openssl' };

    const results = await batch([
      { ...libssl, version: '3.3.3-r0', sourceVersion: '3.3.3-r0' },
      { ...libssl, version: '3.3.7-r1', sourceVersion: '3.3.7-r1' },
    ]);

    expect(results.map((r) => r.total)).toEqual([1, 0]);
  });

  it('leaves RPM distros alone: a subpackage carries its source RPM version already', async () => {
    await importOSVData({
      id: 'ALSA-2026:0404',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-0404'],
      affected: [{ package: { ecosystem: 'AlmaLinux:9', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:3.2.2-7.el9' }] }] }],
    });

    const [plain, withSource] = await batch([
      { package: 'openssl-libs', version: '1:3.2.2-6.el9', ecosystem: 'AlmaLinux:9' },
      { package: 'openssl-libs', version: '1:3.2.2-6.el9', ecosystem: 'AlmaLinux:9', sourcePackage: 'openssl', sourceVersion: '1:3.2.2-6.el9' },
    ]);

    expect(withSource.total).toBe(plain.total);
  });

  it('does not serve a search cached without the source to the same search with it', async () => {
    await fixedIn('DEBIAN-CVE-2026-53612', 'Debian:13', 'util-linux', '2.41.5-0+deb13u1');
    await prisma.debianSourcePackage.create({ data: { ecosystem: 'Debian:13', binaryName: 'bsdutils', sourceName: 'util-linux' } });

    const without = await search(app, 'package=bsdutils&version=1:2.41-5&ecosystem=Debian:13');
    const withSource = await search(app, 'package=bsdutils&version=1:2.41-5&ecosystem=Debian:13&sourcePackage=util-linux&sourceVersion=2.41-5');

    expect(without.body.results).toHaveLength(0);
    expect(withSource.body.results).toHaveLength(1);
  });
});

describe('search — why an unfixed Ubuntu row has no fix (Ubuntu CVE Tracker)', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  // OSV's Ubuntu records say only "introduced 0, no fix" for a package Ubuntu will not fix,
  // has not looked at, or has put off alike; the tracker tells them apart.
  // One OSV record can carry several releases, as the real ones do.
  const unfixed = (cve: string, ecosystems: string | string[], name: string) => importOSVData({
    id: `UBUNTU-${cve}`,
    modified: '2026-01-01T00:00:00Z',
    aliases: [],
    upstream: [cve],
    affected: [ecosystems].flat().map((ecosystem) => ({ package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] })),
  });

  it('labels each unfixed row with what the tracker says about it', async () => {
    for (const [cve, status, reason] of [
      ['CVE-2026-0001', 'ignored', 'see notes'],
      ['CVE-2026-0002', 'needs-triage', null],
      ['CVE-2026-0003', 'needed', null],
      ['CVE-2026-0004', 'deferred', '2026-10-15'],
      ['CVE-2026-0005', 'ignored', 'end of standard support'],
    ] as const) {
      await unfixed(cve, 'Ubuntu:22.04:LTS', 'perl');
      await prisma.ubuntuTrackerStatus.create({ data: { ecosystem: 'Ubuntu:22.04:LTS', sourcePackage: 'perl', vulnId: cve, status, reason } });
    }

    const { body } = await search(app, 'package=perl&version=5.34.0-1&ecosystem=Ubuntu:22.04:LTS');
    const byCve = Object.fromEntries(body.results.map((r: { externalId: string; fixStatus: string | null; fixStatusDetail: string | null }) => [r.externalId, [r.fixStatus, r.fixStatusDetail]]));
    expect(byCve).toEqual({
      'CVE-2026-0001': ['will_not_fix', 'ignored: see notes'],
      'CVE-2026-0002': ['under_investigation', 'needs-triage'],
      'CVE-2026-0003': ['affected', null],
      'CVE-2026-0004': ['deferred', 'deferred: 2026-10-15'],
      'CVE-2026-0005': ['out_of_support', 'ignored: end of standard support'],
    });
  });

  it('labels by release, source package and CVE, and leaves a Pro (ESM) record alone', async () => {
    await unfixed('CVE-2026-0010', ['Ubuntu:22.04:LTS', 'Ubuntu:24.04:LTS', 'Ubuntu:Pro:22.04:LTS'], 'perl');
    await unfixed('CVE-2026-0011', 'Ubuntu:22.04:LTS', 'perl');
    // Only jammy's perl has an entry for this CVE.
    await prisma.ubuntuTrackerStatus.create({ data: { ecosystem: 'Ubuntu:22.04:LTS', sourcePackage: 'perl', vulnId: 'CVE-2026-0010', status: 'ignored', reason: 'see notes' } });

    const status = async (ecosystem: string, cve: string) => {
      const { body } = await search(app, `package=perl&version=5.34.0-2&ecosystem=${ecosystem}`);
      return body.results.find((r: { externalId: string }) => r.externalId === cve)?.fixStatus ?? null;
    };
    expect(await status('Ubuntu:22.04:LTS', 'CVE-2026-0010')).toBe('will_not_fix');
    expect(await status('Ubuntu:24.04:LTS', 'CVE-2026-0010')).toBeNull();
    expect(await status('Ubuntu:Pro:22.04:LTS', 'CVE-2026-0010')).toBeNull();
    expect(await status('Ubuntu:22.04:LTS', 'CVE-2026-0011')).toBeNull();
  });

  it('gives a fixed row no status, whatever the tracker still holds', async () => {
    await importOSVData({
      id: 'UBUNTU-CVE-2026-0020',
      modified: '2026-01-01T00:00:00Z',
      aliases: [],
      upstream: ['CVE-2026-0020'],
      affected: [{ package: { ecosystem: 'Ubuntu:22.04:LTS', name: 'perl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.34.0-3ubuntu1.5' }] }] }],
    });
    await prisma.ubuntuTrackerStatus.create({ data: { ecosystem: 'Ubuntu:22.04:LTS', sourcePackage: 'perl', vulnId: 'CVE-2026-0020', status: 'needed', reason: null } });

    const { body } = await search(app, 'package=perl&version=5.34.0-3&ecosystem=Ubuntu:22.04:LTS');
    expect(body.results[0]).toMatchObject({ externalId: 'CVE-2026-0020', fixedVersion: '5.34.0-3ubuntu1.5', fixStatus: null });
  });
});

describe('POST /api/v1/vulnerabilities/search/batch: coverage', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
    resetOsvCoverageCache();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  async function batch(packages: { package: string; version: string; ecosystem?: string }[]) {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/vulnerabilities/search/batch',
      headers: { 'x-api-key': API_KEY },
      payload: { packages },
    });
    return res.json();
  }

  // What a finished load of one OSV ecosystem leaves: its job and a record.
  async function loaded(ecosystem: string, bucket = ecosystem) {
    await prisma.collectionJob.create({ data: { source: `osv-${bucket}`, status: 'completed', startedAt: new Date(), completedAt: new Date() } });
    await prisma.oSVVulnerability.create({
      data: { osvId: `GHSA-cover-${ecosystem}`, cveId: null, source: 'osv', ecosystem, rawData: {} },
    });
  }

  it('names the ecosystems OSV answers that have not been loaded, with their package counts', async () => {
    await loaded('PyPI');
    // A few records without a completed load, as osv-mal or an earlier test leaves: not loaded.
    await prisma.oSVVulnerability.create({ data: { osvId: 'MAL-cover-0001', source: 'osv', ecosystem: 'Go', rawData: {} } });

    const body = await batch([
      { package: 'requests', version: '2.31.0', ecosystem: 'PyPI' },
      { package: 'lodash', version: '4.17.20', ecosystem: 'npm' },
      { package: 'left-pad', version: '1.3.0', ecosystem: 'npm' },
      { package: 'curl', version: '8.0.0-r0', ecosystem: 'Alpine:v3.24' },
      { package: 'gin', version: '1.6.0', ecosystem: 'Go' },
      { package: 'Windows Server 2022', version: '10.0.20348.5000', ecosystem: 'advisory' },
      { package: 'nginx', version: '1.25.0' },
    ]);

    expect(body.results).toHaveLength(7);
    expect(body.coverage).toEqual({
      noData: [
        { ecosystem: 'npm', packages: 2 },
        { ecosystem: 'Alpine:v3.24', packages: 1 },
        { ecosystem: 'Go', packages: 1 },
      ],
      // Microsoft's data is not one of OSV's, and is named by product: nothing of it is loaded here.
      unknownBuild: [{ package: 'Windows Server 2022', version: '10.0.20348.5000', reason: expect.stringMatching(/not loaded/) }],
    });
  });

  it('counts the releases of a distro as loaded with their shared job', async () => {
    await loaded('Alpine:v3.24', 'Alpine');
    const body = await batch([{ package: 'curl', version: '8.0.0-r0', ecosystem: 'Alpine:v3.23' }]);
    expect(body.coverage).toEqual({ noData: [] });
  });

  it('has nothing to say when every ecosystem searched has been loaded', async () => {
    await loaded('npm');
    const body = await batch([{ package: 'lodash', version: '4.17.21', ecosystem: 'npm' }]);
    expect(body.coverage).toEqual({ noData: [] });
  });
});

describe('GET /api/v1/vulnerabilities/:id', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  // One id can key two master rows: an OSV record named by its CVE once got a
  // master of its own, keyed by osvId, beside the CVE's. The lookup answered
  // either, so a metadata refresh kept clearing what a scan had set.
  it('answers with the CVE master when the same id also keys another row', async () => {
    await prisma.vulnerability.create({ data: { osvId: 'CVE-2023-53025' } });
    await prisma.vulnerability.create({ data: { cveId: 'CVE-2023-53025', severity: 'HIGH', cvssScore: 7.8 } });

    for (let i = 0; i < 3; i++) {
      const res = await app.inject({
        method: 'GET', url: '/api/v1/vulnerabilities/CVE-2023-53025', headers: { 'x-api-key': API_KEY },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ cveId: 'CVE-2023-53025', severity: 'HIGH', cvssScore: 7.8 });
    }
  });

  it('still finds a master keyed only by its OSV id or advisory id', async () => {
    await prisma.vulnerability.create({ data: { osvId: 'GHSA-only-0001', severity: 'LOW' } });
    await prisma.vulnerability.create({ data: { advisoryId: 'FG-IR-26-001', severity: 'MEDIUM' } });

    const osv = await app.inject({ method: 'GET', url: '/api/v1/vulnerabilities/GHSA-only-0001', headers: { 'x-api-key': API_KEY } });
    expect(osv.json()).toMatchObject({ osvId: 'GHSA-only-0001', severity: 'LOW' });
    const adv = await app.inject({ method: 'GET', url: '/api/v1/vulnerabilities/FG-IR-26-001', headers: { 'x-api-key': API_KEY } });
    expect(adv.json()).toMatchObject({ advisoryId: 'FG-IR-26-001', severity: 'MEDIUM' });
  });
});

describe('GET /api/v1/vulnerabilities/search — aliased records without a CVE', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await createServer();
  });

  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await app.close();
    await prisma.$disconnect();
  });

  it('reports one finding under the GHSA id, not one per id', async () => {
    const affected = [{ package: { ecosystem: 'PyPI', name: 'demo-certifi' }, versions: ['2026.1.1'] }];
    await importOSVData({ id: 'PYSEC-2026-4320', modified: '2026-01-01T00:00:00Z', aliases: ['GHSA-6q48-6c7w-9gw2'], affected });
    await importOSVData({ id: 'GHSA-6q48-6c7w-9gw2', modified: '2026-01-01T00:00:00Z', aliases: ['PYSEC-2026-4320'], affected });

    const res = await search(app, 'package=demo-certifi&version=2026.1.1&ecosystem=PyPI');
    expect(res.body.results).toHaveLength(1);
    expect(res.body.results[0].externalId).toBe('GHSA-6q48-6c7w-9gw2');
  });
});

describe('GET /api/v1/vulnerabilities/search — Go standard library versions', () => {
  let app: FastifyInstance;
  beforeAll(async () => { app = await createServer(); });
  beforeEach(async () => { await resetDb(); });
  afterAll(async () => { await app.close(); await prisma.$disconnect(); });

  const ids = async (version: string) => {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/vulnerabilities/search?package=stdlib&ecosystem=Go&version=${encodeURIComponent(version)}`,
      headers: { 'x-api-key': API_KEY },
    });
    return (res.json().results as { externalId: string }[]).map((r) => r.externalId);
  };

  it('reads the release names Go itself writes (go1.24.6, go1.24, go1.25rc1) as OSV versions them', async () => {
    // As the Go vulnerability database records stdlib: per minor line, pre-releases included.
    await importOSVData({
      id: 'GO-2026-9001',
      modified: '2026-01-01T00:00:00Z',
      aliases: ['CVE-2026-90001'],
      affected: [{
        package: { ecosystem: 'Go', name: 'stdlib' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.24.7' }, { introduced: '1.25.0-0' }, { fixed: '1.25.1' }] }],
      }],
    } as Parameters<typeof importOSVData>[0]);

    for (const v of ['go1.24.6', 'v1.24.6', '1.24.6', 'go1.24', 'go1.25rc1', 'go1.25.0']) {
      expect(await ids(v), v).toEqual(['CVE-2026-90001']);
    }
    for (const v of ['go1.24.7', 'go1.25.1', '1.25.1']) {
      expect(await ids(v), v).toEqual([]);
    }
  });
});
