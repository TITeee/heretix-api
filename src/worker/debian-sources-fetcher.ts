import axios from 'axios';
import { gunzipSync } from 'zlib';
import { logger } from '../utils/logger.js';
import { prisma } from '../db/client.js';
import { DEBIAN_CODENAMES, parseSourcesFile, type SourceStanza } from './debian-sources-helpers.js';

export { DEBIAN_CODENAMES, parseSourcesFile };
export type { SourceStanza };

const COMPONENTS = ['main', 'contrib', 'non-free', 'non-free-firmware'];

// A suite that reached end of life moves from the main mirror to the archive
// (Debian 9 and 10 today), so a 404 on the first is tried again on the second.
const MIRRORS = ['https://deb.debian.org/debian', 'https://archive.debian.org/debian'];

/**
 * Downloads and parses every component's Sources index for one Debian
 * major version. A component published on neither mirror (older suites drop
 * "non-free-firmware", archived ones may drop others) is logged and skipped;
 * any other failure throws, so that a mapping left out of date fails the job.
 */
export async function fetchDebianSuiteMapping(majorVersion: number): Promise<SourceStanza[]> {
  const codename = DEBIAN_CODENAMES[majorVersion];
  if (!codename) {
    logger.warn({ majorVersion }, 'No known Debian codename for this major version, skipping');
    return [];
  }

  const results: SourceStanza[] = [];

  for (const component of COMPONENTS) {
    let published = false;
    for (const mirror of MIRRORS) {
      const url = `${mirror}/dists/${codename}/${component}/source/Sources.gz`;
      try {
        const response = await axios.get<ArrayBuffer>(url, {
          responseType: 'arraybuffer',
          timeout: 60000,
        });
        const raw = gunzipSync(Buffer.from(response.data)).toString('utf-8');
        results.push(...parseSourcesFile(raw));
        published = true;
        break;
      } catch (err) {
        if (axios.isAxiosError(err) && err.response?.status === 404) continue;
        throw new Error(`Debian ${majorVersion} (${codename}) ${component}: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
      }
    }
    if (!published) {
      logger.warn({ majorVersion, component }, 'Debian Sources component not published for this suite, skipping');
    }
  }

  return results;
}

/**
 * Refreshes DebianSourcePackage for every Debian major version actually
 * present in our OSV data (discovered the same way listOsvEcosystemJobs()
 * discovers OSV ecosystem jobs -- no hardcoded suite list to keep in sync).
 */
export async function importDebianSourceMappings(): Promise<{ updated: number }> {
  const rows = await prisma.oSVVulnerability.groupBy({
    by: ['ecosystem'],
    where: { ecosystem: { startsWith: 'Debian:' } },
  });

  // parseInt("3.0") and parseInt("3.1") both yield 3 -- ancient OSV ecosystem
  // strings like these have no entry in DEBIAN_CODENAMES anyway (irrelevant
  // to any container built this century), but dedupe to avoid processing the
  // same major more than once.
  const majors = [...new Set(
    rows
      .map(r => r.ecosystem)
      .filter((e): e is string => !!e)
      .map(e => parseInt(e.slice('Debian:'.length), 10))
      .filter(n => !isNaN(n)),
  )];

  // A release newer than any codename known here has OSV data but no mapping: its binary
  // packages would not be matched by source. Older ones (Debian 3.0 to 8) are not mapped
  // on purpose.
  const newestKnown = Math.max(...Object.keys(DEBIAN_CODENAMES).map(Number));
  const unknown = majors.filter((m) => m > newestKnown);

  let updated = 0;
  const failures: string[] = unknown.map((m) => `Debian ${m} has OSV data but no known codename`);

  for (const major of majors) {
    if (!DEBIAN_CODENAMES[major]) continue;
    const ecosystem = `Debian:${major}`;
    let stanzas: SourceStanza[];
    try {
      stanzas = await fetchDebianSuiteMapping(major);
    } catch (err) {
      // The other releases are still refreshed; the job fails at the end.
      failures.push(err instanceof Error ? err.message : String(err));
      continue;
    }
    if (stanzas.length === 0) {
      failures.push(`Debian ${major}: no source packages in any component`);
      continue;
    }
    logger.info({ ecosystem, sourcePackages: stanzas.length }, 'Fetched Debian Sources mapping');

    for (const { source, binaries } of stanzas) {
      for (const binaryName of binaries) {
        if (binaryName === source) continue; // no resolution needed for the identity case
        await prisma.debianSourcePackage.upsert({
          where: { ecosystem_binaryName: { ecosystem, binaryName } },
          create: { ecosystem, binaryName, sourceName: source },
          update: { sourceName: source },
        });
        updated++;
      }
    }
  }

  if (failures.length > 0) {
    throw new Error(`Debian source package mapping not refreshed for: ${failures.join('; ')}`);
  }
  return { updated };
}
