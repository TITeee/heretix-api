import { prisma } from '../db/client.js';
import { EXCHANGE_PRODUCT, SQL_SERVER_PRODUCT, exchangeTrackStart } from '../worker/msrc-fetcher.js';
import { microsoftVersionToInt, parseMicrosoftVersion } from './microsoft-version.js';

export interface UnknownBuild {
  package: string;
  version: string;
  reason: string;
}

const REASON = 'No fix is known for the update line this build belongs to (out of support, or older than the imported advisories), so an empty result says nothing.';

/**
 * The range of encoded builds in which a fix row of a product must start for the build to
 * belong to a line of updates Microsoft has published a fix for, or null for a build that is
 * not of the product's kind.
 *
 *  - Exchange: the cumulative update (the build's third number): the row starts at its first build.
 *  - SQL Server: the release (the build's major number): its rows start at the release or at
 *    the thousand its cumulative updates are in, and a release with no row at all is out of
 *    support (2012, 2014).
 */
function startRange(product: string, version: string): [bigint, bigint] | null {
  if (product === EXCHANGE_PRODUCT) {
    const start = exchangeTrackStart(version);
    const int = start ? microsoftVersionToInt(start) : null;
    return int === null ? null : [int, int];
  }
  const v = parseMicrosoftVersion(version);
  if (!v) return null;
  const low = microsoftVersionToInt(`${v[0]}.0.0.0`);
  const high = microsoftVersionToInt(`${v[0] + 1}.0.0.0`);
  return low === null || high === null ? null : [low, high - 1n];
}

/**
 * Builds of a product serviced in lines (Exchange Server cumulative updates, SQL Server
 * releases) that belong to no line Microsoft has published a fix for.
 *
 * MSRC lists a fix per line, and a line that is out of support (or older than the documents
 * imported) has no row at all, so such a server would look free of vulnerabilities. Its result
 * says nothing, and the caller is told so instead.
 */
export async function unknownBuilds(
  packages: Array<{ package: string; version?: string }>,
): Promise<UnknownBuild[]> {
  const unknown: UnknownBuild[] = [];
  for (const p of packages) {
    if (!p.version || (p.package !== EXCHANGE_PRODUCT && p.package !== SQL_SERVER_PRODUCT)) continue;
    const range = startRange(p.package, p.version);
    const known = range !== null && await prisma.advisoryAffectedProduct.count({
      where: { vendor: 'microsoft', product: p.package, versionStartInt: { gte: range[0], lte: range[1] } },
    }) > 0;
    if (!known) unknown.push({ package: p.package, version: p.version, reason: REASON });
  }
  return unknown;
}
