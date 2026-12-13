import { prisma } from '../db/client.js';
import { EXCHANGE_PRODUCT, exchangeTrackStart } from '../worker/msrc-fetcher.js';
import { microsoftVersionToInt } from './microsoft-version.js';

export interface UnknownBuild {
  package: string;
  version: string;
  reason: string;
}

/**
 * Exchange Server builds that belong to no cumulative update Microsoft has published a fix for.
 *
 * MSRC lists a fix per cumulative update, and an update that is out of support (or older than
 * the documents imported) has no row at all, so such a server would look free of
 * vulnerabilities. Its result says nothing, and the caller is told so instead.
 */
export async function unknownExchangeBuilds(
  packages: Array<{ package: string; version?: string }>,
): Promise<UnknownBuild[]> {
  const exchange = packages.filter(p => p.package === EXCHANGE_PRODUCT && p.version);
  const unknown: UnknownBuild[] = [];
  for (const p of exchange) {
    const start = exchangeTrackStart(p.version!);
    const startInt = start ? microsoftVersionToInt(start) : null;
    const known = startInt !== null && await prisma.advisoryAffectedProduct.count({
      where: { vendor: 'microsoft', product: EXCHANGE_PRODUCT, versionStartInt: startInt },
    }) > 0;
    if (!known) {
      unknown.push({
        package: p.package,
        version: p.version!,
        reason: 'No fix is known for the cumulative update this build belongs to (out of support, or older than the imported advisories), so an empty result says nothing.',
      });
    }
  }
  return unknown;
}
