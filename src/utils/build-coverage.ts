import { WINDOWS_SERVER_BUILDS } from '../config/support-policy.js';
import { prisma } from '../db/client.js';
import { EXCHANGE_PRODUCT, SQL_SERVER_PRODUCT, exchangeTrackStart, windowsServerProducts } from '../worker/msrc-fetcher.js';
import { MICROSOFT_VENDOR } from './advisory-version.js';
import { microsoftVersionToInt, parseMicrosoftVersion } from './microsoft-version.js';
import { isAdvisoryOnlyEcosystem } from './search-helpers.js';

export interface UnknownBuild {
  package: string;
  version: string;
  reason: string;
}

const REASON_NOT_LOADED = 'The Microsoft data is not loaded yet (press Run for it on the heretix-api dashboard), so an empty result says nothing.';
const REASON_NOT_COVERED = `heretix-api has no data for this product (Windows Server ${Object.keys(WINDOWS_SERVER_BUILDS).sort().join(', ')} and the .NET Framework on them are covered, by their exact names: "Windows Server 2022", "Microsoft .NET Framework 4.8 on Windows Server 2022"), so an empty result says nothing.`;
const REASON_NOT_THE_NAME = `heretix-api has no data for this product (Exchange Server and the SQL Server database engine are covered, by their exact names: "${EXCHANGE_PRODUCT}", "${SQL_SERVER_PRODUCT}"), so an empty result says nothing.`;
const REASON_NOT_A_BUILD = 'The version is not a full build number (10.0.20348.5761 for Windows Server 2022, 4.8.9366.0 for the .NET Framework), so the result says nothing.';
const REASON_OTHER_RELEASE = 'This build is not one of this Windows Server release, so the result says nothing: check the product and the build.';
const REASON_NO_LINE = 'No fix is known for the update line this build belongs to (out of support, or older than the imported advisories), so an empty result says nothing.';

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

/** Windows itself, of any release, or the .NET Framework on it, as asked about in the vendor advisories. */
const WINDOWS_PRODUCT = /^(?:Microsoft )?(?:Windows|\.NET Framework)\b/i;

/** Exchange Server or SQL Server under another name than the one stored ("SQL Server 2022", "Exchange 2019"). */
const SERVER_PRODUCT = /^(?:(?:Microsoft|MS) )?(?:(?:Exchange|SQL) ?Server\b|Exchange(?: 20\d\d)?$)/i;

const WINDOWS_SERVER_BUILD_OF = windowsServerProducts();

function hasMicrosoftRow(where: { product?: string; versionStartInt?: { gte: bigint; lte: bigint } } = {}): Promise<boolean> {
  return prisma.advisoryAffectedProduct
    .findFirst({ where: { vendor: MICROSOFT_VENDOR, ...where }, select: { id: true } })
    .then(row => row !== null);
}

/** Why the imported data cannot judge a build of Exchange Server or SQL Server, or null when it can. */
async function unknownLine(product: string, version: string): Promise<string | null> {
  const range = startRange(product, version);
  const known = range !== null && await hasMicrosoftRow({ product, versionStartInt: { gte: range[0], lte: range[1] } });
  return known ? null : REASON_NO_LINE;
}

/** The same for Windows and the .NET Framework. */
async function unknownWindows(product: string, version: string | undefined): Promise<string | null> {
  if (!(await hasMicrosoftRow({ product }))) return REASON_NOT_COVERED;
  // Without a version every vulnerability of the product is asked for.
  if (!version) return null;
  // A version with no order ("21H2") matches no row.
  const build = parseMicrosoftVersion(version);
  if (!build) return REASON_NOT_A_BUILD;
  // A build of a newer release reads as past every fix of this one.
  const releaseBuild = WINDOWS_SERVER_BUILD_OF.get(product);
  return releaseBuild !== undefined && build[2] !== releaseBuild ? REASON_OTHER_RELEASE : null;
}

/**
 * The Microsoft builds the imported data cannot judge, each with the reason. Their result would
 * be empty, or nearly, and read as free of vulnerabilities, so the caller is told instead:
 *
 *  - Exchange Server and SQL Server are serviced in lines (cumulative updates, releases). MSRC
 *    lists a fix per line, and a line that is out of support (or older than the documents
 *    imported) has no row at all.
 *  - Windows, and the .NET Framework on it, of a release that is not imported (Windows Server
 *    2012 R2, Windows 11), a version that is no build number ("21H2"), and a build that belongs
 *    to another release than the one named.
 *  - Exchange Server or SQL Server asked about by another name than the one stored.
 *  - Any of them while the Microsoft source has never been loaded: its first load waits for a
 *    person (JobDefinition.firstLoad).
 *
 * A search without a version is told only about a product with no data at all; its entry has an
 * empty version.
 */
export async function unknownBuilds(
  packages: Array<{ package: string; version?: string; ecosystem?: string }>,
): Promise<UnknownBuild[]> {
  const unknown: UnknownBuild[] = [];
  let loaded: boolean | undefined;
  for (const p of packages) {
    const inLines = p.package === EXCHANGE_PRODUCT || p.package === SQL_SERVER_PRODUCT;
    // Asked about without the "advisory" ecosystem, a name is searched in NVD and the CVE records too.
    const advisoryOnly = !!p.ecosystem && isAdvisoryOnlyEcosystem(p.ecosystem);
    const isWindows = advisoryOnly && WINDOWS_PRODUCT.test(p.package);
    const isMisnamed = advisoryOnly && !inLines && SERVER_PRODUCT.test(p.package);
    if (!inLines && !isWindows && !isMisnamed) continue;

    loaded ??= await hasMicrosoftRow();
    const reason = !loaded
      ? REASON_NOT_LOADED
      : inLines
        ? p.version ? await unknownLine(p.package, p.version) : null
        : isMisnamed ? REASON_NOT_THE_NAME : await unknownWindows(p.package, p.version);
    if (reason) unknown.push({ package: p.package, version: p.version ?? '', reason });
  }
  return unknown;
}
