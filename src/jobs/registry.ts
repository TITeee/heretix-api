/**
 * Job registry
 *
 * Single source of truth for all collection jobs: their source keys, display
 * labels, cron schedules, and run logic. Static jobs are listed in STATIC_JOBS;
 * OSV per-ecosystem jobs are resolved dynamically (ecosystems are discovered
 * from the DB, not enumerated here).
 */
import { prisma } from '../db/client.js';
import { getDeltaCursor } from './executor.js';
import type { JobDefinition, JobResult } from './types.js';

import { importNVDByDateRange } from '../worker/nvd-fetcher.js';
import { fullImportKEV } from '../worker/kev-fetcher.js';
import { fullImportEPSS } from '../worker/epss-fetcher.js';
import { runAdvisoryFetcher } from '../worker/advisory-fetcher.js';
import { FortinetFetcher } from '../worker/fortinet-fetcher.js';
import { PanFetcher } from '../worker/pan-fetcher.js';
import { CiscoFetcher } from '../worker/cisco-fetcher.js';
import { OracleLinuxFetcher } from '../worker/oracle-linux-fetcher.js';
import { SophosFetcher } from '../worker/sophos-fetcher.js';
import { SonicWallFetcher } from '../worker/sonicwall-fetcher.js';
import { OracleCpuFetcher } from '../worker/oracle-cpu-fetcher.js';
import { BroadcomFetcher } from '../worker/broadcom-fetcher.js';
import { RedHatFetcher } from '../worker/redhat-fetcher.js';
import { RedHatVexFetcher } from '../worker/redhat-vex-fetcher.js';
import { SplunkFetcher } from '../worker/splunk-fetcher.js';
import { ApacheFetcher } from '../worker/apache-fetcher.js';
import { ZabbixFetcher } from '../worker/zabbix-fetcher.js';
import { TomcatFetcher } from '../worker/tomcat-fetcher.js';
import { NginxFetcher } from '../worker/nginx-fetcher.js';
import { CheckpointFetcher } from '../worker/checkpoint-fetcher.js';
import { IvantiFetcher } from '../worker/ivanti-fetcher.js';
import { CitrixFetcher } from '../worker/citrix-fetcher.js';
import { MsrcFetcher } from '../worker/msrc-fetcher.js';
import { WordfenceFetcher, WORDFENCE_SOURCE } from '../worker/wordfence-fetcher.js';
import type { AdvisoryFetcher } from '../worker/advisory-fetcher.js';
import { importCnaDelta } from '../worker/cna-importer.js';
import { importOSVEcosystemDelta } from '../worker/osv-fetcher.js';
import { importDebianSourceMappings } from '../worker/debian-sources-fetcher.js';
import { importDebianTrackerStatus } from '../worker/debian-tracker-fetcher.js';
import { importUbuntuTrackerStatus } from '../worker/ubuntu-tracker-fetcher.js';
import { osvBucketName, osvImportBlock } from './osv-bucket.js';
import { fetchOsvEcosystems } from './osv-ecosystems.js';
import { isCnaLoaded, isMsrcLoaded, isNvdLoaded, isOsvLoaded, osvEcosystemWhere, runCnaFullLoad, runMsrcFullLoad, runNvdFullLoad, runOsvFullLoad } from './first-load.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const OSV_DELTA_FALLBACK_MS = 30 * DAY_MS;

// Wrap an AdvisoryFetcher run into a JobResult
async function runAdvisory(source: string, fetcher: AdvisoryFetcher): Promise<JobResult> {
  const result = await runAdvisoryFetcher(fetcher);
  return {
    fetched: result.total,
    inserted: result.inserted,
    updated: result.updated,
    failed: result.failed,
    // Shown beside the job's status on the dashboard.
    ...((result.fetchFailed > 0 || result.report) && {
      metadata: { ...(result.fetchFailed > 0 && { fetchFailed: result.fetchFailed }), ...(result.report && { report: result.report }) },
    }),
  };
}

export const STATIC_JOBS: JobDefinition[] = [
  {
    source: 'nvd',
    label: 'NVD',
    cron: '0 */2 * * *',
    // The schedule reads the last 2 hours; an empty database needs the whole mirror first.
    firstLoad: { isLoaded: isNvdLoaded },
    run: async ({ jobId, mode }) => {
      if (mode === 'full') return runNvdFullLoad(jobId);
      const start = await getDeltaCursor('nvd', 2 * HOUR_MS);
      const result = await importNVDByDateRange(start, new Date());
      return { fetched: result.total, updated: result.succeeded, failed: result.failed };
    },
  },
  {
    source: 'kev',
    label: 'CISA KEV',
    cron: '0 */4 * * *',
    run: async () => {
      const result = await fullImportKEV();
      return { updated: result.updated };
    },
  },
  {
    source: 'epss',
    label: 'EPSS',
    cron: '0 10 * * *',
    heavy: true,
    run: async () => {
      const result = await fullImportEPSS();
      return { updated: result.updated };
    },
  },
  { source: 'advisory-fortinet',     label: 'Fortinet',         cron: '0 11 * * *',  run: () => runAdvisory('advisory-fortinet', new FortinetFetcher()) },
  { source: 'advisory-pan',          label: 'Palo Alto',        cron: '15 11 * * *', run: () => runAdvisory('advisory-pan', new PanFetcher()) },
  { source: 'advisory-cisco',        label: 'Cisco',            cron: '30 11 * * *', run: () => runAdvisory('advisory-cisco', new CiscoFetcher()) },
  { source: 'advisory-oracle-linux', label: 'Oracle Linux',     cron: '45 11 * * *', run: () => runAdvisory('advisory-oracle-linux', new OracleLinuxFetcher()) },
  { source: 'advisory-sophos',       label: 'Sophos',           cron: '0 12 * * *',  run: () => runAdvisory('advisory-sophos', new SophosFetcher()) },
  { source: 'advisory-sonicwall',    label: 'SonicWall',        cron: '15 12 * * *', run: () => runAdvisory('advisory-sonicwall', new SonicWallFetcher()) },
  { source: 'advisory-oracle-cpu',   label: 'Oracle CPU, CSPU and Alerts', cron: '30 12 * * *', run: () => runAdvisory('advisory-oracle-cpu', new OracleCpuFetcher()) },
  { source: 'advisory-broadcom',     label: 'Broadcom/VMware',  cron: '0 13 * * *',  run: () => runAdvisory('advisory-broadcom', new BroadcomFetcher()) },
  // The Red Hat jobs unpack and parse a whole OVAL file or VEX archive.
  { source: 'advisory-redhat-rhel9', label: 'Red Hat (RHEL 9)', cron: '15 13 * * *', heavy: true, run: () => runAdvisory('advisory-redhat-rhel9', new RedHatFetcher('rhel9')) },
  { source: 'advisory-redhat-rhel8', label: 'Red Hat (RHEL 8)', cron: '30 13 * * *', heavy: true, run: () => runAdvisory('advisory-redhat-rhel8', new RedHatFetcher('rhel8')) },
  { source: 'advisory-redhat-vex',   label: 'Red Hat VEX (unfixed CVEs, RHEL 10)', cron: '0 15 * * *', heavy: true, run: () => runAdvisory('advisory-redhat-vex', new RedHatVexFetcher()) },
  { source: 'advisory-splunk',       label: 'Splunk',           cron: '45 13 * * *', run: () => runAdvisory('advisory-splunk', new SplunkFetcher()) },
  { source: 'advisory-apache',       label: 'Apache HTTP Server', cron: '0 14 * * *', run: () => runAdvisory('advisory-apache', new ApacheFetcher()) },
  { source: 'advisory-zabbix',       label: 'Zabbix',             cron: '15 14 * * *', run: () => runAdvisory('advisory-zabbix', new ZabbixFetcher()) },
  { source: 'advisory-tomcat',       label: 'Tomcat',             cron: '30 14 * * *', run: () => runAdvisory('advisory-tomcat', new TomcatFetcher()) },
  { source: 'advisory-nginx',        label: 'Nginx',              cron: '45 14 * * *', run: () => runAdvisory('advisory-nginx', new NginxFetcher()) },
  { source: 'advisory-checkpoint',   label: 'Check Point',        cron: '0 16 * * *',  run: () => runAdvisory('advisory-checkpoint', new CheckpointFetcher()) },
  { source: 'advisory-ivanti',       label: 'Ivanti',             cron: '30 16 * * *', run: () => runAdvisory('advisory-ivanti', new IvantiFetcher()) },
  { source: 'advisory-citrix',       label: 'Citrix NetScaler',   cron: '45 16 * * *', run: () => runAdvisory('advisory-citrix', new CitrixFetcher()) },
  // WordPress core, plugins and themes. Needs WORDFENCE_API_KEY (an operator's own free key);
  // the whole feed (about 180 MB of JSON) is read and parsed at once.
  { source: WORDFENCE_SOURCE,        label: 'Wordfence (WordPress)', cron: '0 17 * * *', heavy: true, run: () => runAdvisory(WORDFENCE_SOURCE, new WordfenceFetcher()) },
  // Recently revised MSRC documents only; the history from March 2021 is
  // imported by hand (`pnpm import:msrc`). Patch Tuesday updates are released
  // around 17:00 UTC.
  {
    source: 'advisory-microsoft',
    label: 'Microsoft (Windows Server, .NET Framework, Exchange, SQL Server)',
    cron: '30 18 * * *',
    // The schedule reads only the recently revised documents; the first load reads all of them.
    firstLoad: { isLoaded: isMsrcLoaded },
    run: ({ mode }) => mode === 'full' ? runMsrcFullLoad() : runAdvisory('advisory-microsoft', new MsrcFetcher()),
  },
  {
    // The schedule applies delta bundles only; the first load is the ~600MB archive (the same
    // as `pnpm import:cna --bootstrap`), which a Run on the dashboard does while nothing is loaded.
    source: 'cna',
    label: 'CVE Record (CNA)',
    cron: '30 */4 * * *',
    // Marked from what was known before jobs ran on their own; revisit with
    // the peak memory each run now records.
    heavy: true,
    firstLoad: { isLoaded: isCnaLoaded },
    run: async ({ mode }) => {
      if (mode === 'full') return runCnaFullLoad();
      const since = await getDeltaCursor('cna', 25 * HOUR_MS);
      const result = await importCnaDelta(since);
      return { fetched: result.scanned, inserted: result.inserted, updated: result.updated, failed: result.failed };
    },
  },
  {
    source: 'debian-source-packages',
    label: 'Debian Source Packages',
    cron: '0 7 * * 0',
    staleAfterMs: 10 * DAY_MS,
    run: async () => {
      const result = await importDebianSourceMappings();
      return { updated: result.updated };
    },
  },
  {
    // Unresolved entries only, fully replaced each run -- feeds fixStatus on
    // Debian OSV matches (no-dsa / ignored / postponed), not matching itself.
    source: 'debian-tracker',
    label: 'Debian Security Tracker',
    cron: '15 7 * * *',
    run: async () => {
      const result = await importDebianTrackerStatus();
      return { fetched: result.fetched, inserted: result.inserted };
    },
  },
  {
    // Unfixed entries of the maintained releases only, fully replaced each run -- feeds
    // fixStatus on Ubuntu OSV matches (ignored / deferred / needs-triage), not matching
    // itself. Clones the tracker's git repository (about 220 MB) with the git binary.
    source: 'ubuntu-tracker',
    label: 'Ubuntu CVE Tracker',
    cron: '45 7 * * *',
    run: async () => {
      const result = await importUbuntuTrackerStatus();
      return { fetched: result.fetched, inserted: result.inserted };
    },
  },
];

const STATIC_BY_SOURCE = new Map(STATIC_JOBS.map((j) => [j.source, j]));

/** Build an on-demand JobDefinition for a single OSV bucket (see osvBucketName()). */
function osvEcosystemJob(bucketEcosystem: string): JobDefinition {
  const source = `osv-${bucketEcosystem}`;
  return {
    source,
    label: `OSV / ${bucketEcosystem}`,
    cron: '0 8 * * *',
    // The full file of a big ecosystem (Ubuntu's is 792 MB) is held in memory whole.
    firstLoad: { isLoaded: () => isOsvLoaded(bucketEcosystem), heavy: true },
    run: async ({ mode }) => {
      if (mode === 'full') return runOsvFullLoad(bucketEcosystem);
      const since = await getDeltaCursor(source, OSV_DELTA_FALLBACK_MS);
      const result = await importOSVEcosystemDelta(bucketEcosystem, since);
      return { fetched: result.total, inserted: result.inserted, updated: result.updated, failed: result.failed };
    },
  };
}

/**
 * Resolve a source key to a runnable JobDefinition.
 * Returns null if the source is unknown (e.g. osv-<eco> for a nonexistent ecosystem).
 */
export async function resolveJob(source: string): Promise<JobDefinition | null> {
  const staticJob = STATIC_BY_SOURCE.get(source);
  if (staticJob) return staticJob;

  // osv-<ecosystem>
  if (source.startsWith('osv-')) {
    // "osv-Debian:13" is the job "osv-Debian" now: the releases of a distro share one bucket.
    const bucketEcosystem = osvBucketName(source.slice(4));
    // Valid when OSV lists the ecosystem (unless it is not for import), even before any of its
    // records are here (its first Run loads them), or when records are already here under that name.
    const official = await fetchOsvEcosystems();
    if (official?.includes(bucketEcosystem) && !osvImportBlock(bucketEcosystem)) return osvEcosystemJob(bucketEcosystem);
    const exists = await prisma.oSVVulnerability.findFirst({ where: osvEcosystemWhere(bucketEcosystem), select: { id: true } });
    if (exists) return osvEcosystemJob(bucketEcosystem);
  }

  return null;
}

/** Discover all OSV bucket jobs currently backed by data in the DB. */
export async function listOsvEcosystemJobs(): Promise<JobDefinition[]> {
  const rows = await prisma.oSVVulnerability.groupBy({
    by: ['ecosystem'],
    where: { ecosystem: { not: null } },
  });
  const bucketNames = new Set(
    rows
      .map((r) => r.ecosystem)
      .filter((e): e is string => !!e)
      .map(osvBucketName),
  );
  return [...bucketNames].map((b) => osvEcosystemJob(b));
}

/** Display label for a source, used by the dashboard (single source of truth). */
export function labelFor(source: string): string {
  const staticJob = STATIC_BY_SOURCE.get(source);
  if (staticJob) return staticJob.label;
  if (source.startsWith('osv-')) return `OSV / ${source.slice(4)}`;
  if (source.startsWith('advisory-oracle-linux-')) return `Oracle Linux (${source.slice(22)})`;
  return source;
}
