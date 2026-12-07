/**
 * Whether each data source the API is set to collect is up to date, for a client
 * (heretix-management) to warn about and notify on. The dashboard shows the same jobs
 * in full, but takes the admin key; this needs only the API key, and says only what a
 * client needs to know.
 *
 *   ok         the last finished run completed, within the source's stale limit
 *   failed     the last finished run failed (consecutiveFailures says how many in a row)
 *   stale      the last completed run is older than the limit (three days unless the
 *              job sets its own): the scheduler is not running it, or it keeps failing
 *   never_run  switched on but never completed (not yet loaded)
 *
 * A source that is switched off is left out: not collecting it is a choice. A run in
 * progress is not looked at; the last finished one is.
 */
import { Prisma } from '@prisma/client';
import { prisma } from '../db/client.js';
import { STATIC_JOBS, labelFor } from './registry.js';
import { defaultEnabled, getEnabledMap } from './config.js';

const DAY_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_STALE_AFTER_MS = 3 * DAY_MS;
const ERROR_MAX = 300;

export type SourceState = 'ok' | 'failed' | 'stale' | 'never_run';

export type SourceStatus = {
  source: string;
  label: string;
  state: SourceState;
  lastSuccessAt: Date | null;
  lastRunAt: Date | null;
  consecutiveFailures: number;
  /** The last failed run's error, cut to 300 characters; only when it is the last finished run. */
  error: string | null;
  /** Items the last completed run could not fetch (vendor advisories), when any. */
  fetchFailed: number | null;
};

type Row = {
  source: string;
  lastSuccessAt: Date | null;
  lastRunAt: Date | null;
  consecutiveFailures: bigint;
  lastError: string | null;
  lastStatus: string | null;
  fetchFailed: number | null;
};

/**
 * The retired job that read ossf/malicious-packages. Its setting can outlive it in a database
 * where it was switched on (removed by scripts/migrate-remove-retired-osv-mal-job.ts); it is
 * not an OSV ecosystem.
 */
export const RETIRED_OSV_MAL_SOURCE = 'osv-mal';

/** The OSV jobs are created per ecosystem when one is added (switched on). */
const isOsvJob = (source: string) =>
  source.startsWith('osv-') && !source.startsWith('osv-full-') && source !== 'osv-delta' && source !== RETIRED_OSV_MAL_SOURCE;

export function stateOf(row: Pick<Row, 'lastSuccessAt' | 'lastStatus'> | undefined, staleAfterMs: number, now: Date): SourceState {
  if (row?.lastStatus === 'failed') return 'failed';
  if (!row?.lastSuccessAt) return 'never_run';
  if (now.getTime() - row.lastSuccessAt.getTime() > staleAfterMs) return 'stale';
  return 'ok';
}

export async function sourceStatuses(now: Date = new Date()): Promise<SourceStatus[]> {
  const enabledMap = await getEnabledMap();
  const isEnabled = (source: string) => enabledMap.get(source) ?? defaultEnabled(source);
  const sources = [
    ...STATIC_JOBS.map((j) => j.source),
    ...[...enabledMap.keys()].filter(isOsvJob).sort(),
  ].filter(isEnabled);
  if (sources.length === 0) return [];

  // Per source: the last completed and last finished run, the failed runs since the
  // last completed one, and the last finished run's status and error.
  const rows = await prisma.$queryRaw<Row[]>`
    WITH finished AS (
      SELECT source, status, "completedAt", "errorMessage", metadata
      FROM "CollectionJob"
      WHERE status IN ('completed', 'failed') AND "completedAt" IS NOT NULL AND source IN (${Prisma.join(sources)})
    ),
    success AS (
      SELECT DISTINCT ON (source) source, "completedAt" AS at, (metadata->>'fetchFailed')::int AS "fetchFailed"
      FROM finished WHERE status = 'completed'
      ORDER BY source, "completedAt" DESC
    ),
    latest AS (
      SELECT DISTINCT ON (source) source, status, "completedAt" AS at, "errorMessage"
      FROM finished
      ORDER BY source, "completedAt" DESC
    )
    SELECT l.source, s.at AS "lastSuccessAt", l.at AS "lastRunAt", l.status AS "lastStatus",
      l."errorMessage" AS "lastError", s."fetchFailed",
      (SELECT count(*) FROM finished f WHERE f.source = l.source AND f.status = 'failed' AND f."completedAt" > coalesce(s.at, 'epoch')) AS "consecutiveFailures"
    FROM latest l LEFT JOIN success s ON s.source = l.source
  `;
  const bySource = new Map(rows.map((r) => [r.source, r]));
  const staleAfter = new Map(STATIC_JOBS.map((j) => [j.source, j.staleAfterMs ?? DEFAULT_STALE_AFTER_MS]));

  return sources.map((source) => {
    const row = bySource.get(source);
    const state = stateOf(row, staleAfter.get(source) ?? DEFAULT_STALE_AFTER_MS, now);
    return {
      source,
      label: labelFor(source),
      state,
      lastSuccessAt: row?.lastSuccessAt ?? null,
      lastRunAt: row?.lastRunAt ?? null,
      consecutiveFailures: Number(row?.consecutiveFailures ?? 0),
      error: state === 'failed' && row?.lastError ? row.lastError.slice(0, ERROR_MAX) : null,
      fetchFailed: row?.fetchFailed && row.fetchFailed > 0 ? row.fetchFailed : null,
    };
  });
}
