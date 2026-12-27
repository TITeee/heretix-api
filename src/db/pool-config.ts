import type { PoolConfig } from 'pg';

/**
 * The connection pool's settings, from the environment. DATABASE_URL goes to pg as it is, so that
 * sslmode and the other options after the "?" count, and an encoded password (%40) is decoded.
 */
export function poolConfig(env: NodeJS.ProcessEnv = process.env): PoolConfig {
  // Without one, pg would quietly try a database on localhost.
  if (!env.DATABASE_URL) throw new Error('DATABASE_URL is not set (see .env.example)');
  return {
    connectionString: env.DATABASE_URL,
    // A single /search issues up to 4 queries in parallel (OSV, NVD, advisory,
    // CNA) and the batch endpoint runs BATCH_CONCURRENCY of those at a time, so
    // peak demand is a multiple of this number, not equal to it -- the previous
    // "20 batch searches × 3 queries" comment stopped being true when the CNA
    // path was added. pg queues the excess rather than failing, which is fine
    // as long as no single job holds a large share of the pool for minutes at a
    // time (see importEPSSData()). Raise for a bigger Postgres or a higher
    // BATCH_CONCURRENCY.
    max: Number(env.DATABASE_POOL_MAX ?? 20),
  };
}
