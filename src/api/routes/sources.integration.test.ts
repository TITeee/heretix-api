import { describe, it, expect, afterAll, beforeAll, beforeEach } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { createServer } from '../server.js';
import { prisma } from '../../db/client.js';
import { resetDb } from '../../test-utils/db.js';

type SourceStatusJson = { source: string; state: string; error: string | null; lastSuccessAt: string | null };

const API_KEY = 'test-api-key'; // matches vitest.integration.config.ts
const HOUR = 60 * 60 * 1000;


describe('GET /api/v1/sources/status', () => {
  let app: FastifyInstance;
  beforeAll(async () => { app = await createServer(); });
  afterAll(async () => { await app.close(); await prisma.$disconnect(); });
  beforeEach(async () => { await resetDb(); });

  const run = (source: string, status: 'completed' | 'failed' | 'running', hoursAgo: number, extra: Record<string, unknown> = {}) =>
    prisma.collectionJob.create({
      data: {
        source, status, startedAt: new Date(Date.now() - hoursAgo * HOUR - 1000),
        completedAt: status === 'running' ? null : new Date(Date.now() - hoursAgo * HOUR), ...extra,
      },
    });
  const statuses = async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/sources/status', headers: { 'x-api-key': API_KEY } });
    expect(res.statusCode).toBe(200);
    return Object.fromEntries((res.json().sources as SourceStatusJson[]).map((s) => [s.source as string, s]));
  };

  it('takes the API key', async () => {
    expect((await app.inject({ method: 'GET', url: '/api/v1/sources/status' })).statusCode).toBe(401);
  });

  it('says for each source that is switched on whether it is up to date', async () => {
    await prisma.jobConfig.createMany({
      data: [
        { source: 'advisory-fortinet', enabled: true },
        { source: 'debian-source-packages', enabled: true },
        { source: 'osv-npm', enabled: true },
        { source: 'osv-PyPI', enabled: false },
        { source: 'epss', enabled: false },
        // The retired malicious-packages job's setting, left On by an older version: not an ecosystem.
        { source: 'osv-mal', enabled: true },
      ],
    });
    await run('nvd', 'completed', 30);
    await run('nvd', 'failed', 4, { errorMessage: 'Request failed with status code 503' });
    await run('nvd', 'failed', 2, { errorMessage: 'x'.repeat(400) });
    await run('nvd', 'running', 0);
    await run('kev', 'completed', 1);
    await run('advisory-fortinet', 'completed', 4 * 24, { metadata: { fetchFailed: 3 } });
    await run('debian-source-packages', 'completed', 6 * 24);
    await run('osv-npm', 'failed', 5, { errorMessage: 'no longer updated' });

    const s = await statuses();
    expect(Object.keys(s).sort()).toEqual(['advisory-fortinet', 'debian-source-packages', 'kev', 'nvd', 'osv-npm']);
    expect(s.nvd).toMatchObject({ label: 'NVD', state: 'failed', consecutiveFailures: 2 });
    expect(s.nvd.error).toHaveLength(300);
    expect(new Date(s.nvd.lastSuccessAt ?? 0).getTime()).toBeCloseTo(Date.now() - 30 * HOUR, -4);
    expect(s.kev).toMatchObject({ state: 'ok', consecutiveFailures: 0, error: null, fetchFailed: null });
    expect(s['advisory-fortinet']).toMatchObject({ state: 'stale', fetchFailed: 3 });
    expect(s['debian-source-packages']).toMatchObject({ state: 'ok' }); // weekly: ten days
    expect(s['osv-npm']).toMatchObject({ label: 'OSV / npm', state: 'failed', consecutiveFailures: 1, lastSuccessAt: null, error: 'no longer updated' });
  });

  it('says never_run for a source switched on that never completed', async () => {
    const s = await statuses();
    expect(s.nvd).toMatchObject({ state: 'never_run', lastSuccessAt: null, lastRunAt: null, consecutiveFailures: 0 });
    expect(s.epss.state).toBe('never_run');
  });
});
