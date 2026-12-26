import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest';
import { prisma } from '../db/client.js';
import { resetDb } from '../test-utils/db.js';
import { executeJob, getDeltaCursor, isJobRunning, reconcileOrphanedJobs, runRecordedJob } from './executor.js';
import type { JobDefinition } from './types.js';

describe('executeJob', () => {
  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('records a completed CollectionJob with counts on success', async () => {
    const def: JobDefinition = {
      source: 'test-source-success',
      label: 'Test',
      cron: '0 0 * * *',
      run: async () => ({ fetched: 10, inserted: 3, updated: 5, failed: 2 }),
    };

    await executeJob(def);

    const job = await prisma.collectionJob.findFirst({ where: { source: 'test-source-success' } });
    expect(job?.status).toBe('completed');
    expect(job?.totalFetched).toBe(10);
    expect(job?.totalInserted).toBe(3);
    expect(job?.totalUpdated).toBe(5);
    expect(job?.totalFailed).toBe(2);
    expect(job?.completedAt).not.toBeNull();
  });

  it('keeps what a job reports in its metadata, beside what the row had', async () => {
    const def: JobDefinition = {
      source: 'test-source-metadata', label: 'Test', cron: '0 0 * * *',
      run: async () => ({ fetched: 4, metadata: { fetchFailed: 2 } }),
    };
    const row = await prisma.collectionJob.create({ data: { source: def.source, status: 'running', startedAt: new Date(), metadata: { mode: 'delta' } } });

    await runRecordedJob(def, row.id);

    const job = await prisma.collectionJob.findUniqueOrThrow({ where: { id: row.id } });
    expect(job.metadata).toEqual({ mode: 'delta', fetchFailed: 2 });
  });

  it('records a failed CollectionJob with the error message when run() throws', async () => {
    const def: JobDefinition = {
      source: 'test-source-failure',
      label: 'Test',
      cron: '0 0 * * *',
      run: async () => { throw new Error('boom'); },
    };

    await executeJob(def);

    const job = await prisma.collectionJob.findFirst({ where: { source: 'test-source-failure' } });
    expect(job?.status).toBe('failed');
    expect(job?.errorMessage).toBe('boom');
    expect(job?.completedAt).not.toBeNull();
  });

  it('does not throw to the caller when run() rejects (failure is recorded, not propagated)', async () => {
    const def: JobDefinition = {
      source: 'test-source-swallow',
      label: 'Test',
      cron: '0 0 * * *',
      run: async () => { throw new Error('should be swallowed'); },
    };

    await expect(executeJob(def)).resolves.toBeUndefined();
  });

  it('releases the running lock when recording the job start fails', async () => {
    // Regression: the lock used to be taken before this write, outside the
    // try/finally, so one transient DB failure here left the source locked
    // until the process restarted -- and rejected into a fire-and-forget caller.
    const run = vi.fn(async () => ({ fetched: 1 }));
    const def: JobDefinition = { source: 'test-source-start-fails', label: 'Test', cron: '0 0 * * *', run };

    const spy = vi.spyOn(prisma.collectionJob, 'create')
      .mockRejectedValueOnce(new Error('connection terminated'));

    await expect(executeJob(def)).resolves.toBeUndefined();
    spy.mockRestore();

    expect(isJobRunning('test-source-start-fails')).toBe(false);
    // The run is skipped rather than performed untracked.
    expect(run).not.toHaveBeenCalled();

    // A later run of the same source is not blocked by the failed one.
    await executeJob(def);
    expect(run).toHaveBeenCalledTimes(1);
    expect(isJobRunning('test-source-start-fails')).toBe(false);
  });

  it('does not propagate a failure to record the outcome', async () => {
    // The DB being unreachable is frequently why a job failed in the first
    // place; the bookkeeping write failing on top of that must not escape.
    const def: JobDefinition = {
      source: 'test-source-outcome-fails',
      label: 'Test',
      cron: '0 0 * * *',
      run: async () => ({ fetched: 1 }),
    };

    const spy = vi.spyOn(prisma.collectionJob, 'update')
      .mockRejectedValueOnce(new Error('connection terminated'));

    await expect(executeJob(def)).resolves.toBeUndefined();
    spy.mockRestore();

    expect(isJobRunning('test-source-outcome-fails')).toBe(false);
  });
});

describe('reconcileOrphanedJobs', () => {
  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('marks a stale running job as failed with completedAt set', async () => {
    const job = await prisma.collectionJob.create({
      data: { source: 'orphan-source', status: 'running', startedAt: new Date() },
    });

    const count = await reconcileOrphanedJobs();

    expect(count).toBe(1);
    const updated = await prisma.collectionJob.findUnique({ where: { id: job.id } });
    expect(updated?.status).toBe('failed');
    expect(updated?.completedAt).not.toBeNull();
    expect(updated?.errorMessage).toMatch(/orphaned/i);
  });

  it('leaves completed and failed jobs untouched', async () => {
    await prisma.collectionJob.create({
      data: { source: 'done-source', status: 'completed', startedAt: new Date(), completedAt: new Date() },
    });
    await prisma.collectionJob.create({
      data: { source: 'already-failed-source', status: 'failed', startedAt: new Date(), completedAt: new Date(), errorMessage: 'boom' },
    });

    const count = await reconcileOrphanedJobs();

    expect(count).toBe(0);
  });
});

describe('getDeltaCursor', () => {
  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('returns the fallback time when no completed job exists for the source', async () => {
    const before = Date.now();
    const cursor = await getDeltaCursor('never-run-source', 60_000);
    const after = Date.now();

    expect(cursor.getTime()).toBeGreaterThanOrEqual(before - 60_000 - 1000);
    expect(cursor.getTime()).toBeLessThanOrEqual(after - 60_000 + 1000);
  });

  const HOUR = 60 * 60 * 1000;
  const ago = (hours: number) => new Date(Date.now() - hours * HOUR);

  // What changed while a run was going on is not in it, whatever the run's mode.
  it('is a day before the last completed run began, not when it ended', async () => {
    const began = ago(5);
    await prisma.collectionJob.create({ data: { source: 'delta-source', status: 'completed', startedAt: ago(30), completedAt: ago(29) } });
    await prisma.collectionJob.create({ data: { source: 'delta-source', status: 'completed', startedAt: began, completedAt: ago(1) } });
    // Neither a failed run nor one that is going on moves it.
    await prisma.collectionJob.create({ data: { source: 'delta-source', status: 'failed', startedAt: ago(0.5), completedAt: ago(0.4) } });
    await prisma.collectionJob.create({ data: { source: 'delta-source', status: 'running', startedAt: new Date() } });

    expect((await getDeltaCursor('delta-source', 60_000)).getTime()).toBe(began.getTime() - 24 * HOUR);
  });

  it('goes back to the start of the load that a load carried on from', async () => {
    const readFrom = ago(50);
    await prisma.collectionJob.create({
      data: { source: 'full-source', status: 'completed', startedAt: ago(5), completedAt: ago(1), metadata: { mode: 'full', readFrom: readFrom.toISOString() } },
    });

    expect((await getDeltaCursor('full-source', 60_000)).getTime()).toBe(readFrom.getTime() - 24 * HOUR);
  });
});

describe('the mode a job runs in', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('is the one recorded on its row, and delta for a row without one', async () => {
    const seen: string[] = [];
    const def = { source: 'mode-source', label: 'm', cron: '', run: async ({ mode }: { mode: string }) => { seen.push(mode); return {}; } };

    for (const metadata of [{ mode: 'full' }, undefined, { mode: 'delta' }]) {
      const row = await prisma.collectionJob.create({ data: { source: 'mode-source', status: 'running', startedAt: new Date(), metadata } });
      await runRecordedJob(def, row.id);
    }
    await executeJob(def);

    expect(seen).toEqual(['full', 'delta', 'delta', 'delta']);
  });
});
