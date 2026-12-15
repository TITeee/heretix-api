import 'dotenv/config';
import { prisma } from '../db/client.js';
import { CheckpointFetcher } from '../worker/checkpoint-fetcher.js';
import { runAdvisoryFetcher } from '../worker/advisory-fetcher.js';

async function main() {
  console.log('Fetching Check Point security advisories...');

  const job = await prisma.collectionJob.create({
    data: { source: 'advisory-checkpoint', status: 'running', startedAt: new Date() },
  });

  try {
    const result = await runAdvisoryFetcher(new CheckpointFetcher());
    await prisma.collectionJob.update({
      where: { id: job.id },
      data: {
        status: 'completed',
        completedAt: new Date(),
        totalFetched: result.total,
        totalInserted: result.inserted,
        totalUpdated: result.updated,
        totalFailed: result.failed,
        metadata: { fetchFailed: result.fetchFailed, ...(result.report && { report: result.report }) },
      },
    });
    console.log(`Done: ${result.succeeded} imported, ${result.failed} failed, ${result.fetchFailed} fetch failed (total: ${result.total})`);
    if (result.report) console.log(`This run, by reason: ${JSON.stringify(result.report)}`);
  } catch (err) {
    await prisma.collectionJob.update({
      where: { id: job.id },
      data: {
        status: 'failed',
        completedAt: new Date(),
        errorMessage: err instanceof Error ? err.message : String(err),
      },
    });
    throw err;
  } finally {
    await prisma.$disconnect();
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
