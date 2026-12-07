/**
 * One-time migration: delete the setting and job rows of the osv-mal job, which read
 * ossf/malicious-packages and was retired in favor of the OSV ecosystem jobs (they carry
 * the same MAL-* records). Its setting outlived it: a database where it was switched on
 * still had { source: "osv-mal", enabled: true }, and the source status
 * (jobs/source-status.ts) listed it as an OSV ecosystem that was never loaded.
 *
 * The MAL-* records themselves stay.
 *
 * Usage:
 *   pnpm migrate:remove-retired-osv-mal-job
 */
import 'dotenv/config';
import { closeDb, prisma } from '../db/client.js';
import { RETIRED_OSV_MAL_SOURCE } from '../jobs/source-status.js';

async function main() {
  const configs = await prisma.jobConfig.deleteMany({ where: { source: RETIRED_OSV_MAL_SOURCE } });
  const jobs = await prisma.collectionJob.deleteMany({ where: { source: RETIRED_OSV_MAL_SOURCE } });
  console.log(`Done: ${configs.count} osv-mal setting(s) and ${jobs.count} job row(s) removed.`);
}

main()
  .catch((err) => {
    console.error(err);
    process.exit(1);
  })
  .finally(async () => {
    await closeDb();
    process.exit(0);
  });
