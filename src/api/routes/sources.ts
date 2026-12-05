import type { FastifyInstance } from 'fastify';
import { sourceStatuses } from '../../jobs/source-status.js';

/** GET /api/v1/sources/status: whether each data source the API collects is up to date (jobs/source-status.ts). */
export default async function sourcesRoute(fastify: FastifyInstance) {
  fastify.get('/sources/status', async () => ({
    checkedAt: new Date().toISOString(),
    sources: await sourceStatuses(),
  }));
}
