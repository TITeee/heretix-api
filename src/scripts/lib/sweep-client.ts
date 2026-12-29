import axios from 'axios';
import { queryAllPages } from './accuracy-sweep.js';

/**
 * Searches for the accuracy sweeps, through the batch endpoint.
 *
 * The single search returns 500 results a page, and a kernel has 5,000 to 20,000. Reading them
 * page by page is slow (sweeping many kernels at once pushes each out of the server's result
 * cache, so every page is searched again), and a cap on the pages counted what lay past it as
 * missed. A batch returns a package's results at once, up to 20,000; the few with more (the first
 * kernels of an old Ubuntu release) are then read page by page, to the end.
 */

export interface SweepQuery {
  package: string;
  version: string;
  ecosystem: string;
}

export interface SweepResult {
  externalId: string;
  sources: string[];
}

type BatchResponse = { results: { vulnerabilities: SweepResult[]; total: number; truncated: boolean }[] };

/** The two ways to ask the API. */
export interface SweepApi {
  batch(queries: SweepQuery[]): Promise<BatchResponse>;
  page(query: SweepQuery, limit: number, offset: number): Promise<SweepResult[]>;
}

/** Batches the server runs side by side by default (BATCH_SEARCH_MAX_CONCURRENT); more are refused. */
export const SWEEP_BATCHES = 2;

const PAGE_SIZE = 500; // the most the single search returns
const ATTEMPTS = 4;

type Wait = (ms: number) => Promise<void>;
const sleep: Wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The results of each query, in order and in full. Throws when the API does not answer. */
export async function searchBatch(api: SweepApi, queries: SweepQuery[], wait: Wait = sleep): Promise<SweepResult[][]> {
  const { results } = await withRetry(() => api.batch(queries), wait);
  if (results.length !== queries.length) throw new Error(`asked about ${queries.length} packages, got ${results.length}`);
  const answers: SweepResult[][] = [];
  for (const [i, r] of results.entries()) {
    // A cut list would read as missed CVEs.
    answers.push(r.truncated
      ? await queryAllPages((offset) => withRetry(() => api.page(queries[i], PAGE_SIZE, offset), wait), PAGE_SIZE)
      : r.vulnerabilities);
  }
  return answers;
}

async function withRetry<T>(request: () => Promise<T>, wait: Wait): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await request();
    } catch (err: unknown) {
      // Without an answer from the server (restarting, connection lost) or with its "later", try again.
      const status = axios.isAxiosError(err) ? err.response?.status : undefined;
      const retry = axios.isAxiosError(err) && (status === undefined || status === 429 || status >= 500);
      if (!retry || attempt >= ATTEMPTS) throw err;
      const after = Number(err.response?.headers?.['retry-after']);
      await wait((Number.isFinite(after) && after > 0 ? Math.min(after, 60) : attempt * 5) * 1000);
    }
  }
}

export function sweepApi(baseUrl: string): SweepApi {
  const headers: Record<string, string> = {};
  if (process.env.API_KEY) headers['x-api-key'] = process.env.API_KEY;
  // The key goes to the address given, never on to another one.
  const options = { headers, maxRedirects: 0 };
  const search = `${baseUrl}/api/v1/vulnerabilities/search`;
  return {
    batch: async (packages) => (await axios.post<BatchResponse>(`${search}/batch`, { packages }, { ...options, timeout: 300_000 })).data,
    page: async (query, limit, offset) =>
      (await axios.get<{ results: SweepResult[] }>(search, { params: { ...query, limit, offset }, ...options, timeout: 60_000 })).data.results,
  };
}

/** Why a request failed, in a few words: an axios error prints its whole request otherwise. */
export function requestErrorText(err: unknown): string {
  if (axios.isAxiosError(err)) return err.response ? `HTTP ${err.response.status}` : (err.code ?? err.message);
  return err instanceof Error ? err.message : String(err);
}

export function chunk<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size));
  return chunks;
}
