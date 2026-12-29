import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect } from 'vitest';
import { AxiosError, type AxiosResponse } from 'axios';
import { chunk, requestErrorText, searchBatch, sweepApi } from './sweep-client.js';

const query = { package: 'kernel', version: '1', ecosystem: 'Red Hat:9' };
const answer = { results: [{ vulnerabilities: [{ externalId: 'CVE-2026-1', sources: ['red-hat'] }], total: 1, truncated: false }] };
const httpError = (status: number, headers = {}) =>
  new AxiosError('failed', 'ERR', undefined, undefined, { status, headers } as AxiosResponse);

/** A server that fails with these errors, one a call, and then answers. */
const failing = (...errors: Error[]) => {
  const calls = { n: 0, waits: [] as number[] };
  return {
    calls,
    api: {
      batch: async () => {
        const err = errors[calls.n++];
        if (err) throw err;
        return answer;
      },
      page: async () => { throw new Error('not asked for'); },
    },
    wait: async (ms: number) => { calls.waits.push(ms); },
  };
};

describe('searchBatch', () => {
  it('tries again after a lost connection, a refusal and a server error', async () => {
    const s = failing(new AxiosError('aborted', 'ECONNRESET'), httpError(429, { 'retry-after': '7' }), httpError(503));
    expect(await searchBatch(s.api, [query], s.wait)).toEqual([answer.results[0].vulnerabilities]);
    expect(s.calls.waits).toEqual([5_000, 7_000, 15_000]);
  });

  it('gives up in the end, and at once on a request the server rejects', async () => {
    const down = failing(...Array.from({ length: 9 }, () => new AxiosError('refused', 'ECONNREFUSED')));
    await expect(searchBatch(down.api, [query], down.wait)).rejects.toThrow('refused');
    expect(down.calls.n).toBe(4);
    const rejected = failing(httpError(401));
    await expect(searchBatch(rejected.api, [query], rejected.wait)).rejects.toThrow('failed');
    expect(rejected.calls.n).toBe(1);
  });

  it('reads a list the server cut to its end, page by page', async () => {
    const all = Array.from({ length: 1201 }, (_, i) => ({ externalId: `CVE-2026-${i}`, sources: ['osv'] }));
    let failures = 1;
    const api = {
      batch: async () => ({ results: [{ vulnerabilities: all.slice(0, 9), total: all.length, truncated: true }, answer.results[0]] }),
      page: async (_: unknown, limit: number, offset: number) => {
        if (offset === 500 && failures-- > 0) throw httpError(503);
        return all.slice(offset, offset + limit);
      },
    };
    expect(await searchBatch(api, [query, query], async () => {})).toEqual([all, answer.results[0].vulnerabilities]);
  });

  it('refuses an answer for other packages than asked', async () => {
    await expect(searchBatch(failing().api, [query, query])).rejects.toThrow('asked about 2 packages, got 1');
  });
});

describe('requestErrorText', () => {
  it('names the failure without the request', () => {
    expect(requestErrorText(httpError(503))).toBe('HTTP 503');
    expect(requestErrorText(new AxiosError('x', 'ECONNRESET'))).toBe('ECONNRESET');
    expect(requestErrorText(new Error('cut'))).toBe('cut');
  });
});

describe('chunk', () => {
  it('keeps every item in order', () => {
    expect(chunk([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(chunk([], 2)).toEqual([]);
  });
});

describe('sweepApi', () => {
  it('asks the API given, and does not follow it to another address', async () => {
    const asked: string[] = [];
    const server = createServer((req, res) => {
      asked.push(`${req.method} ${req.url}`);
      if (req.method === 'POST') return void res.writeHead(307, { location: '/elsewhere' }).end();
      res.setHeader('content-type', 'application/json').end(JSON.stringify({ results: answer.results[0].vulnerabilities }));
    });
    await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
    try {
      const api = sweepApi(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
      expect(await api.page(query, 500, 1000)).toEqual(answer.results[0].vulnerabilities);
      await expect(searchBatch(api, [query])).rejects.toThrow('307');
      expect(asked).toEqual([
        'GET /api/v1/vulnerabilities/search?package=kernel&version=1&ecosystem=Red+Hat:9&limit=500&offset=1000',
        'POST /api/v1/vulnerabilities/search/batch',
      ]);
    } finally {
      server.close();
    }
  });
});
