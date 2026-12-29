import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import type { FastifyInstance, RouteOptions } from 'fastify';

// Calls every route without a key, and with the wrong one. The routes are the ones the server
// registers, so a new one is called here too without being added anywhere.

const seen = vi.hoisted(() => ({ routes: [] as RouteOptions[], dbUses: [] as string[] }));

vi.mock('fastify', async (importOriginal) => {
  const real = await importOriginal<typeof import('fastify')>();
  const create = (opts: object) => {
    const app = real.default({ ...opts, logger: false });
    app.addHook('onRoute', (route) => { seen.routes.push(route); });
    return app;
  };
  return { ...real, default: create };
});
vi.mock('../db/client.js', () => ({
  prisma: new Proxy({}, {
    get(_, name) {
      seen.dbUses.push(String(name));
      throw new Error('the database was used');
    },
  }),
}));

const API_KEY = 'a-shared-key-for-this-test-only-0001';
const ADMIN_API_KEY = 'an-admin-key-for-this-test-only-0002';

// Open to anyone: they say nothing about the data. The page asks for the admin key and sends it.
const PUBLIC = ['/health', '/dashboard', '/dashboard.css', '/dashboard.js', '/icon.png'];
// Open to the shared key, which every client holds. Everything else takes the admin key.
const SHARED = /^\/api\/v1\/(vulnerabilities|catalog|sources)(\/|$)/;

describe('routes and keys', () => {
  let app: FastifyInstance;
  let calls: { method: string; url: string; name: string }[];

  beforeAll(async () => {
    vi.stubEnv('API_KEY', API_KEY);
    vi.stubEnv('ADMIN_API_KEY', ADMIN_API_KEY);
    vi.stubEnv('RATE_LIMIT_MAX', '0');
    const { createServer } = await import('./server.js');
    app = await createServer();
    await app.ready();
    calls = seen.routes
      .filter((r) => !PUBLIC.includes(r.url))
      // The answer to a browser's CORS preflight, which carries no key by design.
      .filter((r) => !(r.method === 'OPTIONS' && r.url === '*'))
      .flatMap((r) => [r.method].flat().map((method) => ({ method, url: r.url.replace(/:\w+/g, 'x'), name: `${method} ${r.url}` })));
  });

  afterAll(async () => {
    await app?.close();
    vi.unstubAllEnvs();
  });

  beforeEach(() => {
    seen.dbUses.length = 0;
  });

  /** The routes that do not answer 401 to `headers`, or read the database first. */
  async function letIn(headers: Record<string, string>, among = calls): Promise<string[]> {
    const out: string[] = [];
    for (const { method, url, name } of among) {
      seen.dbUses.length = 0;
      const res = await app.inject({ method: method as 'GET', url, headers, ...(['GET', 'HEAD'].includes(method) ? {} : { payload: {} }) });
      if (res.statusCode !== 401 || seen.dbUses.length > 0) out.push(name);
    }
    return out;
  }

  it('finds the routes', () => {
    const names = calls.map((c) => c.name);
    expect(names.length).toBeGreaterThan(12);
    for (const name of ['POST /api/v1/vulnerabilities/search/batch', 'POST /api/v1/jobs/:source/run', 'GET /api/v1/import-status']) expect(names).toContain(name);
    for (const url of PUBLIC) expect(seen.routes.map((r) => r.url)).toContain(url);
  });

  it('refuses a request without a key, or with a wrong one, before reading anything', async () => {
    expect(await letIn({})).toEqual([]);
    expect(await letIn({ 'x-api-key': 'wrong' })).toEqual([]);
    expect(await letIn({ authorization: `Bearer ${API_KEY}` })).toEqual([]);
  });

  it('opens the searches only to the shared key', async () => {
    const shared = calls.filter((c) => SHARED.test(c.url)).map((c) => c.name);
    expect((await letIn({ 'x-api-key': API_KEY })).sort()).toEqual(shared.sort());
  });
});
