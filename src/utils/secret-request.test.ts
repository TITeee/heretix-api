import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';
import axios, { AxiosError, type AxiosRequestConfig } from 'axios';
import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import { SecretRequestError, secretRequest } from './secret-request.js';
import { logger } from './logger.js';

// The NVD fetcher loads the database client, which needs DATABASE_URL.
const job = vi.hoisted(() => ({ create: vi.fn().mockResolvedValue({ id: 'j' }), update: vi.fn().mockResolvedValue({}), findUnique: vi.fn().mockResolvedValue({ id: 'j', metadata: {} }) }));
vi.mock('../db/client.js', () => ({ prisma: { collectionJob: job } }));

// Real servers and the real axios: what matters is what reaches the other address and what is left
// in the error. The vendor's address is answered by `vendor`; it can redirect to `other`.
type Seen = { headers: http.IncomingHttpHeaders; body: string };
const seenByOther: Seen[] = [];
const seenByVendor: Seen[] = [];
let status = 200;

function serve(seen: Seen[], answer: (res: http.ServerResponse) => void) {
  return http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => { seen.push({ headers: req.headers, body }); answer(res); });
  });
}
const port = (s: http.Server) => (s.address() as AddressInfo).port;
const listen = (s: http.Server) => new Promise<void>(resolve => { s.listen(0, '127.0.0.1', () => resolve()); });
const other = serve(seenByOther, res => { res.end('{}'); });
const vendor = serve(seenByVendor, res => {
  res.statusCode = status;
  if (status >= 300 && status < 400) res.setHeader('location', `http://localhost:${port(other)}/`);
  res.setHeader('content-type', 'application/json');
  res.end('{"ok":true}');
});
const vendorUrl = () => `http://127.0.0.1:${port(vendor)}/`;

const SECRET = 'fake-secret-value';
/** Everything a logger or console.error could print of it. */
const printed = (value: unknown) => inspect(value, { depth: 20, showHidden: true }) + JSON.stringify(value);

beforeAll(async () => { await Promise.all([listen(other), listen(vendor)]); });
afterAll(() => { other.close(); vendor.close(); });
beforeEach(() => { seenByOther.length = 0; seenByVendor.length = 0; status = 200; });
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); vi.resetModules(); vi.useRealTimers(); });

const REQUESTS: [string, AxiosRequestConfig][] = [
  ['a key in a header', { headers: { apiKey: SECRET } }],
  ['a bearer token', { headers: { Authorization: `Bearer ${SECRET}` } }],
  ['a secret in the body', { method: 'post', data: `client_secret=${SECRET}` }],
];

describe.each(REQUESTS)('secretRequest with %s', (_name, config) => {
  it('sends it, and returns the body of the answer', async () => {
    expect(await secretRequest({ url: vendorUrl(), ...config })).toEqual({ ok: true });
    expect(JSON.stringify(seenByVendor)).toContain(SECRET);
  });

  it.each([301, 302, 303, 307, 308])('does not follow a %i, even when asked to', async code => {
    status = code;
    const err = await secretRequest({ url: vendorUrl(), ...config, maxRedirects: 5 }).catch(e => e);
    expect(err).toBeInstanceOf(SecretRequestError);
    expect(err).toMatchObject({ status: code, message: expect.stringMatching(/redirect, which is not followed/) });
    expect(seenByOther).toEqual([]);
    expect(printed(err)).not.toContain(SECRET);
  });

  it.each([400, 401, 429, 500, 503])('keeps the status of a %i and nothing that was sent', async code => {
    status = code;
    const err = await secretRequest({ url: vendorUrl(), ...config }).catch(e => e);
    expect(err).toMatchObject({ status: code, message: expect.stringContaining(String(code)) });
    expect(printed(err)).not.toContain(SECRET);
  });

  it('keeps the code of a connection that failed and nothing that was sent', async () => {
    const err = await secretRequest({ url: 'http://127.0.0.1:1/', ...config }).catch(e => e);
    expect(err).toMatchObject({ code: 'ECONNREFUSED', status: undefined });
    expect(printed(err)).not.toContain(SECRET);
  });
});

it('keeps nothing of an error that is not from axios but its message', async () => {
  vi.spyOn(axios, 'request').mockRejectedValue(Object.assign(new Error('boom'), { config: { headers: { apiKey: SECRET } } }));
  const err = await secretRequest({ url: vendorUrl() }).catch(e => e);
  expect(err).toMatchObject({ name: 'SecretRequestError', message: 'boom' });
  expect(printed(err)).not.toContain(SECRET);
});

describe('the fetchers that have a secret', () => {
  /** Sends every request of theirs to `vendor`, and gives back what they throw and log. */
  async function run(start: () => Promise<unknown>) {
    const request = axios.request.bind(axios);
    vi.spyOn(axios, 'request').mockImplementation(((config: AxiosRequestConfig) => request({ ...config, url: vendorUrl() })) as typeof axios.request);
    // Not another way out to the real address, should one stop using secretRequest.
    for (const method of ['get', 'post'] as const) vi.spyOn(axios, method).mockRejectedValue(new Error(`axios.${method} was called`));
    const logged = (['error', 'warn', 'info'] as const).map(level => vi.spyOn(logger, level).mockImplementation(() => undefined));
    const err: Error = await start().then(() => new Error('it did not fail'), e => e);
    return { err, output: printed(err) + printed(logged.map(l => l.mock.calls)) };
  }

  async function starts(): Promise<Record<string, () => Promise<unknown>>> {
    vi.stubEnv('NVD_API_KEY', SECRET);
    const nvd = await import('../worker/nvd-fetcher.js');
    const { CiscoFetcher } = await import('../worker/cisco-fetcher.js');
    const { WordfenceFetcher } = await import('../worker/wordfence-fetcher.js');
    return {
      'NVD, one CVE': () => nvd.fetchNVDById('CVE-2026-0001'),
      'NVD, everything': () => nvd.fullDownloadNVD('j'),
      Cisco: () => new CiscoFetcher({ clientId: 'id', clientSecret: SECRET }).fetch(),
      Wordfence: () => new WordfenceFetcher(SECRET).fetch(),
    };
  }

  it.each(['NVD, one CVE', 'NVD, everything', 'Cisco', 'Wordfence'])('%s: a refused request leaves it out of the error and the log', async name => {
    status = 403;
    const { err, output } = await run((await starts())[name]);
    expect(err).toBeInstanceOf(Error);
    expect(err.message).toContain('403');
    expect(JSON.stringify(seenByVendor)).toContain(SECRET);
    expect(output).not.toContain(SECRET);
  });

  it.each(['NVD, one CVE', 'NVD, everything', 'Cisco'])('%s: a redirect is not followed', async name => {
    status = 307;
    const { err } = await run((await starts())[name]);
    expect(err.message).toMatch(/redirect, which is not followed/);
    expect(seenByOther).toEqual([]);
  });

  it('Cisco: the token it was given stays out as well, when the list is refused', async () => {
    const request = vi.spyOn(axios, 'request')
      .mockResolvedValueOnce({ data: { access_token: SECRET } })
      .mockImplementationOnce((config: AxiosRequestConfig) => Promise.reject(new AxiosError('Request failed with status code 500', 'ERR_BAD_RESPONSE', config as never)));
    const { CiscoFetcher } = await import('../worker/cisco-fetcher.js');
    const err = await new CiscoFetcher({ clientId: 'id', clientSecret: 'x' }).fetch().catch(e => e);
    expect(request.mock.calls[1][0]).toMatchObject({ headers: { Authorization: `Bearer ${SECRET}` }, maxRedirects: 0 });
    expect(printed(err)).not.toContain(SECRET);
  });

  it('NVD: a server error or a lost connection is still tried again', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const failed = (code: string, httpStatus?: number) => new AxiosError('failed', code, undefined, undefined, httpStatus ? { status: httpStatus } as never : undefined);
    const request = vi.spyOn(axios, 'request')
      .mockRejectedValueOnce(failed('ERR_BAD_RESPONSE', 503))
      .mockRejectedValueOnce(failed('ECONNRESET'))
      .mockResolvedValueOnce({ data: { totalResults: 0, vulnerabilities: [] } });
    const { fetchNVDByDateRange } = await import('../worker/nvd-fetcher.js');
    const done = fetchNVDByDateRange(new Date('2026-01-01'), new Date('2026-01-02'));
    await vi.advanceTimersByTimeAsync(30_000);
    expect(await done).toEqual([]);
    expect(request).toHaveBeenCalledTimes(3);
  });
});
