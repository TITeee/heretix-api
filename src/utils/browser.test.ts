import { afterEach, describe, expect, it, vi } from 'vitest';

const { launch } = vi.hoisted(() => ({ launch: vi.fn() }));
vi.mock('playwright-extra', () => ({ chromium: { use: vi.fn(), launch } }));

import { closeBrowser, withPage } from './browser.js';

describe('withPage', () => {
  afterEach(async () => {
    await closeBrowser();
    vi.unstubAllEnvs();
  });

  it('starts the browser without the credentials of this process', async () => {
    vi.stubEnv('API_KEY', 'test');
    vi.stubEnv('DATABASE_URL', 'test');
    vi.stubEnv('CISCO_CLIENT_SECRET', 'test');
    vi.stubEnv('HTTPS_PROXY', 'http://proxy:3128');
    const page = { goto: vi.fn(), close: vi.fn() };
    const context = { newPage: async () => page, close: vi.fn() };
    launch.mockResolvedValue({ isConnected: () => true, newContext: async () => context, close: vi.fn() });

    await withPage('https://vendor.example/advisories', async () => {});

    // Given, not left out: Playwright passes the whole environment on when it is.
    const { env } = launch.mock.calls[0][0] as { env?: NodeJS.ProcessEnv };
    expect(env).toMatchObject({ PATH: process.env.PATH, HTTPS_PROXY: 'http://proxy:3128' });
    for (const name of ['API_KEY', 'DATABASE_URL', 'CISCO_CLIENT_SECRET']) expect(env).not.toHaveProperty(name);
  });
});
