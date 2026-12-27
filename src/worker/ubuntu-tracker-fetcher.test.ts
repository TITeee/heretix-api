import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

vi.mock('../db/client.js', () => ({ prisma: {} }));

import { importUbuntuTrackerStatus } from './ubuntu-tracker-fetcher.js';

describe('importUbuntuTrackerStatus', () => {
  let dir: string;

  beforeEach(async () => {
    dir = await mkdtemp(path.join(tmpdir(), 'fake-git-'));
    // Stands in for git: writes its environment down and fails, which ends the import.
    await writeFile(path.join(dir, 'git'), `#!/bin/sh\nenv > '${dir}/env'\necho 'fake git' >&2\nexit 1\n`, { mode: 0o755 });
  });

  afterEach(async () => {
    vi.unstubAllEnvs();
    await rm(dir, { recursive: true, force: true });
  });

  it('runs git without the credentials of this process', async () => {
    vi.stubEnv('PATH', `${dir}${path.delimiter}${process.env.PATH}`);
    vi.stubEnv('API_KEY', 'test');
    vi.stubEnv('DATABASE_URL', 'test');
    vi.stubEnv('CISCO_CLIENT_SECRET', 'test');
    vi.stubEnv('HTTPS_PROXY', 'http://proxy:3128');

    await expect(importUbuntuTrackerStatus()).rejects.toThrow('git clone exited with 1: fake git');

    const env = (await readFile(path.join(dir, 'env'), 'utf8')).split('\n');
    expect(env).toEqual(expect.arrayContaining(['HTTPS_PROXY=http://proxy:3128', 'GIT_TERMINAL_PROMPT=0']));
    expect(env.filter((line) => /^(API_KEY|DATABASE_URL|CISCO_CLIENT_SECRET)=/.test(line))).toEqual([]);
  });
});
