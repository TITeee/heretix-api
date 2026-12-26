import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runnerConfigFromEnv } from './runner.js';

// An import command does the work of a job, but not in a process the job runner starts. Without
// the runner's heap limit it gets Node's default, 2 GB or less, and a big source (npm: about
// 3 GB) then dies by hand though its job runs.
describe('the import commands in package.json', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('have the heap limit a job has by default', () => {
    const { scripts } = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { scripts: Record<string, string> };
    const commands = Object.entries(scripts).filter(([name]) => name.startsWith('import:'));
    vi.stubEnv('JOB_MAX_OLD_SPACE_MB', undefined);
    const { maxOldSpaceMb } = runnerConfigFromEnv();

    expect(commands.length).toBeGreaterThan(20);
    for (const [name, command] of commands) expect(command, name).toContain(`node --max-old-space-size=${maxOldSpaceMb} dist/`);
  });
});
