import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest';
import axios from 'axios';
import { gzipSync } from 'zlib';
import { prisma } from '../db/client.js';
import { resetDb } from '../test-utils/db.js';
import { importDebianSourceMappings } from './debian-sources-fetcher.js';

const sources = (source: string, binaries: string[]) =>
  ({ data: gzipSync(`Package: ${source}\nBinary: ${binaries.join(', ')}\n\n`) });
const notFound = () => Object.assign(new Error('Request failed with status code 404'), { isAxiosError: true, response: { status: 404 } });

async function seedEcosystems(ecosystems: string[]) {
  for (const [i, ecosystem] of ecosystems.entries()) {
    await prisma.oSVVulnerability.create({ data: { osvId: `DEBIAN-TEST-${i}`, source: 'osv', ecosystem, rawData: {} } });
  }
}
const mappingOf = (ecosystem: string, binaryName: string) =>
  prisma.debianSourcePackage.findUnique({ where: { ecosystem_binaryName: { ecosystem, binaryName } }, select: { sourceName: true } });

describe('importDebianSourceMappings', () => {
  beforeEach(async () => {
    await resetDb();
    vi.restoreAllMocks();
    vi.spyOn(axios, 'isAxiosError').mockImplementation((e) => !!(e as { isAxiosError?: boolean })?.isAxiosError);
  });
  afterAll(() => prisma.$disconnect());

  it('maps every release, skipping a component the suite does not publish', async () => {
    await seedEcosystems(['Debian:13', 'Debian:3.0']);
    vi.spyOn(axios, 'get').mockImplementation(async (url: string) => {
      if (url.includes('/main/')) return sources('lvm2', ['lvm2', 'dmsetup']);
      throw notFound();
    });

    expect(await importDebianSourceMappings()).toEqual({ updated: 1 });
    expect(await mappingOf('Debian:13', 'dmsetup')).toEqual({ sourceName: 'lvm2' });
  });

  it('reads a suite that moved to the archive mirror from there', async () => {
    await seedEcosystems(['Debian:10']);
    vi.spyOn(axios, 'get').mockImplementation(async (url: string) => {
      if (url.startsWith('https://archive.debian.org/') && url.includes('/main/')) return sources('lvm2', ['lvm2', 'dmsetup']);
      throw notFound();
    });

    expect(await importDebianSourceMappings()).toEqual({ updated: 1 });
    expect(await mappingOf('Debian:10', 'dmsetup')).toEqual({ sourceName: 'lvm2' });
  });

  it('fails when a component cannot be fetched, after refreshing the other releases', async () => {
    await seedEcosystems(['Debian:12', 'Debian:13']);
    vi.spyOn(axios, 'get').mockImplementation(async (url: string) => {
      if (url.includes('/bookworm/')) throw new Error('socket hang up');
      if (url.includes('/main/')) return sources('lvm2', ['lvm2', 'dmsetup']);
      throw notFound();
    });

    await expect(importDebianSourceMappings()).rejects.toThrow(/not refreshed for: Debian 12 \(bookworm\) main: socket hang up/);
    expect(await mappingOf('Debian:13', 'dmsetup')).toEqual({ sourceName: 'lvm2' });
  });

  it('fails when a release has no source packages, or is newer than any known codename', async () => {
    await seedEcosystems(['Debian:13', 'Debian:15']);
    vi.spyOn(axios, 'get').mockRejectedValue(notFound());

    await expect(importDebianSourceMappings()).rejects.toThrow(/Debian 15 has OSV data but no known codename; Debian 13: no source packages/);
  });
});
