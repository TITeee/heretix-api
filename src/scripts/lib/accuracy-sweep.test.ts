import { describe, it, expect, vi, afterEach } from 'vitest';
import { indexByProduct, expectedCVEsRpm, dedupeSiblingProducts, aggregateSweep, printSweepReport, skippedEntry, type RpmFixEntry } from './accuracy-sweep.js';

describe('expectedCVEsRpm', () => {
  it('does not expect a module-stream CVE to match a query below its versionStart', () => {
    // CVE-2026-6575 only affects postgresql:18 (versionStart="18.0"); postgresql 13.7
    // predates that stream entirely and must not be expected to match.
    const index = indexByProduct([
      {
        cveId: 'CVE-2026-6575',
        affectedProducts: [
          { product: 'postgresql', versionStart: '18.0', versionEnd: '18.4-2.module+el9.8.0' },
        ],
      },
    ]);

    expect(expectedCVEsRpm('postgresql', '13.7-1.el9_0', index)).toEqual(new Set());
    expect(expectedCVEsRpm('postgresql', '18.3-1.module+el9.8.0', index)).toEqual(new Set(['CVE-2026-6575']));
    // A build outside any module is not updated by the stream's fix (moduleFixApplies()).
    expect(expectedCVEsRpm('postgresql', '18.3-1.el9_8', index)).toEqual(new Set());
  });

  it("compares the floor without the query's epoch", () => {
    // nodejs carries epoch 1, the stream floor none: 1:18.x is below nodejs:20's "20.0".
    const index = indexByProduct([
      {
        cveId: 'CVE-2024-21890',
        affectedProducts: [
          { product: 'nodejs', versionStart: '20.0', versionEnd: '1:20.11.1-1.module+el9.3.0+21385+bac43d5a' },
        ],
      },
    ]);

    expect(expectedCVEsRpm('nodejs', '1:18.12.1-1.module+el9.1.0.z+17326+318294bb', index)).toEqual(new Set());
    expect(expectedCVEsRpm('nodejs', '1:20.10.0-1.module+el9.3.0+20000+aaaaaaaa', index)).toEqual(new Set(['CVE-2024-21890']));
  });

  it('still expects a match with no versionStart at all (bare row, matches matchesRpmVersionRange)', () => {
    const index = indexByProduct([
      {
        cveId: 'CVE-2024-1234',
        affectedProducts: [{ product: 'nginx', versionEnd: '1.24.0-1.el9' }],
      },
    ]);

    expect(expectedCVEsRpm('nginx', '1.20.0-1.el9', index)).toEqual(new Set(['CVE-2024-1234']));
  });

  it('excludes a version at or past versionEnd (exclusive upper bound)', () => {
    const index = indexByProduct([
      {
        cveId: 'CVE-2024-5678',
        affectedProducts: [{ product: 'nodejs', versionStart: '20.0', versionEnd: '20.8.1-1.module+el9' }],
      },
    ]);

    expect(expectedCVEsRpm('nodejs', '20.8.1-1.module+el9', index)).toEqual(new Set());
    expect(expectedCVEsRpm('nodejs', '19.9.0-1.module+el9', index)).toEqual(new Set());
  });
});

describe('dedupeSiblingProducts', () => {
  it('collapses products with an identical fix history to the alphabetically-first name', () => {
    const sharedHistory: RpmFixEntry[] = [
      { cveId: 'CVE-2024-1', versionStart: null, versionEnd: '5.14.0-500.el9' },
      { cveId: 'CVE-2024-2', versionStart: '5.14.0-400.el9', versionEnd: '5.14.0-450.el9' },
    ];
    const index = new Map<string, RpmFixEntry[]>([
      ['kernel-rt-devel', sharedHistory],
      ['kernel-rt', sharedHistory],
      ['kernel-rt-core', sharedHistory],
    ]);

    const deduped = dedupeSiblingProducts(index);

    expect(deduped.size).toBe(1);
    expect(deduped.has('kernel-rt')).toBe(true);
    expect(deduped.get('kernel-rt')).toEqual(sharedHistory);
  });

  it('keeps products with genuinely different fix histories separate', () => {
    const index = new Map<string, RpmFixEntry[]>([
      ['kernel', [{ cveId: 'CVE-2024-1', versionStart: null, versionEnd: '5.14.0-500.el9' }]],
      ['nodejs', [{ cveId: 'CVE-2024-2', versionStart: null, versionEnd: '20.8.1-1.el9' }]],
    ]);

    const deduped = dedupeSiblingProducts(index);

    expect(deduped.size).toBe(2);
    expect(deduped.has('kernel')).toBe(true);
    expect(deduped.has('nodejs')).toBe(true);
  });

  it('treats entry order within a product as insignificant', () => {
    const index = new Map<string, RpmFixEntry[]>([
      ['a-package', [
        { cveId: 'CVE-2024-1', versionStart: null, versionEnd: '1.0' },
        { cveId: 'CVE-2024-2', versionStart: null, versionEnd: '2.0' },
      ]],
      ['b-package', [
        { cveId: 'CVE-2024-2', versionStart: null, versionEnd: '2.0' },
        { cveId: 'CVE-2024-1', versionStart: null, versionEnd: '1.0' },
      ]],
    ]);

    const deduped = dedupeSiblingProducts(index);

    expect(deduped.size).toBe(1);
    expect(deduped.has('a-package')).toBe(true);
  });
});

describe('a sweep with points that were not measured', () => {
  const passed = { version: 'a@1', reasons: [], tp: 1, fp: 0, fn: 0, fpDetail: [], fnDetail: [] };
  const report = (entries: Parameters<typeof aggregateSweep>[0]) => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => { lines.push(line); });
    printSweepReport('test', entries, aggregateSweep(entries));
    return lines.join('\n');
  };
  afterEach(() => { vi.restoreAllMocks(); process.exitCode = undefined; });

  it('counts them neither as passed nor as failed', () => {
    expect(aggregateSweep([passed, skippedEntry('b@1', [], 'HTTP 503')])).toMatchObject({ totalVersions: 1, passCount: 1, failCount: 0, skippedCount: 1 });
  });

  it('says so, and does not call the sweep passed', () => {
    const text = report([passed, skippedEntry('b@1', [], 'HTTP 503')]);
    expect(text).toContain('NOT MEASURED (request failed): 1 of 2');
    expect(text).toContain('b@1: HTTP 503');
    expect(text).toContain('INCOMPLETE');
    expect(text).not.toContain('All boundary cases PASSED');
    expect(process.exitCode).toBe(1);
  });

  it('calls a complete one passed', () => {
    expect(report([passed])).toContain('All boundary cases PASSED.');
    expect(process.exitCode).toBeUndefined();
  });
});
