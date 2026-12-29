import { describe, it, expect, vi, beforeEach } from 'vitest';
import axios from 'axios';
import { parseVersionLine, parseAffected, buildCheckpointAffectedProducts, parseCheckpointDetail, parseFixedTakes, articleUrl, CheckpointFetcher, type PreviousArticle, type SkipReport } from './checkpoint-fetcher.js';

vi.mock('axios', () => ({
  default: { get: vi.fn(), isAxiosError: (e: unknown) => !!(e as { isAxiosError?: boolean })?.isAxiosError },
}));
const get = vi.mocked(axios.get);

// The sk article page as served since the site moved to Next.js (sk1000171):
// the article is only in the __NEXT_DATA__ JSON.
function skPage(data: Record<string, unknown>): string {
  return `<!DOCTYPE html><html><head><title>sk1000171</title></head><body><div id="__next"></div>`
    + `<script id="__NEXT_DATA__" type="application/json">${JSON.stringify({ props: { pageProps: { data } } })}</script></body></html>`;
}

describe('parseCheckpointDetail', () => {
  it('reads the solution and the Mitigation section from the Next.js data', () => {
    const html = skPage({
      symptoms: ['<p>A directory traversal vulnerability ...</p><h3>Mitigation</h3><p>Limit&nbsp;access to your Management Servers.</p><h3>Indication of Compromise</h3><p>Look for ...</p>'],
      solution: '<p>This problem was fixed.&nbsp;Download the R82.20 Security Hotfix</p>',
    });
    expect(parseCheckpointDetail(html)).toEqual({
      solution: 'This problem was fixed. Download the R82.20 Security Hotfix',
      workaround: 'Limit access to your Management Servers.',
    });
  });

  it('decodes an entity once: text that shows one stays text', () => {
    expect(parseCheckpointDetail('<h2>Solution</h2><p>set &amp;lt;name&amp;gt; &lt;x&gt; &amp;amp;</p>').solution).toBe('set &lt;name&gt; <x> &amp;');
  });

  it('returns no workaround for an article without a Mitigation section', () => {
    expect(parseCheckpointDetail(skPage({ symptoms: ['<p>Description</p>'], solution: '<p>Install the hotfix.</p>' })))
      .toEqual({ solution: 'Install the hotfix.', workaround: undefined });
  });

  it('still reads a page served as plain HTML', () => {
    expect(parseCheckpointDetail('<h2>Solution</h2><p>Install the hotfix.</p><h3>Mitigation</h3><p>Restrict access.</p>'))
      .toEqual({ solution: 'Install the hotfix.', workaround: 'Restrict access.' });
  });
});

// Every fixture below is a shape taken from the live getAllActive feed
// (https://iapi-services-ucs.checkpoint.com/public/api/support-center-mms/api/securityAdvisories/getAllActive).

describe('parseVersionLine', () => {
  it('extracts a plain release-line floor', () => {
    expect(parseVersionLine('R81.20')).toBe('81.20');
  });

  it('pads a bare-major line to two components (so a later take number lands in the patch slot, not the minor slot)', () => {
    // Real data: sk1000118 lists both "R82" and "R82.10" for the same product in
    // the same advisory -- a bare "82" floor would let R82's own take number
    // collide with R82.10's minor once a take number is appended.
    expect(parseVersionLine('R82')).toBe('82.0');
  });

  it('extracts the floor from a whole dot-line ("X" is a literal placeholder)', () => {
    expect(parseVersionLine('R81.10.X')).toBe('81.10');
    expect(parseVersionLine('R82.00.X')).toBe('82.00');
  });

  it('strips the end-of-support annotation, padding a bare major the same way', () => {
    expect(parseVersionLine('R80 (EOS)')).toBe('80.0');
    expect(parseVersionLine('R81.10 (EOS)')).toBe('81.10');
  });

  it('returns undefined for non-release-line categories', () => {
    for (const v of ['Hardware', 'Other', 'Cloud']) {
      expect(parseVersionLine(v), v).toBeUndefined();
    }
  });

  it('returns undefined for the Harmony Endpoint client scheme (a different major-number axis)', () => {
    expect(parseVersionLine('E86.x')).toBeUndefined();
    expect(parseVersionLine('E89.x')).toBeUndefined();
  });
});

describe('parseAffected', () => {
  it('reads "None" as an explicit not-affected declaration', () => {
    // Real data: the same advisory (168) lists Multi-Domain Security
    // Management R82 as "None" while R81.10/R81.20 carry real take numbers --
    // this must never become a row, or an explicit negative becomes a false positive.
    expect(parseAffected('None', '82')).toEqual({ kind: 'not-affected' });
  });

  it('reads the "not this product\'s CVE" disclaimer as not-affected', () => {
    expect(parseAffected("Not Check Point's product CVE. See SK for details", '81.20'))
      .toEqual({ kind: 'not-affected' });
  });

  it('bounds "All" to the top of this release line\'s own take-number range', () => {
    // Confirmed live: an unbounded floor here previously let sk1000118's "R81
    // (EOS)"/All match a probe version belonging to the same advisory's
    // separately-listed "R82.10" line, and even a nonexistent future line.
    expect(parseAffected('All', '80.0')).toEqual({ kind: 'range', lastAffected: '80.0.999' });
  });

  it('gives "Details in SK" the same floor-bounded treatment as "All"', () => {
    // Deliberate, not the conservative default -- see parseAffected()'s doc
    // comment: every real advisory using this phrase has a normal release-line
    // version, and several (an OpenSSH sshd race condition, a RADIUS MD5
    // collision) are current mainstream issues, not just legacy Wi-Fi advisories.
    expect(parseAffected('Details in SK', '81.20')).toEqual({ kind: 'range', lastAffected: '81.20.999' });
  });

  it('reads "Prior to JHF Take N" as an exclusive upper bound', () => {
    // The single most common real value (149 occurrences).
    expect(parseAffected('Prior to JHF Take 22', '81.10')).toEqual({
      kind: 'range', versionEnd: '81.10.22',
    });
  });

  it('reads "Below take N" as an exclusive upper bound', () => {
    expect(parseAffected('Below take 40', '81.20')).toEqual({
      kind: 'range', versionEnd: '81.20.40',
    });
  });

  it('reads "Take N or below" as an inclusive upper bound', () => {
    expect(parseAffected('Take 36 or below', '81.20')).toEqual({
      kind: 'range', lastAffected: '81.20.36',
    });
  });

  it('reads "Take N or lower" and its truncated "or lowe" spelling like "or below" (real data: sk1000171, sk1000155)', () => {
    expect(parseAffected('Take 166 or lower', '81.20')).toEqual({ kind: 'range', lastAffected: '81.20.166' });
    expect(parseAffected('Take 190 or lowe', '81.10')).toEqual({ kind: 'range', lastAffected: '81.10.190' });
  });

  it('reads "Take N and below" like "or below", in either case (real data: sk1000362 and sk1000302, 2026)', () => {
    expect(parseAffected('Take 173 and below', '81.20')).toEqual({ kind: 'range', lastAffected: '81.20.173' });
    expect(parseAffected('take 130 and below', '82.0')).toEqual({ kind: 'range', lastAffected: '82.0.130' });
  });

  it('leaves a bare number unparseable', () => {
    // Real sk1000117 data: the documented fix is "take 24", but `affected`
    // carries 10/17/44/126/166 for other release lines on the same CVE --
    // a bare number's relationship to the fix boundary isn't a simple ceiling.
    expect(parseAffected('17', '81.10')).toEqual({ kind: 'unparseable' });
    expect(parseAffected('166', '81.20')).toEqual({ kind: 'unparseable' });
  });
});

describe('buildCheckpointAffectedProducts', () => {
  // Real products[] for advisory 191 / CVE-2026-85102 / sk1000117.
  const sk1000117Products = [
    { name: 'Security Gateway', version: 'R80 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R80.10 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R80.20 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R80.30 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R80.40 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R81 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R81.10 (EOS)', affected: 'All' },
    { name: 'Security Gateway', version: 'R81.10.X', affected: '17' },
    { name: 'Security Gateway', version: 'R81.20', affected: '166' },
    { name: 'Security Gateway', version: 'R82', affected: '126' },
    { name: 'Security Gateway', version: 'R82.00.X', affected: '10' },
    { name: 'Security Gateway', version: 'R82.10', affected: '44' },
  ];

  it('keeps only the 7 "All" rows out of 12, dropping the 5 bare-number rows, each bounded to its own line', () => {
    const rows = buildCheckpointAffectedProducts(sk1000117Products);
    expect(rows).toHaveLength(7);
    expect(rows.every(r => r.vendor === 'checkpoint' && r.product === 'Security Gateway')).toBe(true);
    expect(rows.every(r => r.versionEnd === undefined)).toBe(true);
    expect(rows.map(r => r.versionStart)).toEqual(['80.0', '80.10', '80.20', '80.30', '80.40', '81.0', '81.10']);
    expect(rows.map(r => r.lastAffected)).toEqual(['80.0.999', '80.10.999', '80.20.999', '80.30.999', '80.40.999', '81.0.999', '81.10.999']);
  });

  it('marks an end-of-support line with no fix take as out_of_support', () => {
    const rows = buildCheckpointAffectedProducts(sk1000117Products);
    expect(rows.every(r => r.fixStatus === 'out_of_support' && r.versionFixed === undefined)).toBe(true);
    expect(rows[0].fixStatusDetail).toBe('R80 (EOS)');
  });

  it('records the exclusive take bound as the fixed version, with no fix status', () => {
    const [row] = buildCheckpointAffectedProducts([
      { name: 'Security Gateway', version: 'R81.20', affected: 'Prior to JHF Take 79' },
    ]);
    expect(row).toMatchObject({ versionEnd: '81.20.79', versionFixed: '81.20.79', patchAvailable: true });
    expect(row.fixStatus).toBeUndefined();
  });

  it('keeps a supported line with no fix take free of a fix status', () => {
    const rows = buildCheckpointAffectedProducts([
      { name: 'Security Management Server', version: 'R81.20', affected: 'Take 166 or lower' },
      { name: 'Security Management Server', version: 'R81.10 (EOS)', affected: 'Take 190 or lowe' },
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ lastAffected: '81.20.166' });
    expect(rows[0].fixStatus).toBeUndefined();
    expect(rows[1]).toMatchObject({ lastAffected: '81.10.190', fixStatus: 'out_of_support', fixStatusDetail: 'R81.10 (EOS)' });
  });

  it('drops a "None" row while keeping the rest of the same advisory (real data: advisory 168)', () => {
    const rows = buildCheckpointAffectedProducts([
      { name: 'Multi-Domain Security Management', version: 'R81.10', affected: 'Prior to JHF Take 158' },
      { name: 'Multi-Domain Security Management', version: 'R81.20', affected: 'Prior to JHF Take 79' },
      { name: 'Multi-Domain Security Management', version: 'R82', affected: 'None' },
    ]);
    expect(rows).toHaveLength(2);
    expect(rows.map(r => r.versionStart)).toEqual(['81.10', '81.20']);
    expect(rows.map(r => r.versionEnd)).toEqual(['81.10.158', '81.20.79']);
  });

  it('bounds a bare-major take number to the patch slot, not the minor slot (real data: sk1000118 lists both "R82" and "R82.10")', () => {
    const rows = buildCheckpointAffectedProducts([
      { name: 'Security Gateway', version: 'R82', affected: 'Prior to JHF Take 103' },
      { name: 'Security Gateway', version: 'R82.10', affected: '44' },
    ]);
    // R82.10's own row is dropped (bare number, unparseable) -- but the point of
    // this test is that R82's bound doesn't reach into R82.10's numeric space.
    expect(rows).toHaveLength(1);
    expect(rows[0].versionStart).toBe('82.0');
    expect(rows[0].versionEnd).toBe('82.0.103');
  });

  it('skips a row with a missing name/version/affected instead of throwing', () => {
    expect(buildCheckpointAffectedProducts([{ name: 'Security Gateway', version: 'R81.20' }])).toEqual([]);
    expect(buildCheckpointAffectedProducts([{ version: 'R81.20', affected: 'All' }])).toEqual([]);
  });

  it('returns nothing for a product list with only Hardware/Endpoint-scheme rows', () => {
    const rows = buildCheckpointAffectedProducts([
      { name: 'CloudGuard Network for Azure', version: 'Hardware', affected: 'Details in SK' },
      { name: 'Harmony Endpoint', version: 'E86.x', affected: 'Prior to E87.10' },
    ]);
    expect(rows).toEqual([]);
  });
});

// The wordings of the live feed's sk articles (2026-12), cut to the sentence that names the takes.
describe('parseFixedTakes', () => {
  it('reads "Jumbo Hotfix Accumulator for R# starting from Take N" (sk185222, the commonest wording)', () => {
    const text = 'This problem was fixed. The fix is included in: Jumbo Hotfix Accumulator for R82.10 starting from Take 40 Jumbo Hotfix Accumulator for R82 starting from Take 122 Jumbo Hotfix Accumulator for R81.20 starting from Take 161 To ensure the correct flow of logs ...';
    expect([...parseFixedTakes(text)]).toEqual([['82.10', [40]], ['82.0', [122]], ['81.20', [161]]]);
  });

  it('reads "R# Jumbo Hotfix Accumulator Take N" and the General Availability / Recommended / with variants', () => {
    expect(parseFixedTakes('R81.20 Jumbo Hotfix Accumulator Take 170')).toEqual(new Map([['81.20', [170]]]));
    expect(parseFixedTakes('R81.20 Jumbo Hotfix Accumulator General Availability Take 150')).toEqual(new Map([['81.20', [150]]]));
    expect(parseFixedTakes('R81.20 with Jumbo Hotfix Accumulator Take 154')).toEqual(new Map([['81.20', [154]]]));
    expect(parseFixedTakes('Integrated in R81.20 Jumbo Hotfix Accumulator - Take 92 (and higher).')).toEqual(new Map([['81.20', [92]]]));
    expect(parseFixedTakes('Jumbo Hotfix Accumulator for R80.40 since Take 200')).toEqual(new Map([['80.40', [200]]]));
  });

  it('keeps every different take a line is given, so the caller can refuse to choose', () => {
    expect(parseFixedTakes('R81.20 Jumbo Hotfix Accumulator Take 92. R81.20 Jumbo Hotfix Accumulator Take 100.')).toEqual(new Map([['81.20', [92, 100]]]));
  });

  it('does not take a dotted line (Spark firmware) or an SP release for the plain line', () => {
    expect(parseFixedTakes('Jumbo Hotfix Accumulator for R81.10.x starting from Take 190').size).toBe(0);
    expect(parseFixedTakes('R80.30SP Jumbo Hotfix Accumulator Take 50').has('80.30')).toBe(false);
  });

  it('reads nothing from a wording it does not know, or from no text', () => {
    expect(parseFixedTakes('Install the hotfix package and reboot.').size).toBe(0);
    expect(parseFixedTakes('Download Package R82 take 26 BUNDLE_URGENT_SECURITY_UPDATE_R82_26_AUTOUPDATE').size).toBe(0);
    expect(parseFixedTakes(undefined).size).toBe(0);
  });
});

describe('articleUrl', () => {
  it('builds the article address of an sk id, and nothing for anything else', () => {
    expect(articleUrl('sk172983')).toBe('https://support.checkpoint.com/results/sk/sk172983');
    expect(articleUrl('not-an-sk')).toBeUndefined();
  });
});

describe('buildCheckpointAffectedProducts with the sk article', () => {
  // sk185153 / CVE-2026-62145: the article says R82.10 from take 36, R82 from 118, R81.20 from 158.
  const takes = new Map<string, number[]>([['82.10', [36]], ['82.0', [118]], ['81.20', [158]]]);

  it('gives a row the feed has no fix for the take the article states, for "All" and "Details in SK"', () => {
    const report: SkipReport = {};
    const rows = buildCheckpointAffectedProducts([
      { name: 'Security Management', version: 'R81.20', affected: 'Details in SK' },
      { name: 'Security Management', version: 'R82.10', affected: 'All' },
      { name: 'Security Management', version: 'R80.40 (EOS)', affected: 'All' },
    ], takes, report);
    expect(rows[0]).toMatchObject({ versionStart: '81.20', versionEnd: '81.20.158', versionFixed: '81.20.158', patchAvailable: true });
    expect(rows[0].lastAffected).toBeUndefined();
    expect(rows[1]).toMatchObject({ versionEnd: '82.10.36', versionFixed: '82.10.36' });
    // An end-of-support line the article names no take for stays as the feed has it, without a fix.
    expect(rows[2]).toMatchObject({ lastAffected: '80.40.999', fixStatus: 'out_of_support' });
    expect(report).toEqual({ rowFixFromArticle: 2 });
  });

  it('takes the article\'s fix over "Take N or below" only when it lies above N, and counts a contradiction', () => {
    const report: SkipReport = {};
    const rows = buildCheckpointAffectedProducts([
      { name: 'Security Gateway', version: 'R81.20', affected: 'Take 150 or below' }, // article 158: above
      { name: 'Security Gateway', version: 'R82', affected: 'Take 118 or below' },     // article 118: not above
    ], takes, report);
    expect(rows[0]).toMatchObject({ versionEnd: '81.20.158', lastAffected: undefined });
    // sk185153's feed row says "Take 118 or below" where the article's fix STARTS at 118: left as the feed has it.
    expect(rows[1]).toMatchObject({ lastAffected: '82.0.118' });
    expect(rows[1].versionEnd).toBeUndefined();
    expect(report).toEqual({ rowFixFromArticle: 1, rowArticleConflict: 1 });
  });

  it('reads a bare number only where the article names the same take (sk1000118: 166, 126, 44)', () => {
    const report: SkipReport = {};
    const rows = buildCheckpointAffectedProducts([
      { name: 'Security Gateway', version: 'R81.20', affected: '166' },
      { name: 'Security Gateway', version: 'R82', affected: '126' },
      { name: 'Security Management Server', version: 'R82.20', affected: '0' }, // the feed says 0, the article 10: unread
    ], new Map([['81.20', [166]], ['82.0', [126]], ['82.20', [10]]]), report);
    expect(rows.map(r => r.versionEnd)).toEqual(['81.20.166', '82.0.126']);
    expect(report).toEqual({ rowFixFromArticle: 2, rowUnreadable: 1 });
  });

  it('never applies a gateway take to a dotted line (Spark firmware, "R81.10.X") and refuses an article with several takes', () => {
    const report: SkipReport = {};
    const rows = buildCheckpointAffectedProducts([
      { name: 'Spark Firewall (Locally Managed)', version: 'R81.10.X', affected: '17' },
      { name: 'Security Gateway', version: 'R81.20', affected: 'Details in SK' },
    ], new Map([['81.10', [190]], ['81.20', [150, 158]]]), report);
    // The dotted row is unread (a bare number it has no way to confirm); the other keeps its feed bound.
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ versionStart: '81.20', lastAffected: '81.20.999' });
    expect(rows[0].versionEnd).toBeUndefined();
    expect(report).toEqual({ rowUnreadable: 1 });
  });

  it('keeps the take the feed states, whatever the article says', () => {
    const rows = buildCheckpointAffectedProducts([{ name: 'Security Gateway', version: 'R81.20', affected: 'Prior to JHF Take 141' }], new Map([['81.20', [158]]]));
    expect(rows[0].versionEnd).toBe('81.20.141');
  });

  it('counts the rows it leaves out by reason', () => {
    const report: SkipReport = {};
    buildCheckpointAffectedProducts([
      { name: 'Security Gateway', version: 'R81.20', affected: 'None' },
      { name: 'Security Gateway', version: 'R81.10', affected: 'Not Check Point\'s product CVE. See SK for details' },
      { name: 'Quantum Spark Appliances', version: 'Hardware', affected: 'Prior to 90.08.7405' },
      { name: 'Endpoint Security Client', version: 'E86.x', affected: 'Prior to E87.10' },
      { name: 'Hardware', version: 'Other', affected: 'None' },
      { name: 'SmartConsole', version: 'R81.20', affected: 'Prior to build 656' },
    ], undefined, report);
    expect(report).toEqual({ rowNotAffected: 3, rowOtherNumbering: 2, rowUnreadable: 1 });
  });
});

describe('CheckpointFetcher.fetch: the articles', () => {
  const FEED = 'securityAdvisories/getAllActive';
  const advisory = (skId: string, cveId: string, updated = 1000, affected = 'Details in SK') => ({
    skId, cveId, updated, published: 900, cvss: 7.5, cpSeverity: 'High', summary: `${cveId}`, url: '',
    products: [{ name: 'Security Gateway', version: 'R81.20', affected }],
  });
  const page = (solution: string) =>
    `<script id="__NEXT_DATA__" type="application/json">${JSON.stringify({ props: { pageProps: { data: { symptoms: [''], solution } } } })}</script>`;
  const refused = (status: number) => Object.assign(new Error(`HTTP ${status}`), { isAxiosError: true, response: { status } });
  const options = (previous: Map<string, PreviousArticle> = new Map()) => ({ loadPrevious: async () => previous, articlePauseMs: 0 });
  const articleCalls = () => get.mock.calls.map(c => String(c[0])).filter(u => !u.includes(FEED));

  /** Serves the feed, and each article by sk id: a string is its solution, a number the status to fail with. */
  function serve(feed: unknown[], articles: Record<string, string | number>) {
    get.mockImplementation(async (url: string) => {
      if (String(url).includes(FEED)) return { data: feed, status: 200 };
      const sk = String(url).split('/').pop() as string;
      const a = articles[sk];
      if (typeof a === 'number') throw refused(a);
      return { data: page(a ?? ''), status: 200 };
    });
  }

  beforeEach(() => get.mockReset());

  it('reads the article of an advisory the feed gives no url for, once for all the CVEs of its sk, and keeps its takes', async () => {
    serve([advisory('sk100', 'CVE-1'), advisory('sk100', 'CVE-2')], { sk100: '<p>The fix is included in: Jumbo Hotfix Accumulator for R81.20 starting from Take 158</p>' });
    const fetcher = new CheckpointFetcher(options());
    const out = await fetcher.fetch();
    expect(articleCalls()).toEqual(['https://support.checkpoint.com/results/sk/sk100']);
    expect(out.map(a => a.url)).toEqual(Array(2).fill('https://support.checkpoint.com/results/sk/sk100'));
    expect(out[0].affectedProducts[0]).toMatchObject({ versionEnd: '81.20.158', versionFixed: '81.20.158' });
    expect(out[0].solution).toContain('starting from Take 158');
    expect((out[0].rawData as { articleCache: { fixedTakes: unknown } }).articleCache.fixedTakes).toEqual({ '81.20': [158] });
    expect(fetcher.runReport()).toMatchObject({ articleFetched: 1, rowFixFromArticle: 2 });
  });

  it('asks for nothing while the advisory is unchanged since its article was read, and uses what was kept', async () => {
    serve([advisory('sk100', 'CVE-1', 1000)], {});
    const kept: PreviousArticle = { updated: 1000, fetchedAt: Date.now() - 3600_000, solution: 'kept solution', workaround: 'kept workaround', fixedTakes: new Map([['81.20', [158]]]) };
    const fetcher = new CheckpointFetcher(options(new Map([['sk100/CVE-1', kept]])));
    const [adv] = await fetcher.fetch();
    expect(articleCalls()).toEqual([]);
    expect(adv).toMatchObject({ solution: 'kept solution', workaround: 'kept workaround' });
    expect(adv.affectedProducts[0].versionEnd).toBe('81.20.158');
    expect(fetcher.runReport()).toMatchObject({ articleReused: 1 });
  });

  it('asks again when the feed says the advisory changed, or the article was read long ago', async () => {
    serve([advisory('sk100', 'CVE-1', 2000), advisory('sk200', 'CVE-2', 1000)], { sk100: '<p>R81.20 Jumbo Hotfix Accumulator Take 170</p>', sk200: '<p>new</p>' });
    const previous = new Map<string, PreviousArticle>([
      ['sk100/CVE-1', { updated: 1000, fetchedAt: Date.now(), fixedTakes: new Map() }],                 // the feed's `updated` moved
      ['sk200/CVE-2', { updated: 1000, fetchedAt: Date.now() - 30 * 86_400_000, fixedTakes: new Map() }], // read 30 days ago
    ]);
    const out = await new CheckpointFetcher(options(previous)).fetch();
    expect(articleCalls()).toHaveLength(2);
    expect(out[0].affectedProducts[0].versionEnd).toBe('81.20.170');
  });

  it('keeps what was there when the site refuses an article, and counts the failure', async () => {
    serve([advisory('sk100', 'CVE-1', 2000)], { sk100: 403 });
    const kept: PreviousArticle = { updated: 1000, fetchedAt: Date.now() - 1000, solution: 'kept solution', workaround: 'kept workaround', fixedTakes: new Map([['81.20', [158]]]) };
    const fetcher = new CheckpointFetcher(options(new Map([['sk100/CVE-1', kept]])));
    const [adv] = await fetcher.fetch();
    // Neither a solution nor a fixed take that an earlier run read goes blank.
    expect(adv).toMatchObject({ solution: 'kept solution', workaround: 'kept workaround' });
    expect(adv.affectedProducts[0].versionEnd).toBe('81.20.158');
    expect(fetcher.runReport()).toMatchObject({ articleFailed: 1, articleKept: 1 });
    expect(fetcher.fetchFailedCount()).toBe(1);
  });

  it('stops asking after three refusals in a row, and keeps the rest from the last run', async () => {
    const feed = Array.from({ length: 6 }, (_, i) => advisory(`sk${100 + i}`, `CVE-${i}`, 2000));
    serve(feed, Object.fromEntries(feed.map(a => [a.skId, 403])));
    const previous = new Map(feed.map(a => [`${a.skId}/${a.cveId}`, { updated: 1000, fetchedAt: Date.now() - 1000, solution: `kept ${a.skId}`, fixedTakes: new Map() } as PreviousArticle]));
    const fetcher = new CheckpointFetcher(options(previous));
    const out = await fetcher.fetch();
    expect(articleCalls()).toHaveLength(3);
    expect(out.map(a => a.solution)).toEqual(feed.map(a => `kept ${a.skId}`));
    expect(fetcher.runReport()).toMatchObject({ articleFailed: 3, articleBlocked: 3, articleKept: 6 });
  });

  it('counts an article that is gone (404) without calling it a failure, and does not stop for it', async () => {
    serve([advisory('sk100', 'CVE-1'), advisory('sk101', 'CVE-2'), advisory('sk102', 'CVE-3'), advisory('sk103', 'CVE-4'), advisory('sk104', 'CVE-5')], { sk100: 404, sk101: 404, sk102: 404, sk103: 404, sk104: '<p>ok</p>' });
    const fetcher = new CheckpointFetcher(options());
    const out = await fetcher.fetch();
    expect(out).toHaveLength(5);
    expect(articleCalls()).toHaveLength(5);
    expect(fetcher.fetchFailedCount()).toBe(0);
    expect(fetcher.runReport()).toMatchObject({ articleNotFound: 4, articleFetched: 1 });
  });

  it('imports the advisories the feed words "Take N and below", which were dropped before', async () => {
    serve([advisory('sk1000302', 'CVE-2026-109618', 1000, 'take 173 and below')], {});
    const [adv] = await new CheckpointFetcher(options()).fetch();
    expect(adv.affectedProducts[0]).toMatchObject({ versionStart: '81.20', lastAffected: '81.20.173' });
  });

  it('does not ask for the article of an advisory that stores nothing, and reuses one the feed gives no `updated` for', async () => {
    const quiet = { skId: 'sk9', cveId: 'CVE-9', products: [{ name: 'SmartConsole', version: 'R81.20', affected: 'Prior to build 656' }] };
    const noUpdated = { ...advisory('sk8', 'CVE-8'), updated: undefined };
    serve([quiet, noUpdated], {});
    const previous = new Map<string, PreviousArticle>([['sk8/CVE-8', { updated: undefined, fetchedAt: Date.now() - 1000, solution: 'kept', fixedTakes: new Map() }]]);
    const fetcher = new CheckpointFetcher(options(previous));
    const out = await fetcher.fetch();
    expect(articleCalls()).toEqual([]);
    expect(out).toHaveLength(1);
    expect(out[0].solution).toBe('kept');
  });

  it('counts the advisories it leaves out by reason', async () => {
    serve([
      { skId: 'sk1', cveId: 'CVE-A', products: [] },
      { skId: 'sk2', cveId: 'CVE-B', products: [{ name: 'X', version: 'R81.20', affected: 'None' }] },
      { skId: 'sk3', cveId: 'CVE-C', products: [{ name: 'SmartConsole', version: 'R81.20', affected: 'Prior to build 656' }] },
      { skId: 'sk4', cveId: 'CVE-D', products: [{ name: 'Endpoint Security Client', version: 'E86.x', affected: 'Prior to E87.10' }] },
    ], {});
    const fetcher = new CheckpointFetcher(options());
    expect(await fetcher.fetch()).toEqual([]);
    expect(fetcher.runReport()).toMatchObject({ advisoryNoProducts: 1, advisoryNotAffected: 1, advisoryUnreadable: 1, advisoryOtherNumbering: 1 });
  });
});
