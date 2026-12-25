import { describe, it, expect, afterEach, vi } from 'vitest';
import axios from 'axios';
import { extractWorkaround, fetchAllAdvisoryEntries, parseCsaf, parseListingPage, retryWaitMs } from './fortinet-fetcher.js';

// Row markup as served by fortiguard.fortinet.com/psirt since 2026-08: the row
// link lives in a script at the end of the page, not on the row itself.
const CURRENT_LISTING = `
<section class="table-body">
  <div class="container-xxl">
    <div class="row" id="fwb_id_1">
      <div class="col-md-3">
        <b>FG-IR-26-167 Cron Job Injection in Remote Backup</b>
        <br>
        <b class="cve">CVE-2026-84387</b>
      </div>
    </div>
    <div class="row" id="fwb_id_2">
      <div class="col-md-3">
        <b>FG-IR-26-173 Null Pointer Dereference in Log Report</b>
      </div>
    </div>
  </div>
</section>
<script>
document.getElementById('fwb_id_1').addEventListener('click', function(event) {location.href = '/psirt/FG-IR-26-167'});
document.getElementById('fwb_id_2').addEventListener('click', function(event) {location.href = '/psirt/FG-IR-26-173'});
</script>`;

// The previous markup, with the link inline on the row.
const PREVIOUS_LISTING = `
<div class="row" onclick="location.href = '/psirt/FG-IR-23-165'">
  <div class="col-md-3">
    <b>FG-IR-23-165 Use of uninitialized resource in SSLVPN websocket</b>
  </div>
</div>`;

describe('parseListingPage', () => {
  it('reads advisory rows from the current listing markup', () => {
    expect(parseListingPage(CURRENT_LISTING)).toEqual([
      { advisoryId: 'FG-IR-26-167', title: 'Cron Job Injection in Remote Backup' },
      { advisoryId: 'FG-IR-26-173', title: 'Null Pointer Dereference in Log Report' },
    ]);
  });

  it('still reads the previous markup, since it does not depend on where the row link lives', () => {
    expect(parseListingPage(PREVIOUS_LISTING)).toEqual([
      { advisoryId: 'FG-IR-23-165', title: 'Use of uninitialized resource in SSLVPN websocket' },
    ]);
  });

  it('decodes HTML entities in the title, which the CSAF file name is built from', () => {
    const html = `<b>FG-IR-25-647 Multiple Fortinet Products&#39; FortiCloud SSO login authentication bypass</b>`;
    expect(parseListingPage(html)[0].title).toBe("Multiple Fortinet Products' FortiCloud SSO login authentication bypass");
  });

  it('returns nothing for a page past the end of the listing', () => {
    expect(parseListingPage('<section class="table-body"><div class="container-xxl"></div></section>')).toEqual([]);
  });
});

// The shape of a real CSAF file, reduced to the fields parseCsaf reads.
function csaf(
  productNames: string[],
  status: { known_affected: string[]; known_not_affected: string[] },
  remediation: string,
) {
  return {
    document: { title: 't', tracking: { id: 'FG-IR-00-000', initial_release_date: '2024-01-01T00:00:00Z' } },
    product_tree: { branches: [{ category: 'vendor', name: 'Fortinet', branches: productNames.map(name => ({ category: 'product', name })) }] },
    vulnerabilities: [{
      cve: 'CVE-2024-0001',
      product_status: status,
      remediations: [{ category: 'vendor_fix', details: remediation }],
    }],
  };
}

describe('parseCsaf with an exactly-listed affected version', () => {
  it('bounds the version by the later release of its branch named in known_not_affected', () => {
    const adv = parseCsaf(csaf(
      ['FortiOS'],
      { known_affected: ['FortiOS 7.4.1'], known_not_affected: ['FortiOS-7.4.2', 'FortiOS/ 7.2 all versions'] },
      'FortiOS 7.4: Upgrade to 7.4.2 or above\nFortiOS 7.2: Not Applicable',
    ), 'FG-IR-24-017');
    expect(adv!.affectedProducts).toEqual([
      { vendor: 'fortinet', product: 'FortiOS', versionStart: '7.4.1', versionFixed: '7.4.2', affectedVersions: ['7.4.1'], patchAvailable: true },
    ]);
  });

  it('ignores a fix on another branch and one that is not later', () => {
    const adv = parseCsaf(csaf(
      ['FortiOS'],
      { known_affected: ['FortiOS 7.4.3'], known_not_affected: ['FortiOS-7.4.2', 'FortiOS-7.6.1'] },
      '',
    ), 'FG-IR-24-018');
    expect(adv!.affectedProducts).toEqual([
      { vendor: 'fortinet', product: 'FortiOS', versionStart: undefined, versionFixed: undefined, affectedVersions: ['7.4.3'], patchAvailable: true },
    ]);
  });

  it('falls back to the remediation text when known_not_affected has no fixed release', () => {
    const adv = parseCsaf(csaf(
      ['FortiSandbox Cloud'],
      { known_affected: ['FortiSandbox Cloud 5.0.4'], known_not_affected: ['FortiSandbox Cloud/ 4.4 all versions'] },
      'FortiSandbox Cloud 4.4: Not Applicable\nFortiSandbox Cloud 5.0: Fortinet remediated this issue in 5.0.5 and hence customers do not need to perform any action.',
    ), 'FG-IR-26-096');
    expect(adv!.affectedProducts).toMatchObject([
      { product: 'FortiSandbox Cloud', versionStart: '5.0.4', versionFixed: '5.0.5' },
    ]);
  });

  it('takes the fix from the same product only', () => {
    const adv = parseCsaf(csaf(
      ['FortiManager', 'FortiAnalyzer'],
      { known_affected: ['FortiManager 7.4.4'], known_not_affected: ['FortiAnalyzer-7.4.5', 'FortiManager-7.4.6'] },
      '',
    ), 'FG-IR-24-020');
    expect(adv!.affectedProducts[0].versionFixed).toBe('7.4.6');
  });

  it('picks the numerically lowest later release, not the lexicographically lowest', () => {
    const adv = parseCsaf(csaf(
      ['FortiOS'],
      { known_affected: ['FortiOS 7.4.1'], known_not_affected: ['FortiOS-7.4.10', 'FortiOS-7.4.2'] },
      '',
    ), 'FG-IR-24-019');
    expect(adv!.affectedProducts[0].versionFixed).toBe('7.4.2');
  });
});

// Texts as FG-IR-26-163, FG-IR-26-172 and FG-IR-26-137 carry them.
describe('extractWorkaround', () => {
  const virtualPatch = 'A virtual patch is available. FortiGuard IPS signature package: Virtual Patch named "FG-VD-58646.0day." is available in FMWP db update 26.010';

  it('reads a mitigation remediation and a workaround in the Additional info note, once each', () => {
    const snmp = 'Workaround Disable SNMP entirely if it is not actively used';
    expect(extractWorkaround([
      { remediations: [{ category: 'vendor_fix', details: 'Upgrade to 7.4.9' }, { category: 'mitigation', details: virtualPatch }],
        notes: [{ category: 'general', title: 'Additional info', text: snmp }] },
      { remediations: [{ category: 'mitigation', details: virtualPatch }] },
    ])).toBe(`${virtualPatch}\n\n${snmp}`);
  });

  it('leaves out an Additional info note that is not about a workaround, and a Workarounds note of N/A', () => {
    expect(extractWorkaround([{
      notes: [
        { category: 'general', title: 'Additional info', text: 'Fortinet PSIRT is currently investigating the impact of this CVE over Fortinet products.' },
        { category: 'general', title: 'Workarounds', text: 'N/A' },
      ],
    }])).toBeUndefined();
  });
});

describe('parseCsaf with an affected range', () => {
  it('gives each range the first fix past its last affected version', () => {
    // FG-IR-24-463: the FortiManager Cloud ranges are labelled FortiManager too.
    const adv = parseCsaf(csaf(
      ['FortiManager'],
      { known_affected: ['FortiManager >=7.4.0|<=7.4.4', 'FortiManager >=7.4.0|<=7.4.5'], known_not_affected: ['FortiManager-7.4.5', 'FortiManager-7.4.6'] },
      'FortiManager Cloud 7.4: Upgrade to 7.4.5 or above\nFortiManager 7.4: Upgrade to 7.4.6 or above',
    ), 'FG-IR-24-463');
    expect(adv!.affectedProducts).toMatchObject([
      { versionStart: '7.4.0', lastAffected: '7.4.4', versionFixed: '7.4.5' },
      { versionStart: '7.4.0', lastAffected: '7.4.5', versionFixed: '7.4.6' },
    ]);
  });

  it('gives no fix when the only one listed is not past the range', () => {
    // FG-IR-23-446: 7.2.12 to 7.2.16 affected, 7.2.11 the only fixed release named.
    const adv = parseCsaf(csaf(
      ['FortiProxy'],
      { known_affected: ['FortiProxy >=7.2.12|<=7.2.16'], known_not_affected: ['FortiProxy-7.2.11'] },
      '',
    ), 'FG-IR-23-446');
    expect(adv!.affectedProducts).toMatchObject([
      { versionStart: '7.2.12', lastAffected: '7.2.16', versionFixed: undefined, patchAvailable: false },
    ]);
  });

  it('ends an "all versions" branch at its fix when it has one, and at the next branch otherwise', () => {
    // FG-IR-22-255: "FortiOS 6.2 all versions" with FortiOS-6.2.13 not affected.
    const adv = parseCsaf(csaf(
      ['FortiOS'],
      { known_affected: ['FortiOS 6.2 all versions', 'FortiOS 6.0 all versions'], known_not_affected: ['FortiOS-6.2.13'] },
      'FortiOS 6.2: Upgrade to 6.2.13 or above\nFortiOS 6.0: Migrate to a fixed release',
    ), 'FG-IR-22-255');
    expect(adv!.affectedProducts).toMatchObject([
      { versionStart: '6.2.0', versionEnd: undefined, versionFixed: '6.2.13' },
      { versionStart: '6.0.0', versionEnd: '6.1.0', versionFixed: undefined },
    ]);
  });
});

describe('retryWaitMs', () => {
  it('waits what the site asks for, at least a second, doubling with each try', () => {
    expect(retryWaitMs('1', 0)).toBe(1000);
    expect(retryWaitMs('1', 1)).toBe(2000);
    expect(retryWaitMs('1', 3)).toBe(8000);
    expect(retryWaitMs('30', 0)).toBe(30_000);
    expect(retryWaitMs(undefined, 2)).toBe(4000);
  });

  it('reads a Retry-After that is a date, and never waits more than a minute', () => {
    const now = Date.parse('2026-12-25T00:00:00Z');
    expect(retryWaitMs('Fri, 25 Dec 2026 00:00:20 GMT', 0, now)).toBe(20_000);
    expect(retryWaitMs('3600', 0)).toBe(60_000);
    expect(retryWaitMs('soon', 0)).toBe(1000);
  });
});

describe('fetchAllAdvisoryEntries', () => {
  afterEach(() => vi.restoreAllMocks());

  const page = (id: string) => `<div class="row"><b>${id} Some flaw in a product</b></div><script>x.addEventListener('click', function(event) {location.href = '/psirt/${id}'});</script>`;
  const refused = (status: number, retryAfter?: string) => Object.assign(new Error(`Request failed with status code ${status}`), {
    isAxiosError: true, response: { status, headers: retryAfter ? { 'retry-after': retryAfter } : {} },
  });
  const noSleep = () => { const waits: number[] = []; return { waits, sleep: async (ms: number) => { waits.push(ms); } }; };

  it('asks for a page again after a 429 and carries on with the next ones', async () => {
    vi.spyOn(axios, 'isAxiosError').mockImplementation((e) => !!(e as { isAxiosError?: boolean })?.isAxiosError);
    const asked: string[] = [];
    let refusedOnce = false;
    vi.spyOn(axios, 'get').mockImplementation(async (url: string) => {
      asked.push(url);
      if (url.endsWith('page=2') && !refusedOnce) { refusedOnce = true; throw refused(429, '1'); }
      return { data: url.endsWith('page=1') ? page('FG-IR-26-001') : url.endsWith('page=2') ? page('FG-IR-26-002') : '' };
    });
    const { waits, sleep } = noSleep();

    const entries = await fetchAllAdvisoryEntries(sleep);

    expect(entries.map((e) => e.advisoryId)).toEqual(['FG-IR-26-001', 'FG-IR-26-002']);
    expect(asked.filter((u) => u.endsWith('page=2'))).toHaveLength(2);
    expect(waits).toContain(1000); // the wait before asking for page 2 again
  });

  it('gives up after a few refusals in a row, and does not retry any other error', async () => {
    vi.spyOn(axios, 'isAxiosError').mockImplementation((e) => !!(e as { isAxiosError?: boolean })?.isAxiosError);
    const always429 = vi.spyOn(axios, 'get').mockRejectedValue(refused(429, '1'));
    await expect(fetchAllAdvisoryEntries(noSleep().sleep)).rejects.toThrow('429');
    expect(always429).toHaveBeenCalledTimes(5); // the first ask and four retries

    always429.mockReset().mockRejectedValue(refused(500));
    await expect(fetchAllAdvisoryEntries(noSleep().sleep)).rejects.toThrow('500');
    expect(always429).toHaveBeenCalledTimes(1);
  });
});

