import axios from 'axios';
import type { AdvisoryFetcher, NormalizedAdvisory } from './advisory-fetcher.js';
import { logger } from '../utils/logger.js';
import type { FixStatusInfo } from '../utils/fix-status.js';

// The public page (https://support.checkpoint.com/security-advisories) is a
// client-rendered SPA with no server-side data; its "Export to CSV" button
// just serializes the same array this endpoint already returns. Found by
// inspecting the page's own JS bundle and confirming the real request host
// via a headless-browser network trace (support.checkpoint.com itself 404s
// the path -- the SPA calls a separate API host).
const ADVISORIES_URL = 'https://iapi-services-ucs.checkpoint.com/public/api/support-center-mms/api/securityAdvisories/getAllActive';

// ─── API response types (only the fields this fetcher reads) ─

interface CheckpointProduct {
  name?: unknown;
  version?: unknown;
  affected?: unknown;
}

interface CheckpointAdvisory {
  cvss?: unknown;
  cpSeverity?: unknown;
  summary?: unknown;
  url?: unknown;
  skId?: unknown;
  published?: unknown;
  updated?: unknown;
  cveId?: unknown;
  products?: unknown;
}

const SEVERITY_MAP: Record<string, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

// ─── Version parsing ──────────────────────────────────────────

/**
 * A Check Point release line ("R81.20") as a normalizeVersion()-comparable
 * floor ("81.20"), or undefined when `version` isn't one at all.
 *
 * Real `version` values fall into three shapes this fetcher can act on --
 * "R81.20" (plain), "R81.10.X" / "R82.00.X" (a whole dot-line, "X" is a
 * literal placeholder not a digit), "R80 (EOS)" (end-of-support annotation
 * suffixed on) -- and several it can't: "Hardware" / "Other" / "Cloud"
 * (not a release at all) and "E86.x" .. "E89.x" (Harmony Endpoint's client
 * build numbering, a completely different scheme -- see extractTakeCeiling()'s
 * doc comment for why this fetcher doesn't attempt it). Requiring the "R"
 * prefix is what naturally excludes all of those without listing them.
 *
 * Always returns a two-component "major.minor" floor, defaulting minor to
 * "0" for a bare-major line ("R81" -> "81.0", not "81"). Without this, a
 * later JHF take number appended in parseAffected() would land in the minor
 * slot for a bare line but the patch slot for a dotted one -- and real data
 * confirms bare-major and dotted-minor lines of the same major coexist as
 * separate rows in the same advisory (e.g. sk1000118 lists both "R82" and
 * "R82.10" for Security Gateway), so a bare line's take number (already seen
 * as high as 122) can collide with an unrelated sibling line's own minor
 * (e.g. "R82.10"'s 10) once normalized. Forcing the take number to the patch
 * slot for every floor avoids that regardless of which minor values appear.
 */
export function parseVersionLine(version: string): string | undefined {
  const m = version.match(/^R(\d+(?:\.\d+)?)/i);
  if (!m) return undefined;
  return m[1].includes('.') ? m[1] : `${m[1]}.0`;
}

export type AffectedRange =
  | { kind: 'not-affected' }
  | { kind: 'unparseable' }
  | { kind: 'range'; versionEnd?: string; lastAffected?: string };

// Real "prior to"/"below" wording always pairs with a JHF (Jumbo Hotfix
// Accumulator) take number in this data. Inclusive phrasing is "or below",
// "and below" (sk1000302, 2026: four advisories were dropped for it) or
// "or lower"; "or lowe" is a truncated "or lower" that appears in the live feed.
const EXCLUSIVE_TAKE = /^(?:Prior to (?:JHF )?Take |Below [Tt]ake )(\d+)$/i;
const INCLUSIVE_TAKE = /^Take (\d+) (?:or|and) (?:below|lower|lowe)$/i;

/**
 * Classifies one `products[].affected` string, given the release-line floor
 * already extracted from that same row's `version`.
 *
 * "None" and the "not this product's CVE" disclaimer are explicit negatives
 * confirmed against real data (e.g. one advisory lists Multi-Domain Security
 * Management R82 as "None" while R81.10/R81.20 carry real take numbers for
 * the same CVE) -- creating a row for these would turn an explicit
 * not-affected declaration into a false positive, so the caller must not
 * create an AdvisoryAffectedProduct for them at all.
 *
 * "All" and "Details in SK" both get the floor, bounded to the top of this
 * release line's own take-number range (`<floor>.999`, the same slot max
 * normalizeVersion() clamps any patch component to) rather than left
 * unbounded. An unbounded floor doesn't just mean "this line onward" -- since
 * every release line for a product lives under the same product name here,
 * it also swallows every *other* line the same advisory lists, including
 * ones the advisory explicitly gives a different (if currently unparseable)
 * status to, and any future line that doesn't exist yet (confirmed live:
 * sk1000118's unbounded "R81 (EOS)"/All previously matched a probe version
 * for the unrelated "R82.10" line it also lists, and even a nonexistent
 * "R90"). For "Details in SK" this was a deliberate call, not the
 * conservative default: every one of the 18 real advisories using it in
 * 2026-09 has an otherwise normal release-line `version`, and roughly half
 * are current, mainstream issues (e.g. an OpenSSH sshd race condition, a
 * RADIUS MD5-collision forgery) rather than the legacy Wi-Fi-driver
 * advisories the phrase also appears on -- dropping the row would make those
 * undetectable for no better reason than Check Point choosing prose over a
 * take number.
 *
 * A bare number ("17", "166") is deliberately left unparseable: sk1000117's
 * own real data pairs a documented fix of "take 24" with `affected` values
 * of 10/17/44/126/166 for other release lines on the very same CVE, so a
 * bare number's relationship to the fix boundary isn't the simple "ceiling"
 * reading it would be tempting to assume.
 */
export function parseAffected(affected: string, versionFloor: string): AffectedRange {
  const value = affected.trim();

  if (value === 'None' || /^Not Check Point's product CVE/i.test(value)) {
    return { kind: 'not-affected' };
  }
  if (value === 'All' || value === 'Details in SK') {
    return { kind: 'range', lastAffected: `${versionFloor}.999` };
  }

  const exclusive = value.match(EXCLUSIVE_TAKE);
  if (exclusive) return { kind: 'range', versionEnd: `${versionFloor}.${exclusive[1]}` };

  const inclusive = value.match(INCLUSIVE_TAKE);
  if (inclusive) return { kind: 'range', lastAffected: `${versionFloor}.${inclusive[1]}` };

  return { kind: 'unparseable' };
}

// ─── Fixed takes stated in the sk article ─────────────────────

/**
 * Counts of what a run did, by reason, for the job's result and the log: a feed wording nothing
 * here reads is otherwise dropped without a trace. Advisory-level keys start with "advisory",
 * row-level ones with "row", article ones with "article".
 */
export type SkipReport = Record<string, number>;

const bump = (report: SkipReport | undefined, key: string) => { if (report) report[key] = (report[key] ?? 0) + 1; };

// "R81.20", "R82" and the like; not "R81.10.x" (a dotted line of another product, Spark's firmware)
// and not "R80.30SP" (a different release): neither must ever stand for the plain line, so the
// lookahead refuses a line that goes on.
const ARTICLE_LINE = String.raw`(R\d+(?:\.\d+)?)(?![.\dA-Za-z])`;
const ARTICLE_TAKE_WORDINGS: RegExp[] = [
  new RegExp(String.raw`Jumbo Hotfix Accumulator for\s+${ARTICLE_LINE}\s+(?:starting from|since|from)\s+Take\s+(\d+)`, 'gi'),
  new RegExp(String.raw`${ARTICLE_LINE}\s+(?:with\s+)?Jumbo Hotfix Accumulator\s+(?:General Availability\s+|Recommended\s+)?Take\s+(\d+)`, 'gi'),
  new RegExp(String.raw`Integrated in\s+${ARTICLE_LINE}\s+Jumbo Hotfix Accumulator\s*-?\s*Take\s+(\d+)`, 'gi'),
  new RegExp(String.raw`${ARTICLE_LINE}\s+Jumbo Hotfix\s+(?:from\s+)?Take\s+(\d+)`, 'gi'),
];

/**
 * The Jumbo Hotfix takes a sk article's solution names, by release line (the floor, "81.20"; a
 * bare "R82" is "82.0"): the takes that include the fix. Only the four wordings seen across the
 * 80 articles of the live feed are read; any other wording yields nothing, never a guess.
 * Checked against the 250 rows whose fixed take the feed states itself: no disagreement.
 */
export function parseFixedTakes(solution: string | undefined): Map<string, number[]> {
  const takes = new Map<string, Set<number>>();
  for (const wording of ARTICLE_TAKE_WORDINGS) {
    for (const m of (solution ?? '').matchAll(wording)) {
      const floor = parseVersionLine(m[1]);
      if (!floor) continue;
      const set = takes.get(floor) ?? new Set<number>();
      set.add(Number(m[2]));
      takes.set(floor, set);
    }
  }
  return new Map([...takes].map(([floor, set]) => [floor, [...set].sort((a, b) => a - b)]));
}

// A plain release line, as a row's version: not a dotted line ("R81.10.X": Spark's firmware, where
// a take of the gateway's R81.10 does not apply), end-of-support annotation allowed.
const PLAIN_LINE = /^R\d+(?:\.\d+)?(?: \(EOS\))?$/i;

/**
 * Whether a row the feed gives no fix for can take one from the article: exactly one take for its
 * line, and the feed's own words do not contradict it ("Take 118 or below" and an article fix at
 * 118 cannot both be right: the row is left as the feed has it, and counted).
 */
function takeFromArticle(
  version: string,
  floor: string,
  affected: string,
  fixedTakes: Map<string, number[]> | undefined,
): { take: number } | { conflict: true } | undefined {
  const found = fixedTakes?.get(floor);
  if (!found || found.length !== 1 || !PLAIN_LINE.test(version)) return undefined;
  const take = found[0];
  const ceiling = affected.match(/^Take (\d+) (?:or|and) (?:below|lower|lowe)$/i);
  if (ceiling) return take > Number(ceiling[1]) ? { take } : { conflict: true };
  if (affected === 'All' || affected === 'Details in SK') return { take };
  // A bare number (sk1000118: 166, 126, 44) is read only where the article names the same take:
  // two sources agreeing. Elsewhere it is a different thing (sk1000117's 17 and 10 are Spark
  // builds, 0 is no take) and stays unread.
  if (/^\d+$/.test(affected)) return Number(affected) === take ? { take } : undefined;
  return undefined;
}

/**
 * An end-of-support release line ("R80.40 (EOS)") with no fix take: Check
 * Point does not ship fixes for these lines, so no fix will come. The
 * version string, annotation included, is kept as the detail.
 */
export function endOfSupportStatus(version: string, fixedTake: string | undefined): FixStatusInfo | Record<string, never> {
  if (fixedTake || !/\(EOS\)/i.test(version)) return {};
  return { fixStatus: 'out_of_support', fixStatusDetail: version };
}

/**
 * Builds the AdvisoryAffectedProduct rows for one advisory's products[] list. `fixedTakes` (from
 * the sk article, parseFixedTakes()) fills the fixed take of a row the feed gives none for;
 * `report` counts what is left out, by reason.
 */
export function buildCheckpointAffectedProducts(
  products: CheckpointProduct[],
  fixedTakes?: Map<string, number[]>,
  report?: SkipReport,
): NormalizedAdvisory['affectedProducts'] {
  const result: NormalizedAdvisory['affectedProducts'] = [];

  for (const p of products) {
    const name = asString(p.name);
    const version = asString(p.version);
    const affected = asString(p.affected);
    if (!name || !version || !affected) continue;

    const floor = parseVersionLine(version);
    if (!floor) {
      // Hardware / Other / Cloud / E-series -- see parseVersionLine(). Counted, unless the row says
      // the product is not affected anyway.
      const negative = parseAffected(affected, '0.0').kind === 'not-affected';
      bump(report, negative ? 'rowNotAffected' : 'rowOtherNumbering');
      continue;
    }

    let range = parseAffected(affected, floor);
    if (range.kind === 'not-affected') { bump(report, 'rowNotAffected'); continue; }

    if (range.kind === 'unparseable' || (range.kind === 'range' && !range.versionEnd)) {
      const fromArticle = takeFromArticle(version, floor, affected, fixedTakes);
      if (fromArticle && 'take' in fromArticle) {
        range = { kind: 'range', versionEnd: `${floor}.${fromArticle.take}` };
        bump(report, 'rowFixFromArticle');
      } else if (fromArticle) {
        bump(report, 'rowArticleConflict');
      }
    }
    if (range.kind === 'unparseable') { bump(report, 'rowUnreadable'); continue; }

    result.push({
      vendor: 'checkpoint',
      product: name,
      versionStart: floor,
      versionEnd: range.versionEnd,
      // The exclusive take bound is the fix itself ("Prior to JHF Take 158" =
      // fixed in take 158), so it is also the row's fixed version. Search
      // reports a vendor advisory's fixedVersion from versionFixed only.
      versionFixed: range.versionEnd,
      patchAvailable: range.versionEnd ? true : undefined,
      lastAffected: range.lastAffected,
      ...endOfSupportStatus(version, range.versionEnd),
    });
  }

  return result;
}

// ─── Detail page (Solution / Mitigation) ─────────────────────

function stripTags(html: string): string {
  return html
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    // Last: decoded first, "&amp;lt;" (the text "&lt;") would be decoded twice, into "<".
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Extracts the plain-text content between one <h2>/<h3> heading and the next,
 * matching whichever level the page used for that heading.
 */
function extractSection(html: string, heading: string): string | undefined {
  const re = new RegExp(`<h[23][^>]*>\\s*${heading}\\s*</h[23]>([\\s\\S]*?)(?=<h[23][^>]*>|$)`, 'i');
  const m = html.match(re);
  if (!m) return undefined;
  const text = stripTags(m[1]);
  return text.length > 0 ? text : undefined;
}

export interface CheckpointDetail {
  solution?: string;
  workaround?: string;
}

/** The sk article fields read here, as the page's Next.js data carries them. */
interface SkArticle {
  symptoms?: unknown;
  solution?: unknown;
}

function articleHtml(value: unknown): string {
  if (typeof value === 'string') return value;
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string').join('\n') : '';
}

/**
 * Solution and Mitigation of an sk article page. The page is rendered in the
 * browser: the article's HTML is not in the markup but in the __NEXT_DATA__
 * JSON, as the fields `symptoms` (description, "Mitigation", "Indication of
 * Compromise" sections) and `solution` (the fix, with no heading of its own).
 * A page without that JSON is read as plain HTML, the way the site used to
 * serve it.
 */
export function parseCheckpointDetail(html: string): CheckpointDetail {
  const next = html.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/);
  if (!next) {
    return { solution: extractSection(html, 'Solution'), workaround: extractSection(html, 'Mitigation') };
  }
  let article: SkArticle | undefined;
  try {
    article = JSON.parse(next[1])?.props?.pageProps?.data;
  } catch {
    return {};
  }
  const symptoms = articleHtml(article?.symptoms);
  const solution = articleHtml(article?.solution);
  const solutionText = stripTags(solution);
  return {
    solution: solutionText.length > 0 ? solutionText : undefined,
    workaround: extractSection(symptoms, 'Mitigation') ?? extractSection(solution, 'Mitigation'),
  };
}

/** An sk article's address, which the feed leaves empty for its older advisories. */
export function articleUrl(skId: string): string | undefined {
  return /^sk\d+$/i.test(skId) ? `https://support.checkpoint.com/results/sk/${skId}` : undefined;
}

export async function fetchCheckpointDetail(url: string): Promise<CheckpointDetail> {
  const { data: html } = await axios.get<string>(url, {
    timeout: 30000,
    headers: { 'User-Agent': 'heretix-api/1.0' },
    responseType: 'text',
  });
  return parseCheckpointDetail(html);
}

// ─── AdvisoryFetcher implementation ───────────────────────────

/**
 * What a previous run kept of one advisory's article: its words (the columns of the advisory
 * row) and the takes read from them (rawData.articleCache), with the feed's `updated` the
 * advisory had then, to tell whether the article can have changed.
 */
export interface PreviousArticle {
  updated?: number;
  fetchedAt?: number;
  solution?: string;
  workaround?: string;
  fixedTakes: Map<string, number[]>;
}

/** An article read again after this long even when the feed says the advisory did not change. */
const ARTICLE_MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;
/** After this many refusals in a row (403, 429) the run stops asking: the site is limiting it. */
const BLOCKED_AFTER = 3;
/** Pause between two articles asked for: about 40 s for the 76 of a first run, the site's own limit being unknown. */
const DEFAULT_ARTICLE_PAUSE_MS = 500;

function takesToJson(takes: Map<string, number[]>): Record<string, number[]> {
  return Object.fromEntries(takes);
}

function takesFromJson(value: unknown): Map<string, number[]> {
  const out = new Map<string, number[]>();
  if (value && typeof value === 'object') {
    for (const [floor, list] of Object.entries(value as Record<string, unknown>)) {
      if (Array.isArray(list) && list.every((n): n is number => typeof n === 'number')) out.set(floor, list);
    }
  }
  return out;
}

/** The articles' words and takes the last run stored, by advisory (externalId). */
async function loadPreviousArticles(): Promise<Map<string, PreviousArticle>> {
  // Loaded here, not at the top, so reading this module (its tests) opens no database connection.
  const { prisma } = await import('../db/client.js');
  const rows = await prisma.advisoryVulnerability.findMany({
    where: { source: 'advisory-checkpoint' },
    select: { externalId: true, solution: true, workaround: true, rawData: true },
  });
  const previous = new Map<string, PreviousArticle>();
  for (const row of rows) {
    const raw = (row.rawData ?? {}) as { updated?: unknown; articleCache?: { fetchedAt?: unknown; fixedTakes?: unknown } };
    previous.set(row.externalId, {
      updated: typeof raw.updated === 'number' ? raw.updated : undefined,
      fetchedAt: typeof raw.articleCache?.fetchedAt === 'number' ? raw.articleCache.fetchedAt : undefined,
      solution: row.solution ?? undefined,
      workaround: row.workaround ?? undefined,
      fixedTakes: takesFromJson(raw.articleCache?.fixedTakes),
    });
  }
  return previous;
}

/**
 * Whether an advisory's article is worth asking for: it has a row to be stored (the article then
 * gives its solution, mitigation and any fixed take) or a bare number the article could confirm.
 * An advisory every product of which is not affected, or numbered another way, stores nothing,
 * so its article is not asked for (and, with no stored row, would be asked for on every run).
 */
function wantsArticle(products: CheckpointProduct[]): boolean {
  if (buildCheckpointAffectedProducts(products).length > 0) return true;
  return products.some(p => /^\d+$/.test(asString(p.affected) ?? '') && !!parseVersionLine(asString(p.version) ?? ''));
}

export interface CheckpointFetcherOptions {
  /** What the last run stored per advisory; replaced in tests. */
  loadPrevious?: () => Promise<Map<string, PreviousArticle>>;
  /** Pause between two articles asked for; 0 in tests. */
  articlePauseMs?: number;
}

export class CheckpointFetcher implements AdvisoryFetcher {
  private detailFailed = 0;
  private report: SkipReport = {};

  constructor(private readonly options: CheckpointFetcherOptions = {}) {}

  source(): string { return 'advisory-checkpoint'; }
  isCompleteSnapshot(): boolean { return true; }
  fetchFailedCount(): number { return this.detailFailed; }
  runReport(): SkipReport { return { ...this.report }; }

  async fetch(): Promise<NormalizedAdvisory[]> {
    this.detailFailed = 0;
    this.report = {};
    logger.info('Fetching Check Point security advisories');
    const { data, status } = await axios.get<CheckpointAdvisory[]>(ADVISORIES_URL, {
      timeout: 30000,
      headers: { 'User-Agent': 'heretix-api/1.0' },
    });
    // The API sometimes answers 202 with an empty body instead of the list.
    // Fail with the status so the job error says what happened.
    if (!Array.isArray(data)) {
      throw new Error(`Check Point advisory API returned HTTP ${status} without an advisory list`);
    }

    const previous = await (this.options.loadPrevious ?? loadPreviousArticles)();
    const pauseMs = this.options.articlePauseMs ?? DEFAULT_ARTICLE_PAUSE_MS;
    const results: NormalizedAdvisory[] = [];
    // One article serves every CVE of its sk (sk182899 covers 7): asked for once per run.
    const fetched = new Map<string, { detail: CheckpointDetail; ok: boolean }>();
    const unreadable = new Set<string>();
    let refusedInARow = 0;
    let asked = 0;

    for (const adv of data) {
      const skId = asString(adv.skId);
      const cveId = asString(adv.cveId);
      if (!skId) continue;

      const products = Array.isArray(adv.products) ? (adv.products as CheckpointProduct[]) : [];
      const externalId = cveId ? `${skId}/${cveId}` : skId;
      // The feed's `url` is empty for older advisories; the article is at the same address pattern.
      const url = asString(adv.url) ?? articleUrl(skId);
      const updated = typeof adv.updated === 'number' ? adv.updated : undefined;
      const last = previous.get(externalId);

      // The article's words and takes: the ones read this run, else what the last run kept. A
      // failed or refused request must never blank a solution or a fixed take that was there.
      let detail: CheckpointDetail = {};
      let takes = new Map<string, number[]>();
      let fetchedAt: number | undefined;
      if (url && wantsArticle(products)) {
        const done = fetched.get(url);
        // `updated` is missing on a few entries of the feed: unchanged then means missing both times.
        const fresh = !!last && last.updated === updated
          && last.fetchedAt !== undefined && Date.now() - last.fetchedAt < ARTICLE_MAX_AGE_MS;
        if (done?.ok) {
          detail = done.detail; takes = parseFixedTakes(detail.solution); fetchedAt = Date.now();
        } else if (fresh && !done) {
          // The advisory has not changed since the article was read: ask for nothing.
          detail = { solution: last.solution, workaround: last.workaround }; takes = last.fixedTakes; fetchedAt = last.fetchedAt;
          bump(this.report, 'articleReused');
        } else {
          let ok = false;
          if (!done && refusedInARow >= BLOCKED_AFTER) {
            bump(this.report, 'articleBlocked');
          } else if (!done) {
            if (asked++ > 0 && pauseMs > 0) await new Promise(resolve => setTimeout(resolve, pauseMs));
            try {
              detail = await fetchCheckpointDetail(url);
              ok = true;
              refusedInARow = 0;
              bump(this.report, 'articleFetched');
            } catch (err) {
              const code = axios.isAxiosError(err) ? err.response?.status : undefined;
              if (code === 404) {
                // An article that is gone: nothing to read, and not a failure of the run.
                bump(this.report, 'articleNotFound');
                refusedInARow = 0;
              } else {
                this.detailFailed++;
                bump(this.report, 'articleFailed');
                refusedInARow = code === 403 || code === 429 ? refusedInARow + 1 : 0;
                logger.warn({ err: { message: (err as Error).message, status: code }, skId, url }, 'Failed to fetch Check Point advisory detail page');
              }
            }
            fetched.set(url, { detail, ok });
          }
          if (ok) {
            takes = parseFixedTakes(detail.solution); fetchedAt = Date.now();
          } else if (last) {
            // Not read this run: keep what was there, so a limited site does not erase it.
            detail = { solution: last.solution, workaround: last.workaround }; takes = last.fixedTakes; fetchedAt = last.fetchedAt;
            bump(this.report, 'articleKept');
          }
        }
      }

      const before = { ...this.report };
      const affectedProducts = buildCheckpointAffectedProducts(products, takes, this.report);
      // A feed wording that was not read: kept for the log (digits as N) so a new one stands out.
      for (const p of products) {
        const affected = asString(p.affected);
        const version = asString(p.version);
        if (affected && version && parseVersionLine(version) && parseAffected(affected, '0.0').kind === 'unparseable') {
          unreadable.add(affected.replace(/\d+/g, 'N'));
        }
      }
      if (affectedProducts.length === 0) {
        const added = (key: string) => (this.report[key] ?? 0) - (before[key] ?? 0);
        bump(this.report, products.length === 0 ? 'advisoryNoProducts'
          : added('rowUnreadable') > 0 ? 'advisoryUnreadable'
          : added('rowOtherNumbering') > 0 ? 'advisoryOtherNumbering'
          : 'advisoryNotAffected');
        continue;
      }

      results.push({
        // A single sk article can document several distinct CVEs (confirmed
        // live: sk182899 alone covers 7 separate Apache HTTP Server CVEs, each
        // its own entry in this feed with its own cveId/summary/products).
        // Keying on the bare skId collapsed all but the last-processed one
        // into a single upserted row -- same composite-id fix already applied
        // to Sophos/Broadcom for the same "one bulletin, several CVEs" shape.
        externalId,
        cveId,
        summary: asString(adv.summary),
        severity: SEVERITY_MAP[asString(adv.cpSeverity)?.toLowerCase() ?? ''],
        cvssScore: typeof adv.cvss === 'number' ? adv.cvss : undefined,
        url: asString(adv.url) ?? url,
        solution: detail.solution,
        workaround: detail.workaround,
        publishedAt: typeof adv.published === 'number' ? new Date(adv.published) : undefined,
        affectedProducts,
        // The feed's entry, and what was read of its article (the takes, when): the next run reuses
        // them while the advisory is unchanged, and when the site refuses the article.
        rawData: { ...adv, ...(fetchedAt !== undefined && { articleCache: { fetchedAt, fixedTakes: takesToJson(takes) } }) },
      });
    }

    logger.info({ total: data.length, succeeded: results.length, detailFailed: this.detailFailed, report: this.report }, 'Check Point advisory fetch complete');
    if ((this.report.rowUnreadable ?? 0) > 0) {
      // Rows whose "affected" wording nothing here reads: a new wording of the feed shows up here first.
      logger.warn({ wordings: [...unreadable].sort(), rows: this.report.rowUnreadable }, 'Check Point rows with an affected wording that was not read');
    }
    if ((this.report.articleBlocked ?? 0) > 0) {
      logger.warn({ blocked: this.report.articleBlocked }, 'Check Point refused the articles several times in a row: the rest were not asked for, the last run\'s kept');
    }
    return results;
  }
}
