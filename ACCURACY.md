# Accuracy Validation

Scripts to measure Precision / Recall against official security advisories. This file grows as more products get boundary-value coverage — see [README.md](README.md) for everything else.

For a comparison of heretix-api with another scanner on a real host, see [docs/detection-comparison-rhel9.md](docs/detection-comparison-rhel9.md) (RHEL 9.8) and [docs/detection-comparison-debian13.md](docs/detection-comparison-debian13.md) (Debian 13) and [docs/detection-comparison-ubuntu2404.md](docs/detection-comparison-ubuntu2404.md) (Ubuntu 24.04) and [docs/detection-comparison-alpine321.md](docs/detection-comparison-alpine321.md) (Alpine 3.21 container image).

```bash
pnpm validate:tomcat 9.0.100      # vs tomcat.apache.org
pnpm validate:apache 2.4.62       # vs httpd.apache.org
pnpm validate:nginx 1.24.0        # vs nginx.org
pnpm validate:openssl 3.0.12      # vs openssl.org
pnpm validate:postgresql 16.4     # vs postgresql.org
```

## Boundary-value sweep (nginx / tomcat / apache)

For products with a dedicated `AdvisoryFetcher` (`advisory-nginx`, `advisory-tomcat`, `advisory-apache`), running the same commands **without a version argument** switches to sweep mode: it automatically derives every advisory's range edges (`introduced`, `lastAffected`/`fixed`, and one patch step past each) from the official page, queries the search endpoint at every one of those boundary versions, and aggregates Precision/Recall/F1 — this is what actually catches off-by-one bugs, since a single hand-picked version mostly doesn't.

Results are restricted to `sources` containing that product's own fetcher (e.g. `advisory-nginx`), not the raw multi-source endpoint — see [Known limitations](#known-limitations) below for why.

```bash
pnpm validate:nginx     # sweep mode (no version arg)
pnpm validate:tomcat
pnpm validate:apache
```

| Product | Boundary versions tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| nginx | 91 | 1,873 | 100.00% | 100.00% | 100.00% |
| Apache Tomcat | 336 | 12,374 | 100.00% | 100.00% | 100.00% |
| Apache HTTP Server | 56 | 4,112 | 100.00% | 100.00% | 100.00% |

*Reproduced 2026-07-21. All 483 boundary cases passed with zero false positives/negatives against each fetcher's own data.*

## Boundary-value sweep (Fortinet / Palo Alto Networks / Broadcom)

Fortinet and PAN advisories mix two range representations per affected-product entry: an exact version list, or a range (`versionStart`/`versionEnd`/`versionFixed`/`lastAffected`). Both fetchers can set an inclusive `lastAffected` **and** a supplementary `versionFixed` on the same entry — `importAdvisoryData()` resolves this by preferring `versionEnd ?? versionFixed` (exclusive) and only falling back to `lastAffected` (inclusive) when neither is present. Ground truth (`indexGenericByProduct`/`expectedIdsGeneric` in `src/scripts/lib/accuracy-sweep.ts`) replicates that exact precedence rather than checking both independently, which would silently disagree with what the search endpoint actually does.

```bash
pnpm validate:fortinet   # sweep mode: every Fortinet product
pnpm validate:pan        # sweep mode: every PAN product (mode: 'all', matching the production job)
```

| Product | Boundary versions tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Fortinet | 1,037 | 15,047 | 100.00% | 100.00% | 100.00% |
| Palo Alto Networks | 1,073 | 28,224 | 100.00% | 100.00% | 100.00% |
| Broadcom/VMware | 1,157 | 6,036 | 100.00% | 100.00% | 100.00% |

*Reproduced 2026-07-26. Three real bugs surfaced during this work — two in the validation harness, one in production:

1. **Harness bug**: `expectedIdsGeneric` had a real logic gap — an exact-list-only entry (no range fields at all) that didn't match the queried version fell through every subsequent check (none of them had anything to compare against) straight to an unconditional match, so it incorrectly matched *every other version too*. Fixed in `accuracy-sweep.ts`.
2. **Production gap**: `FortinetFetcher` discovered advisories via RSS only, which is a "what's new" feed exposing a rolling window of ~50 recent items — not a full archive (unlike PAN's `mode: 'all'`, which already paginates PAN's full advisory list). Older advisories the DB had from past scheduled runs were being flagged as false positives simply because a one-off ground-truth fetch couldn't see them. The real fix was adding a `mode: 'all'` to `FortinetFetcher` itself (defaulting to it, matching PAN's precedent) that paginates the full PSIRT advisory listing (`fortiguard.fortinet.com/psirt?page=N`, 21 pages / ~300 advisories back to 2018) instead of relying on RSS — this is a genuine data-completeness improvement to production, not just a validation-script workaround.
3. PAN's single remaining mismatch (CVE-2025-9132) is a real, accepted limitation: Chromium-style 4-component versions (Prisma Browser, e.g. `138.53.6.158`) get truncated to 3 components by `normalizeVersion()`, the same class of precision loss as the already-documented RPM sub-release issue (`el9` vs `el9_7.2`) — not fixed here for the same reason (see git history). (Since then `normalizeVersion()` keeps a 4th dotted component, so `138.53.6.158` is no longer truncated; this item has not been re-measured.)

*PAN re-measured 2026-09-29 after the hotfix-range rework (`pan-fetcher.ts` / `pan-version.ts`). The earlier 99.56% run could not see the underlying problem: 829 of the feed's 2,090 range bounds carried a hotfix suffix (`<10.2.9-h1`) and were dropped at parse time, and this sweep's ground truth is built from that same parse, so the dropped bounds vanished from both sides. The same applies now — this sweep checks that stored bounds and queried versions are encoded consistently, not that the CSAF is read correctly; the reading is covered by `pan-fetcher.test.ts` with real CSAF shapes. It also shares the Int encoding, so the Prisma Browser 4-component limitation in item 3 above still exists but no longer shows up as a mismatch here. The boundary count grew from 235 to 1,073 because every per-maintenance-release hotfix range now contributes its own edges (`panVersionsBelow()`).*

The Fortinet numbers above are from the corrected `mode: 'all'` fetcher (254 advisories, vs. ~47 from RSS alone).*

*Fortinet re-measured 2026-09-29 (266 advisories) after the listing page moved each row's link from an inline `onclick` to a script, which had made `FortinetFetcher` return zero advisories — while the scheduled job still reported success — from 2026-08-20 on. 49 listed advisories still have no CSAF file at the URL derived from their title and are not imported; that gap predates this change.*

*Broadcom measured 2026-09-30, after two fixes. **Parser**: `BroadcomFetcher` merged every Response Matrix row per product before crossing the ranges with the fixes, so each branch picked up every other branch's fix (`[6.5, 7.0 U2c)` called the fixed 6.7 U3o affected) and every CVE in a VMSA got every other CVE's rows; it also stored "Unaffected" rows as fix-less affected ranges and read `KB85718 (4.3)` as a version (encoded 85718.4.3, above everything). Rows are now kept per row and per CVE (`CVE Identifier` column). **Harness**: `expectedIdsGeneric()` now applies the search endpoint's own rules — product-alias expansion (`expandProductAliases()`) and bounds compared *after* encoding, so a row whose bounds are all unencodable (ESXi build ids) is not range-matched. Before the harness fix this sweep reported 90.16% precision (947 FP / 34 FN) before the parser fix and 93.17% (412 / 76) after; every remaining mismatch was one of those two harness gaps. The figures above score against a ground truth built from the imported rows (same parser as a live run) rather than a fresh live fetch, because ~190 of 340 detail pages time out on every run and a live ground truth differs from the DB wherever the two runs failed on different pages. As with PAN, this checks the endpoint against the parsed data; the parsing itself is covered by `broadcom-fetcher.test.ts` with real VMSA-2021-0020 rows.*

## Boundary-value sweep (RHEL / Oracle Linux)

RHEL and Oracle Linux advisories only ever express an exclusive upper bound (`<package> is earlier than <version>`, no lower bound in the plain "is earlier than" criterion) — only "fixed exact" (expect NOT affected) and "one RPM release step before fixed" (expect affected) boundary points are tested. Ground truth is the production `RedHatFetcher`/`OracleLinuxFetcher` themselves, fetched fresh from the live OVAL feeds rather than a second hand-rolled parser (seesawing between two independently-maintained parsers of the same page is exactly what went wrong with `validate:apache` during development — see git history). Results are restricted to the fetcher's own `sources` entry, same as nginx/tomcat/apache.

```bash
pnpm validate:redhat          # sweep mode: every RHEL 8+9 package
pnpm validate:oracle-linux    # sweep mode: every Oracle Linux package (capped at 50 boundary points/product — some packages, e.g. the kernel-uek family, have 19,000+ fixed-version entries; sampling avoids multi-hour runs without losing coverage)
```

| Product | Boundary points tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | 35,592 | 14,408,131 | 100.00% | 100.00% | 100.00% |
| Oracle Linux | 39,574 | 4,575,736 | 100.00% | 100.00% | 100.00% |

*Measured 2026-12-29, on that day's import. Every point was measured: since #254 the RHEL sweep and the Ubuntu, Debian and Alpine checks below read every page of a long result, and a point whose request fails is reported as not measured, and makes the script exit with an error, rather than counting as a miss or being passed over.*

*The runs before that, with the same result: RHEL 2026-12-09 (34,677 points, 13,060,186 true positives) with v0.11.0, right after importing each feed (`import:redhat`, `import:oracle-linux`), so the database and the live feed the ground truth is built from hold the same advisories: no false positive or false negative at any of the 34,677 points. Oracle Linux 2026-12-15, after the scheduled import, with the two changes below: no false positive or false negative at any of the 39,163 points (the 2026-12-09 run had 1,441 false positives, explained below). Two changes after the 2026-12-07 figures below closed the false negatives:*

1. *#210: the RHEL 8 and RHEL 9 jobs share the source `red-hat`, and each replaced all of a shared advisory's rows (249 RHSAs cover both releases), so the job that ran last removed the other release's. Each job now replaces only its own release's rows.*
2. *#211: both sweeps' ground truth compared a module stream's floor (`versionStart`, written without an epoch) with the queried version including its epoch (`1:20.11.1`), so it expected nothing for every epoch'd module package, while the search strips the epoch first (`stripRpmEpoch()`).*

*What the 1,441 Oracle Linux false positives were, and what the sweep could not see (2026-12-15):*

3. *The sweep's ground truth skipped the advisories that carry no CVE id (85 of Oracle's ELSAs: UEK kernel, GraalVM, docker-engine, kubernetes, and old Mozilla updates), while the search returns them under their ELSA id. All 1,438 false positives of the 2026-12-15 run, before the change, were such advisories (51 of them), so none was a search error. The ground truth now expects them under their ELSA id.*
4. *A real error the sweep could not see, because its ground truth made the same comparison: Oracle's UEK advisories list packages the stock (Red Hat compatible) kernel ships under the same name (`bpftool` on Oracle Linux 8 and 9, `perf` and `python-perf` on 7), with a UEK fixed version (`5.15.0-100.76.15.el8uek`) above any stock version (`4.18.0-553.198.1.el8_10`). A fully updated stock `bpftool` on Oracle Linux 8 returned 3,724 results, all fixed in a UEK build. A fix now applies only to a build of its own kernel line (`uekFixApplies()`, `search-helpers.ts`), and the same query returns none. Unit tests, not the sweep, cover this rule. The sweep's true positives fell from 4,904,560 to 4,619,908 by those results.*

*A sweep run against an older import counts every advisory the vendor added since as a false negative: on the same day, before re-importing, Oracle Linux gave 748,404 false negatives (Recall 84.55%) from 2,430 advisories added after the 2026-12-06 import, and RHEL 344 on 2026-12-07 from 14 advisories. Re-import first when measuring.*

*Earlier, re-measured 2026-12-07 against the same database with the search code before and after the module-build fix (#200), which stops a module stream's fix from matching a package installed outside any module (`moduleFixApplies()`, `search-helpers.ts`):*

| Product | Search code | Points with no FP/FN | FP | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | before #200 | 32,186 | 24,346 | 102,905 | 99.81% | 99.20% | 99.51% |
| Red Hat (RHEL 8+9) | after #200 | 33,187 | 0 | 102,905 | 100.00% | 99.20% | 99.60% |
| Oracle Linux | before #200 | 37,161 | 9,058 | 24,215 | 99.78% | 99.42% | 99.60% |
| Oracle Linux | after #200 | 37,555 | 1,448 | 24,215 | 99.96% | 99.42% | 99.69% |

*Both sweeps' ground truth now applies the same rule (`expectedCVEsRpm()` in `lib/accuracy-sweep.ts` and in `validate-oracle-linux.ts`); without it, every correct exclusion counted as a false negative. The fix removed false positives only: the false negatives are the same before and after. The point counts are lower than in the earlier runs below because, since 2026-09-05, the sweeps test one package per group of siblings with identical fixed versions (kernel-rt, kernel-rt-core, ...; `dedupeSiblingProducts()`); their false negatives are explained above.*

*Earlier runs:*

| Product | Boundary points tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | 107,118 | 42,290,911 | 99.99% | 99.98% | 99.99% |
| Oracle Linux | 148,699 | 11,013,762 | 98.71% | 99.70% | 99.21% |

*Reproduced 2026-08-18, after fixing two bugs this re-sweep surfaced (both described in detail in [the Red Hat section of docs/data-sources.md](docs/data-sources.md#red-hat)):*

1. *`moduleStreamVersionStart()` (`advisory-helpers.ts`) now rejects a Module criterion's stream label as a floor when it's numerically incompatible with the row's own `versionEnd` (falling back to `inferBareVersionStart()`, same as if there had been no Module criterion at all). RHEL8's `javapackages-tools:201801` module bundles several independently-versioned Java build tools (ant, xmvn, an older maven line, ...) under one stream labeled by build generation, unrelated to any of the bundled packages' own versions — using it as a floor made 510 product names permanently unmatchable. Caught this by re-running this sweep after the original module-criterion fix shipped and seeing Recall drop to 99.43%; confirmed the guard doesn't reject legitimate calendar-versioned packages (`python-pytz`'s "2017" stream genuinely matches its own "2017.2..." version) by checking against real data before landing the fix.*
2. *The sweep's own ground truth (`expectedCVEsRpm`/`indexByProduct`, `src/scripts/lib/accuracy-sweep.ts`) never checked `versionStart` at all — only `versionEnd`. Before any module-criterion fix existed, production also had no `versionStart` anywhere, so ground truth and production shared the same blind spot and happened to agree (this is exactly why `validate-nodejs.ts` deliberately uses an independent, non-fetcher-derived ground truth — see below). Once production started correctly excluding older-stream queries via `versionStart`, this function kept expecting them anyway, misreporting every one of those correct exclusions as a false negative. Fixed to replicate `matchesRpmVersionRange()`'s (`search-helpers.ts`) exact semantics. This is what took RHEL's Recall from a misleading 99.64% back to 99.98%, and Oracle Linux's from 97.81%/99.87% to a clean 100%.*

*Reproduced again 2026-09-02, after two more fixes to Oracle Linux specifically:*

3. *`OracleLinuxFetcher` was merging Oracle's parallel FIPS-validated and ksplice live-patch build tracks into the same `(product, vendor)` bucket as the regular build, under a sibling `"<pkg> is fips patched"`/`"<pkg> is ksplice-based"` criterion this fetcher previously ignored. Those tracks carry their own, unrelated epoch (FIPS builds are pinned to epoch 10 specifically to sort above every ordinary release) — merged in, a fully-patched regular-track install compared as vulnerable against a fix version on a track it was never running. `collectCriteria()` now tags a criterion `isBuildVariant` when a sibling in the same AND block carries either marker, and those rows are excluded entirely rather than imported. Found live: one RHEL9-equivalent image's false-positive count for just `openssl`/`openssl-libs`/`gnutls` dropped from 47 to 0 once this landed. RHEL's OVAL feed carries neither marker (confirmed: 0 occurrences across the whole feed), so this is Oracle-Linux-only.*
4. *This sweep script itself (`validate-oracle-linux.ts`) had silently gone stale: it queried the bare `ecosystem=oracle-linux`, the pre-2026-09-01 form, while production had since moved to version-qualified vendors (`oracle-linux-<major>`, see item 2's history and [`rpmAdvisoryVendor()`](src/utils/search-helpers.ts)) — the bare form still matches, but only the near-empty legacy bucket predating that change. Re-running this sweep for the first time since that vendor-versioning change landed collapsed Recall to 0.02%, which looked like a catastrophic regression from fix ③ above but was entirely this script querying the wrong bucket. Fixed to index and query per `(product, OS major)`, deriving `ecosystem=Oracle Linux:<major>` from each row's own vendor instead of a single hardcoded value — mirroring how `validate-redhat.ts` already scopes to a single, hardcoded `Red Hat:9` (itself now worth re-checking against `RedHatFetcher`'s equivalent 2026-09-01 vendor-versioning change, since RHEL8-only entries could be silently invisible to that sweep for the same reason; not yet done).*

**A note on Oracle Linux's Precision column**: earlier measurements here (86.88%–87.01%, prior to fix ③ above) were attributed to Oracle's combined `com.oracle.elsa-all.xml.bz2` feed being revised in near-real-time between fetches — a real, still-present effect (see [Known limitations](#known-limitations) below), but fix ③ shows it was not the dominant cause: removing the FIPS/ksplice cross-track contamination alone took Precision to 98.71% in a single re-run, an 11+ point jump for one bug. The residual gap to 100% is consistent with the sweep's own note on feed volatility (Oracle's feed changing between the ground-truth fetch and the query), now a plausible sole explanation at this much smaller magnitude rather than an unverified one covering an 11-point gap.

## Boundary-value sweep (Node.js module streams / RHEL & Oracle Linux)

Ground truth here is deliberately **not** `RedHatFetcher`/`OracleLinuxFetcher`'s own parsed data — a "ground truth" built from the same feed the fetchers read would share production's exact blind spot and could never catch a fix from one DNF module stream (e.g. `nodejs:22`) leaking into a query against another, unrelated stream (e.g. `nodejs:10`). Ground truth is instead the independent [nodejs/security-wg vulnerability index](https://github.com/nodejs/security-wg/blob/main/vuln/core/index.json), whose `vulnerable`/`patched` fields express per-major-line semver ranges — scoped to the module-stream majors RHEL/Oracle Linux actually package (10/12/14/16/18/20/22/24). See [the Red Hat section of docs/data-sources.md](docs/data-sources.md#red-hat) for background on both the fix and the residual gap.

```bash
pnpm validate:nodejs                        # sweep mode, vendor=red-hat
pnpm validate:nodejs --vendor=oracle-linux  # sweep mode, vendor=oracle-linux
```

| Vendor | Stage | Boundary points | TP | FP | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | before any fix | 154 | 2,507 | 13,199 | 802 | 15.96% | 75.76% | 26.37% |
| Red Hat (RHEL 8+9) | + Module-criterion `versionStart` | 154 | 2,309 | 4,265 | 1,000 | 35.12% | 69.78% | 46.73% |
| Red Hat (RHEL 8+9) | + bare-row fallback | 154 | 2,257 | 2,157 | 1,052 | **51.13%** | 68.21% | **58.45%** |
| Oracle Linux | before any fix | 154 | 2,459 | 13,015 | 850 | 15.89% | 74.31% | 26.18% |
| Oracle Linux | + Module-criterion `versionStart` | 154 | 2,112 | 8,346 | 1,197 | 20.20% | 63.83% | 30.68% |
| Oracle Linux | + bare-row fallback | 153 | 2,042 | 2,059 | 1,267 | **49.79%** | 61.71% | **55.11%** |

*Reproduced 2026-08-11, in the order fixed:*

1. *Baseline: both fetchers parsed only the `"<package> is earlier than <version>"` criterion, discarding the sibling `"Module <name>:N is enabled"` criterion in the same OVAL AND-block — no `versionStart` for module rows, so any older stream's query matched a newer stream's fix.*
2. *Extracting `versionStart` from that Module criterion at parse time (`collectCriteria()` in both fetchers) roughly doubled Precision. Self-gating verified first: across every nodejs `<definition>` in RHEL9's live feed, "has a Module criterion" and "`versionEnd` contains `.module+`" matched 1:1 (0 discrepancies), so the fix can't touch the ~9,364 non-modular product names. Applied to every DNF-module product, not just nodejs.*
3. *Residual FPs traced to advisories that predate a package's modularization entirely, with no Module criterion to extract from at all (e.g. RHSA-2022:6595 on RHEL9, `nodejs 16.16.0-1.el9_0`, issued before nodejs was modularized on that release). `inferBareVersionStart()` (`src/worker/advisory-helpers.ts`) falls back to the row's own `versionEnd` — scoped to exactly `nodejs`, `postgresql`, and `httpd` (see below for both), since a follow-up query found 917 other (product, vendor) pairs mixing modular and bare rows where it's unverified whether the same floor is safe.*

*Recall settled in the 62–70% range, unaffected by the fixes above (they only remove over-broad matches). Root cause, found by cross-referencing the 79 unique missed CVEs against the DB: 39 (49%) have **no** `nodejs` row at all under `red-hat`/`oracle-linux`, for any major — not missing data, but a mismatch between ground truth (upstream `nodejs/security-wg`, which has no concept of a distro's packaging window) and each RHEL/Oracle Linux module stream's bounded lifespan. Two patterns account for nearly all of it: fixed before the stream existed (CVE-2018-7161/7162/7164 patched upstream at `10.4.1`, but RHEL8's `nodejs:10` stream's first shipped build was already `10.14.1` — nothing to fix), and fixed after the stream was retired (CVE-2021-3449 patched upstream at `10.24.1`, but `nodejs:10`'s last build was `10.24.0`, retired around upstream Node 10's own April-2021 EOL). This is a limitation of `validate-nodejs.ts`'s ground-truth model, not a search or fetcher defect — fixing it would mean bounding ground-truth expectations to each stream's observed `versionEnd` range, not touching production code. Not yet implemented.*

**Re-measured 2026-12-05**, with the version queried with its epoch (`1:20.11.1`), as an installed RHEL or Oracle Linux `nodejs` package reports it:

| Vendor | Boundary points | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | 162 | 2,695 | 2,701 | 1,072 | **49.94%** | 71.54% | 58.82% |
| Oracle Linux | 162 | 2,249 | 2,528 | 1,518 | **47.08%** | 59.70% | 52.65% |

The table above was measured when the fetchers stored a fix's version without its epoch. Since 2026-09-02 they keep it (every `nodejs` fix carries epoch 1), and `validate-nodejs.ts` still queried without one, which reads as epoch 0 and so as older than every fix: the sweep then measured about 16% precision (RHEL) and 14% (Oracle Linux). That was an artifact of the script, not of search: a real host sends the epoch. The counts are not directly comparable with the table above: the data has changed since, and the boundary points went from 154 to 162.

**Re-measured 2026-12-29:**

| Vendor | Boundary points | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Red Hat (RHEL 8+9) | 162 | 2,695 | 3,378 | 1,072 | **44.38%** | 71.54% | 54.78% |
| Oracle Linux | 162 | 2,353 | 3,023 | 1,414 | **43.77%** | 62.46% | 51.47% |

Precision fell because of the reference, not the search. On RHEL, true positives and false negatives are the same as on 2026-12-05, and 626 of the 677 added false positives are 32 CVEs from Red Hat advisories imported since then, none of which the security-wg index lists. A Red Hat `nodejs` advisory also covers CVEs the index does not carry, and the sweep counts every one of those as a false positive. Among the CVEs the index does list, there are 504 false positives on RHEL (precision 84.25%) and 432 on Oracle Linux (84.49%).

## Boundary-value sweep (Microsoft)

Windows Server, the .NET Framework on it, Exchange Server and SQL Server, all read from MSRC's monthly CVRF documents ([how they are imported](docs/data-sources.md#microsoft-windows-server)).

```bash
pnpm validate:msrc                                           # sweep mode: every product
pnpm validate:msrc "Windows Server 2022" 10.0.20348.5870    # single (product, build) check
```

Unlike the sweeps above, the ground truth does not reuse the production fetcher, so that a reading error cannot sit on both sides. [validate-msrc.ts](src/scripts/validate-msrc.ts) reads the documents with its own code and compares builds as four numbers, not by the encoding the search uses. The boundary points are every fix build, the build just below it, and every build only hotpatch updates have. A full run takes about 10 minutes at the default rate limit, and a document MSRC revised since the last import shows as a mismatch until the next one.

| Product | Builds tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Windows Server 2016 (with Server Core) | 292 | 1,175,893 | 100.00% | 100.00% | 100.00% |
| Windows Server 2019 (with Server Core) | 292 | 1,371,445 | 100.00% | 100.00% | 100.00% |
| Windows Server 2022 (with Server Core) | 330 | 1,531,829 | 100.00% | 100.00% | 100.00% |
| Windows Server 2025 (with Server Core) | 162 | 589,722 | 100.00% | 100.00% | 100.00% |
| .NET Framework | 180 | 4,504 | 100.00% | 100.00% | 100.00% |
| Exchange Server | 290 | 6,487 | 100.00% | 100.00% | 100.00% |
| SQL Server | 334 | 56,860 | 100.00% | 100.00% | 100.00% |

*Measured 2026-12-25, on documents from March 2021 to December 2026. All 1,880 builds matched.*

What this shows is that the search answers what the documents say, read by the same rules (the lowest regular update per product and update line, the entry revised last, a hotpatch fix only at a hotpatch build). It cannot show that the rules are right, or that MSRC's data is.

### On real hosts

A sweep needs no server, so it cannot tell whether a server's build is read correctly, or whether an updated server comes out clean.

- **Windows Server 2022** (2026-12-25, with that month's updates): the OS build and .NET Framework version heretix-cli reported matched the same values read independently with PowerShell, and the OS had no findings. At the previous month's build, `10.0.20348.5870`, the 691 findings were the same CVEs as MSRC's documents give.
- **Windows Server 2025** (December 2026): a SQL Server 2025 Express instance was detected with its build. The .NET Framework is read as the highest file version of its runtime because of what this host showed (an update changes only some of the files).

The 2022 host also turned up a wrong entry in MSRC's data that the sweep could not: CVE-2024-29059 is listed as fixed in .NET Framework 4.8 on Windows Server 2022 at `4.8.09214.01`, a file version of 4.8.1, so an updated server kept a finding, and one on the KEV list. The import now uses the 4.8 build the same CVE gives other servers (`4.8.04690.02`), and the sweep expects that.

Not checked on a real host: Windows Server 2016 and 2019, any Server Core installation, and Exchange Server (tested only against an emulated installation).

## Sampled spot check (Ubuntu / Debian / Alpine)

Unlike the vendor OVAL/HTML sources above, OSV data arrives as already-structured JSON with no scrape/parse step of our own — the imported `OSVAffectedPackage` rows already *are* the ground truth, so these scripts read the DB directly instead of re-fetching anything live. These ecosystems have millions of rows (Ubuntu alone: ~1.9M) — several orders of magnitude past what an exhaustive sweep can cover — so this is a bounded **sample**, not exhaustive: up to 500 rows with an enumerated `affectedVersions` list (exercises the pre-existing exact-match path) plus 500 rows with only a continuous range and no enumerated list (exercises the dpkg-range fallback described below).

Investigating what "ground truth" should mean here surfaced a real, previously-undiscovered bug before any sweep script was even written: most Debian OSV entries (and a smaller fraction of Ubuntu/Alpine ones) publish *only* a continuous `introduced`/`fixed` range with no enumerated `versions` list at all. Since distro-ecosystem search used exact-match against `affectedVersions` exclusively, **version-specific search silently returned nothing for ~68% of Debian's OSV data**, regardless of what version was queried. Fixed by implementing `compareDpkgVersions()` ([`src/utils/dpkg-version.ts`](src/utils/dpkg-version.ts), the dpkg version-comparison algorithm) as a range-comparison fallback — exact-match is tried first, falling back to range comparison only when the enumerated list doesn't contain (or doesn't exist for) the queried version. See [docs/known-issues.md](docs/known-issues.md) for more detail.

```bash
pnpm validate:debian
pnpm validate:ubuntu
pnpm validate:alpine
```

| Ecosystem | Points tested | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Debian | 1,487 | 996 | 100.00% | 100.00% | 100.00% |
| Ubuntu | 1,499 | 1,000 | 100.00% | 100.00% | 100.00% |
| Alpine | 666 | 166 | 100.00% | 100.00% | 100.00% |

*Measured 2026-12-29. Every point was measured. Alpine has fewer points than before because only 4 of its imported rows still carry an enumerated version list, so this now checks almost only the range comparison. A version is not expected to be clean at one record's fix when another record of the same CVE and package names a later fix.*

*In the 2026-07-26 run (Debian 1,500 points, Ubuntu 1,500, Alpine 1,039), Debian's single miss involved a Bazaar-revision-style version string (`0~bzrNNN`) where the synthetic "fixed-1" boundary point didn't land exactly one real dpkg-ordering step below the actual fixed version — a quirk of deriving a boundary point automatically for an unusual version scheme, not a reproduced search miss on real advisory data.*

## Single-version spot check (openssl / PostgreSQL)

OpenSSL and PostgreSQL have no dedicated `AdvisoryFetcher` — their vulnerabilities come from NVD/OSV only, so `pnpm validate:openssl`/`pnpm validate:postgresql` always require an explicit version (no sweep mode; see [Known limitations](#known-limitations)).

```bash
pnpm validate:openssl 3.5.0
pnpm validate:postgresql 16.4
```

| Product | Version | TP | FP | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| OpenSSL | 3.5.0 | 36 | 0 | 2 | 100.00% | 94.74% | 97.30% |
| PostgreSQL | 16.4 | 20 | 1 | 4 | 95.24% | 83.33% | 88.89% |

*Reproduced 2026-07-26. OpenSSL's FPs are unrelated CVEs from other sources tracking their own "openssl" package under a different version scheme (see below) — not misses in the official-advisory data itself. OpenSSL's 2 FNs (CVE-2025-9231/9232) are real gaps worth investigating separately.*

*PostgreSQL's numbers reflect a production fix made during this investigation — see [RHEL/Oracle Linux module-stream false positives](docs/known-issues.md#rhel--oracle-linux-module-streams). Originally 5 FPs/0 FN (82.76%/100.00%/90.57%): 4 of the 5 FPs were RHEL/Oracle Linux OVAL's missing version lower bound (a newer module stream's fix numerically swallowed this 16.x query), fixed first by excluding module-stream rows from the default search (costing 4 legitimate TPs with no other searchable source, hence the FNs above) and then properly, by inferring each row's own floor. The remaining 1 FP (CVE-2017-8806) is an unrelated NVD product-identity mix-up (Debian's `postgresql-common` wrapper package mapped to "postgresql"). None of this table reflects `ecosystem=`-scoped queries, since `validate:postgresql` only exercises the default (no-`ecosystem`) path.*

*The RHEL/Oracle Linux `versionStart` root-cause fix (extracting it from the OVAL Module criterion, see the [Node.js section](#boundary-value-sweep-nodejs-module-streams--rhel--oracle-linux) above) applies to postgresql automatically, superseding the earlier product-specific floor heuristic. Investigating nodejs's bare-row gap surfaced the same class of bug in postgresql, confirmed live rather than through a sweep (no `ecosystem=`-scoped sweep mode exists for `validate-postgresql.ts` yet): `package=postgresql&version=9.2.10&ecosystem=oracle-linux` matched 56 results, including CVE-2026-2004/2005/2006, fixed only in the unrelated `13.23-2.el9_7` (RHEL9) build — bare rows with no Module criterion at all (RHEL7 predates DNF modularity, e.g. `9.2.24-9.0.7.el7_9`; RHEL9/OL9's pre-modularization baseline, e.g. `13.23-5.el9_8`; RHEL10/OL10, which doesn't modularize postgresql at all, e.g. `16.14-1.0.1.el10_2`) still had no lower bound. `inferBareVersionStart()` (`src/worker/advisory-helpers.ts`) now covers `postgresql` too, cutting the same query to 34 results.*

*One refinement was needed beyond a single leading digit: PostgreSQL used a two-component major before version 10 (`9.0`–`9.6`, each mutually incompatible), so `9.2.24-...` and `9.6.20-...` initially collapsed onto the same `9.0` floor — CVE-2019-10130 (its own RHSA titled "postgresql:9.6 security update") wrongly matched the `9.2.10` query as a result. `inferBareVersionStart()` now floors `9.x` rows at the full `9.{minor}`. After both fixes, the same query returns 29 results, all genuinely within the `9.2.x` line; a sanity check at `9.6.19` still correctly matches CVE-2019-10130 (fixed at `9.6.20`), confirming no same-line recall was lost.*

*`httpd` needed the two-component treatment unconditionally, with no single-digit-safe range at all: Apache has never used a plain integer major across the versions RHEL/Oracle Linux track, only `2.2` (RHEL5/6, EOL upstream since 2018) and `2.4` (RHEL7+), both bare on Oracle Linux (no Module criterion either way). `package=httpd&version=2.2.3&ecosystem=oracle-linux` matched 154 CVEs before the fix, 104 of them (68%) fixed only in the unrelated `2.4.x` line; `inferBareVersionStart()` now floors at the full `2.2`/`2.4`, and the same query returns 57, all genuinely `2.2.x`. A sanity check at `2.4.36` still matches CVE-2020-11984 (fixed at `2.4.37`). No dedicated `validate-httpd`-for-RHEL sweep exists yet (unrelated to `validate:apache`, which checks httpd.apache.org's own advisories, not this RHEL/Oracle Linux OVAL path) — both this and the PostgreSQL numbers above are live-query spot checks, not swept the same rigorous way as `validate-nodejs.ts`.*

*`mysql`/`mariadb` turned out not to be a bare-row problem at all, but a gap in the root-cause fix itself: their live OVAL feeds use dotted Module stream labels (`"Module mysql:8.4 is enabled"`, `"Module mariadb:10.11 is enabled"`), which `extractModuleMajor()`'s original digit-only regex silently failed to parse — those rows fell through to the generic `.module+` backfill's single-digit extraction and collapsed mysql's `8.0`/`8.4` and mariadb's `10.3`/`10.5`/`10.11`/`11.8` lines onto the same floor. Fixed by having `extractModuleMajor()` capture the stream label verbatim (any non-whitespace token, not just digits) instead of parsing it as an integer. Confirmed live: `package=mysql&version=8.0.30&ecosystem=oracle-linux` and `package=mariadb&version=10.3.30&ecosystem=oracle-linux` each now return only same-line matches (362 and 50 results respectively, 0 from another line), and `mysql@8.4.0` still matches its own line. Each product also has an ancient, genuinely bare pre-DNF line needing the same two-component `inferBareVersionStart()` fallback as postgresql/httpd — mysql's RHEL5/6-era `5.0`/`5.1` and mariadb's RHEL7-era `5.5` — confirmed via `package=mysql&version=5.1.60&ecosystem=oracle-linux` (70 results, all `5.1.x`). No dedicated sweep for either; same live-query-only caveat as above.*

*`php` uses the same dotted Module stream label (`"Module php:8.1 is enabled"`), already covered for free by the `extractModuleMajor()` fix above, plus an ancient bare `5.1`/`5.3` line (RHEL5/6, predating DNF modularity) confirmed via `package=php&version=5.1.6&ecosystem=oracle-linux`: 180 matches before the fix, 134 of them (74%) fixed only in the unrelated `5.3.x` line, down to 59 (0 cross-line) after. `mysql`/`mariadb`/`php` all ship many same-source-RPM subpackages (`mysql-server`, `mariadb-bench`, `php-cli`, ...) sharing the exact same version-release string as their base package — `inferBareVersionStart()` now covers those too, confirmed via `package=php-cli&version=5.3.3&ecosystem=oracle-linux` (76 results, 0 cross-line) and `package=mysql-server&version=5.1.60&ecosystem=oracle-linux` (70 results, 0 cross-line). A handful of subpackages carry their own independent version instead (`mysql-selinux`'s SELinux policy version, `mariadb-connector-c`'s client-library version, PHP's `php-pecl-*`/`php-pear`/`php-libguestfs`) and are deliberately excluded — see `inferBareVersionStart()`'s doc comment for the full verified membership list. RHEL6/7-era Software Collections packages (`php54-php-cli`, `mysql55-mysql-server`, ...) need no fix at all: the version is baked into the product name itself, so they're already isolated from this collision by construction.*

## Catalog entries vs the vendor's own CVE records

When a vendor is its own CNA, the CVE record it published says, per CVE, which versions are affected and where each branch is fixed. `validate:catalog-cna` takes that as the reference for a catalog entry: it derives boundary versions from every affected range (each range's start, the version just below it, the fix, and the version just below the fix), searches by the entry's **name** at each, and compares the CVEs that come back with the ones the vendor's record says are affected there. Only the CVEs that CNA published for the product are judged; any other result is unknown, neither a hit nor a false positive. Its version comparison is written apart from the search's own `normalizeVersion`, so it can disagree.

```bash
pnpm validate:catalog-cna f5-big-ip --cna f5
pnpm validate:catalog-cna juniper-junos-os --cna juniper   # Junos releases (23.4R2-S5) are read as such
```

It needs the API running. The API rate-limits per client (`RATE_LIMIT_MAX`, 1,200 a minute); the script waits out a 429, but a sweep of a large entry is faster with `RATE_LIMIT_MAX=0` on a local API.

Two sibling checks need no API: `pnpm validate:catalog-kev` (does each entry reach the CISA KEV CVEs of its product: 148 of 150) and `pnpm validate:catalog-unbounded` (CVEs reached only through NVD rows with no version bound; at most 10.7% of an entry, Kubernetes, and mostly under 5%).

| Entry | CVEs | Versions tested | Precision | Recall |
|---|---:|---:|---:|---:|
| Elasticsearch | 48 | 73 | 100.00% | 100.00% |
| Eclipse Jetty | 12 | 48 | 100.00% | 100.00% |
| JFrog Artifactory | 43 | 58 | 100.00% | 100.00% |
| Docker Desktop / Engine | 16 / 3 | 21 / 6 | 100.00% | 100.00% |
| Ubiquiti UniFi OS Server | 7 | 2 | 100.00% | 100.00% |
| GitLab | 342 | 316 | 99.93% | 100.00% |
| JetBrains TeamCity | 65 | 22 | 99.86% | 100.00% |
| Sonatype Nexus Repository | 32 | 33 | 99.84% | 100.00% |
| F5 BIG-IP | 109 | 44 | 99.70% | 100.00% |
| Dell PowerProtect Data Domain | 29 | 34 | 99.41% | 100.00% |
| HashiCorp Vault | 26 | 45 | 99.16% | 100.00% |
| ISC BIND | 40 | 79 | 99.12% | 100.00% |
| OpenVPN | 25 | 30 | 99.05% | 100.00% |
| Juniper Junos OS | 111 | 116 | 98.95% | 100.00% |
| Elastic Kibana | 129 | 112 | 98.22% | 100.00% |
| Mattermost Server | 256 | 241 | 97.68% | 100.00% |
| WatchGuard Fireware | 72 | 57 | 96.93% | 100.00% |
| Apache Traffic Server | 44 | 21 | 96.53% | 100.00% |
| Arista EOS | 54 | 74 | 96.45% | 99.86% |
| Dell PowerScale OneFS | 22 | 35 | 94.59% | 100.00% |
| Checkmk | 47 | 62 | 92.59% | 100.00% |
| MongoDB Server | 134 | 113 | 91.85% | 100.00% |
| Grafana | 48 | 130 | 87.21% | 100.00% |
| Progress Kemp LoadMaster | 6 | 17 | 65.22% | 98.36% |

*Measured 2026-10-12. Not measurable: IBM WebSphere (IBM's CNA writes ranges such as `7.0.2 Interim Fix 035` that cannot be ordered, so most of its ranges are unreadable) and Node.js (its CNA names whole lines, `4.x`).*

**What the numbers mean.** They are agreement with the vendor's record, not truth: the vendor's record can be incomplete or wrong (MongoDB's CVE-2026-18692 lists one branch where NVD lists four) and NVD can be wrong where it differs (Grafana's NVD ranges start at the fixed version). Search returns the union of NVD and the CNA, so where NVD is broader than the vendor, its extra versions show up as false positives; that is most of the precision below 99%. Whether the vendor's record should win is an open design question.

**What the sweeps found and fixed.**

- F5 writes an unfixed branch `version: 16.1.0, lessThan: *` and Juniper writes a whole train `lessThan: 22.2*` or a list of fixed releases `23.4R1-S2, 23.4R2`; the CNA import dropped all three. Fixed in #100 and #101: recall F5 93.57% to 100%, Junos 97.55% to 100%.
- A label joined by an underscore (`2.7_alpha1`, `2.1_rc10`) was read as 2.71 and 2.110, so OpenVPN's ranges starting there ended before they began and matched nothing. Fixed in #103: OpenVPN recall 63.94% to 100%.
- A hyphen-joined update or interim fix (`7.4.13-u92`, `24.0.0-IF006`) was read as a pre-release, one below its release, so Liferay's ranges `7.4.13` to `7.4.13-u92` ended before they began. Fixed in #105: inverted CNA ranges, which match nothing, went from 417 to 279.

**Still open.** 279 CNA rows still have a start above their end and so match nothing. About 220 are errors in the CNA's own data (Microsoft 172, with starts such as `19.0.0` for Office 2019 beside a build-number end; IBM 19; Liferay 14; Spotfire, OpenAI, Hiawatha, Payara, Citrix), which no reading of the version string repairs. Brocade's 20 (`10.0.0a1`) use a trailing letter for a patch, which depends on the vendor. About 25 are a branch's first release against a pre-release of it (Go `1.27.0-0` to `1.27.0-rc.3`, Checkmk `2.4.0` to `2.4.0b2`, Unity, VyOS). Cisco is not covered (its advisory source needs credentials).

## AlmaLinux / Rocky Linux agreement with borrowed Red Hat data

Neither AlmaLinux nor Rocky Linux publishes an unfixed/deferred/will-not-fix status of its own (confirmed 2026-11-26 against `errata.almalinux.org` and `errata.rockylinux.org`: both list only published, fixed errata). Both are binary rebuilds of the matching RHEL major, so an ordinary (non-modular) package also searches Red Hat's own OVAL/VEX rows for that major as a best-effort proxy — a judgement Red Hat made, not one either distro published itself.

There is no independent ground truth for the unfixed population either distro doesn't publish — that is the entire gap this fills. `validate:almalinux-redhat` instead measures agreement on the population where AlmaLinux/Rocky *do* publish a verdict (their own OSV "fixed" rows): for the exact version each distro's own data says is fixed, does Red Hat's borrowed data also judge that version not vulnerable? Disagreement here means the borrowed data would wrongly keep an already-fixed package flagged — the safer direction of error, but still measured.

```bash
pnpm validate:almalinux-redhat             # both distros, every major
pnpm validate:almalinux-redhat almalinux   # one distro only
```

| Distro | Major | Non-module coverage | Non-module agreement | Module coverage | Module agreement |
|---|---|---:|---:|---:|---:|
| AlmaLinux | 8 | 92% | 99% | 69% | 94% |
| AlmaLinux | 9 | 97% | 92% | 87% | 91% |
| AlmaLinux | 10 | 97% | 88% | n/a (RHEL 10 has no modules) | n/a |
| Rocky Linux | 8 | 66% | 99% | 52% | 87% |
| Rocky Linux | 9 | 68% | 97% | 39% | 91% |
| Rocky Linux | 10 | 68% | 94% | n/a | n/a |

*Measured 2026-12-29, after two changes in #253, so the figures are not directly comparable with the earlier ones:*

1. *An AlmaLinux or Rocky advisory often fixes several CVEs. Only one of them was stored as the advisory's CVE, and only that one was compared; now every CVE the advisory lists is.*
2. *The module stream of an installed build is read from its version where that is reliable (`inferModuleStream()`): every build of `php:8.1` is 8.1.x. A Red Hat fix is then compared when it is of the same stream, from the same point release or a later one. It is taken as reliable for a package only when it holds for every fix whose advisory names a stream. Checked by leaving each advisory out in turn, the answer was wrong for 2 of 6,815 fixes. For the other packages (podman, most perl modules) the stream stays unknown.*

*Measured on 2026-12-07, after the module-build fix (#200): AlmaLinux 8 agreed on modules at 92%, AlmaLinux 9 at 88%, Rocky 8 at 89% and Rocky 9 at 87%. On the same database, the search code before it agreed on modules at 87% (AlmaLinux 8), 79% (AlmaLinux 9), 87% (Rocky 8) and 87% (Rocky 9): a module stream's fix had kept flagging the same package built outside the module. First measured 2026-11-26.* Modular packages (php, nodejs, ... — RHEL 8/9 AppStream only, dropped in RHEL 10) need dedicated matching (`matchesBorrowedModuleBuild()` in `search-helpers.ts`): AlmaLinux and Rocky each assign their own independent module build+hash counter after the stream tag (`module_el9.2.0+24+9207bbc0` vs Red Hat's own `module+el9.2.0+17911+b059dfc2`), not numerically comparable across vendors, and Red Hat republishes several parallel module streams (nodejs:14/16/18, ...) under the same package name in one point release. Where the stream is known from the version (item 2 above), only a row of that stream is a candidate; otherwise, only a row sharing the query's own stream tag is. Module coverage runs lower than non-module: AlmaLinux/Rocky sometimes ship a fix that no Red Hat row of the same stream or stream tag matches yet (same phenomenon as the point-release gap below, per module stream instead of per package) — that case returns no row at all rather than a wrong one, costing coverage, not a false "still unfixed".

Finding this also surfaced a latent bug in `matchesRpmVersionRange()` itself, affecting native Red Hat/Oracle Linux matching too, not just this borrowed path: its `versionStart` floor (a bare, epoch-less module-stream label such as `"16.0"`) was compared directly against an epoch-bearing installed version, letting the epoch alone decide the comparison before the stream digits were ever read — an installed `nodejs:16` build (epoch 1) numerically "passed" the unrelated `nodejs:18` stream's floor (epoch 0) on the epoch difference alone. Fixed by stripping the query's own epoch before this one comparison (`stripRpmEpoch()` in `rpm-version.ts`).

Rocky Linux's lower coverage reflects its own OSV feed recording fewer fixed CVEs than AlmaLinux's, not a problem in the borrowed Red Hat data. A point-release gap remains open for non-modular packages too (RHEL 10's AlmaLinux/Rocky disagreements above are entirely this: AlmaLinux ships a fix in its own continuous stream, Red Hat's row is from the next point release's own rebuild).

## Known limitations

### Cross-source version-namespace collisions (package=openssl etc.)

Some product names are tracked by multiple independent sources under different version schemes — e.g. `openssl`/`nginx` are packaged separately by RHEL/Oracle Linux (RPM Epoch:Version-Release) in addition to the upstream project's own semver-like releases. Querying `package=X&version=Y` returns matches from *every* source tracking that product name, so a raw comparison against just one source's official advisories can show inflated false positives from another source's numerically-colliding, unrelated version range — this is not a bug in either source's fetcher.

For products with a dedicated `AdvisoryFetcher` (nginx, Tomcat, Apache HTTP Server), the [boundary-value sweep](#boundary-value-sweep-nginx--tomcat--apache) scripts filter results to that fetcher's own `sources` entry to measure the fetcher in isolation, which is why they show 100% Precision despite this endpoint-wide characteristic.

OpenSSL has no dedicated fetcher (NVD/OSV coverage only), so there's no single source to filter to, and a further limitation compounds it: NVD's CPE version-range representation cannot express "affects branches A, C, D but not the already-EOL'd branch B" — it can only express a single contiguous range — so a recent CVE affecting several actively-maintained branches simultaneously ends up numerically covering an old, already-retired branch's version numbers too. Because of this, `validate:openssl` intentionally has no automatic sweep mode; use the single-version check and expect some Precision noise from this endpoint-wide, upstream-data characteristic rather than a defect in this product's own advisory ingestion.

PostgreSQL also has no dedicated fetcher and shares this same NVD-side limitation in principle, but its FPs in practice turned out to have a different, more specific root cause — see [RHEL/Oracle Linux module-stream false positives](docs/known-issues.md#rhel--oracle-linux-module-streams) above.

### RHEL/Oracle Linux OVAL feeds get revised after the fact

Red Hat and Oracle occasionally revise an already-published advisory's affected-package list (e.g. adding or dropping a sub-package) without a corresponding CVE or errata number change. The [boundary-value sweep](#boundary-value-sweep-rhel--oracle-linux) fetches ground truth live at report time, while the DB reflects whatever the daily scheduled import last saw — so a handful of mismatches between the two are expected and self-correct on the next import, not a search or fetcher defect. Confirmed by re-fetching the live feed for several of the mismatching CVEs and finding the affected-package list had genuinely changed from what's in the DB.

### Oracle Linux has no confirmed-unfixed CVE ingestion (unlike Red Hat)

Oracle Linux's OVAL feed has the identical structural gap as Red Hat's (it only ever publishes definitions for CVEs with a released fix — see [Red Hat CSAF VEX](docs/data-sources.md#red-hat)), but this project doesn't ingest a fix for it. Oracle does publish a CSAF VEX tree in the same schema at `linux.oracle.com/csaf/beta/vex/`, confirmed live, but unlike Red Hat's there is no bulk archive — only a per-CVE JSON file browsable one year-directory at a time (roughly 2,000–6,600 files/year sampled, back to 1999, no `changes.csv`-style incremental path), and its product IDs (`P-1309V-10:dovecot`) use a different, undocumented scheme with no `relationships` array to resolve them from. Checked whether other tools solve this: they don't — [Trivy's own coverage docs](https://trivy.dev/docs/latest/coverage/os/oracle/) list unfixed-vulnerability support as unsupported for Oracle Linux, and Grype's data source ([vunnel](https://github.com/anchore/vunnel/tree/main/src/vunnel/providers/oracle)) is confirmed OVAL-only for it (no CSAF/VEX client in its fetcher source, unlike its RHEL provider).

### Debian issues without a CVE number (`TEMP-*`) are not tracked

Debian's own Security Tracker assigns temporary `TEMP-000000-XXXXXX` / `TEMP-<bug>-XXXXXX` names to issues that haven't been assigned a CVE yet, and explicitly documents these as unstable — they can change when the tracker's database is updated, so [Debian itself recommends against using them in external references](https://security-tracker.debian.org/tracker/data/fake-names). Since Debian/Ubuntu coverage here comes via OSV (which imports Debian Security Tracker data keyed to CVE entries), issues that only have a `TEMP-*` name and no CVE are not searchable. This is a deliberate scope boundary rather than a fetcher defect — resolving it would mean ingesting Debian's tracker data directly instead of through OSV.
