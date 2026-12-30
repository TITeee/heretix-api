# Data sources

Each source has an import job that the [scheduler](operations.md#scheduler) runs, and most also have a `pnpm import:*` command for manual runs.

`pnpm import:*` runs the compiled `dist/` output, so run `pnpm build` first. Without a build, use `pnpm exec tsx src/scripts/<script>.ts ...` instead.

- [Choosing what to import](#choosing-what-to-import)
- [Data licenses](#data-licenses)
- [NVD](#nvd)
- [OSV](#osv)
- [CISA KEV](#cisa-kev) · [EPSS](#epss) · [CVE Records (CNA) and CISA Vulnrichment](#cve-records-cna-and-cisa-vulnrichment)
- Linux distributions: [Red Hat](#red-hat) · [Oracle Linux](#oracle-linux) · [Debian security tracker](#debian-security-tracker)
- Vendor advisories ([common behavior](architecture.md#vendor-advisories)): [Fortinet](#fortinet) · [Palo Alto Networks](#palo-alto-networks) · [Cisco](#cisco) · [Sophos](#sophos) · [SonicWall](#sonicwall) · [Broadcom / VMware](#broadcom--vmware) · [Oracle Critical Patch Update](#oracle-critical-patch-update) · [Splunk](#splunk) · [Apache HTTP Server](#apache-http-server) · [Apache Tomcat](#apache-tomcat) · [nginx](#nginx) · [Zabbix](#zabbix) · [Check Point](#check-point) · [Ivanti](#ivanti) · [NetScaler](#netscaler) · [Microsoft (Windows Server)](#microsoft-windows-server)
- WordPress core, plugins and themes: [Wordfence](#wordfence-wordpress)

## Choosing what to import

Import only what you scan. Each source adds import time, disk space and requests to its upstream.

| You scan | Import |
|---|---|
| Anything | NVD, CISA KEV and EPSS. They are the baseline, and the only jobs enabled by default |
| Application dependencies | The OSV ecosystem of each language you use ([names](#which-name-to-import)); malicious packages (`MAL-*`) arrive with them |
| Debian, Ubuntu, Alpine, AlmaLinux or Rocky Linux hosts and images | The OSV ecosystem of each distro you run (`Debian`, `Ubuntu`, `Alpine`, ...; all releases at once). For Debian, also `debian-tracker` for fix status |
| RHEL hosts and images | Red Hat OVAL for each major you run (`advisory-redhat-rhel9`, `-rhel8`) and Red Hat VEX (`advisory-redhat-vex`; the only source for RHEL 10) |
| Oracle Linux | `advisory-oracle-linux` |
| Network appliances and commercial products | The vendor advisory jobs of the products you run (Fortinet, Palo Alto Networks, Cisco, ...) |
| WordPress sites (core, plugins and themes) | `advisory-wordfence`, with a Wordfence API key of your own ([Wordfence](#wordfence-wordpress)) |
| Products with no dedicated source | CVE Records (`cna`), which carry the affected products declared by each CVE's issuer |

Measured import times: the full NVD mirror takes several hours, and Red Hat VEX about 15 minutes (the archive and the changes since it). Other sources depend on their size and upstream response times; the dashboard shows each run's duration.

## Data licenses

heretix-api is Apache 2.0 licensed ([LICENSE](../LICENSE)), but that covers the code only. The data your instance imports stays under the terms of whoever publishes it, and it does not ship with heretix-api: your instance fetches it from the sources below. If you pass records on (an API open to others, a published report, a mirror), follow each source's terms, which can include credit, a link to the license, a note of changes, and in some cases share-alike or non-commercial limits.

The OSV site lists the license of each OSV source on its [data page](https://google.github.io/osv.dev/data/), as of 2026-11-28 and as listed there:

| License | OSV sources |
|---|---|
| CC0 1.0 | Rust Advisory Database, Global Security Database, Haskell Security Advisories, opam (OCaml) |
| CC-BY 4.0 (credit, license link and a note of changes) | GitHub Advisory Database, PyPI Advisory Database, Go Vulnerability Database, OSS-Fuzz, Python Software Foundation Database, Erlang Ecosystem Foundation CNA, Android, Julia Security Advisories, Red Hat Security Data, Red Hat Lightwell |
| CC-BY-SA 4.0 (as CC-BY, and an adaptation is shared under the same license) | Ubuntu, Alpine SecDB (converted by OSV) |
| Apache 2.0 | RConsortium Advisory Database, OpenSSF Malicious Packages, Bitnami Vulnerability Database, CleanStart, Docker Hardened Images, V8 / Chromium |
| MIT | Drupal Advisory Database, AlmaLinux, Azure Linux, BellSoft, Curl |
| BSD | Rocky Linux |
| **CC-BY-NC-ND 4.0, or the "Chainguard License for Commercial Scanners"** | Chainguard / Wolfi. Non-commercial and no derivatives, so heretix-api does not import them (the `Chainguard` and `Wolfi` ecosystems are refused) |
| Not stated on the page | Debian Security Advisories and NVD CVEs for open source software (both converted by OSV) |

OSV does not state a license for its own records, and its [data licensing page](https://google.github.io/osv.dev/data/new) requires only that a source's license lets OSV ingest, modify and redistribute its records. Check the license files of the sources you import: the page lists the license names, not their terms, and it can change.

**Wordfence** (WordPress): [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) is free, also for commercial use, under its [Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/), which you accept with the API key of your own that the feed needs. They allow reproducing, adapting, displaying and distributing the records, provided that a copy keeps Defiant's copyright notice and license, a link to the record, and the license of any licensor the record names (MITRE's CVE terms for a record with a CVE). Each record carries those notices in its `copyrights` field. heretix-api keeps the whole record (`rawData`) and the record's link (`url`), and returns both with the CVE's detail, so a consumer that shows a Wordfence finding can show them. The key itself must not be shared, so do not put yours in an image, a demo or a repository.

Credit for what heretix-api serves: OSV records come from [OSV](https://osv.dev) and the sources above, with fields added by heretix-api (matching results, severity scores computed from a vector, fix status from the Debian and Ubuntu trackers). The other sources (NVD, CISA KEV, EPSS, CVE Records, Red Hat, Oracle, Microsoft and the vendor advisories) follow the terms of their publishers, which this page does not summarize.

## NVD

Fetcher: [src/worker/nvd-fetcher.ts](../src/worker/nvd-fetcher.ts). Source: NVD REST API v2.0.

```bash
pnpm import:nvd full                         # Full mirror (~400k CVEs); starts a new job
pnpm import:nvd full <job-id>                # Resume a failed job from its checkpoint
pnpm import:nvd update                       # Changes since the last run
pnpm import:nvd cve CVE-2021-44228           # Single CVE
pnpm import:nvd range 2024-01-01 2024-03-31  # Date range (auto-chunked at NVD's 120-day limit)
```

- The full mirror takes **several hours** (about 6 hours in one measured run). Most of that is downloading pages and writing rows, not the rate limit. `NVD_API_KEY` (50 instead of 10 requests/min) still helps; get a free key at [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key).
- **Dashboard**: until NVD is loaded, the NVD row's button says **Load** and does the full mirror. If it fails, the next **Load** carries on from where it stopped. The scheduled job skips NVD until it is loaded. Once loaded, **Full reload** reads the whole mirror again over what is stored.
- **Command line**: a full import is not resumed automatically. If a page still fails after retries, the job is marked `failed`, the command exits non-zero, and the error message ends with the resume command (`pnpm import:nvd full <job-id>`). A failed job is never used as the starting point of `update`.
- The scheduled job runs `update` every 2 hours.

### CPE mapping

NVD describes affected products as CPE 2.3. The `<product>` field of `cpe:2.3:a:` (application) and `cpe:2.3:o:` (OS) entries becomes the package name, and the ecosystem is inferred from `<vendor>` (`python`/`pypi` → `PyPI`, `nodejs`/`npm` → `npm`, `golang` → `Go`, `rubygems` → `RubyGems`, `redhat`/`almalinux` → `AlmaLinux`). Hardware CPEs (`cpe:2.3:h:`) are skipped. A version written into the CPE itself (`...:product:3.0:*...`) is stored as an exact version.

Old-style CPEs put version detail in the `<update>` field. Two patterns are recovered: `update21` → `1.5.0_21`, and `rc3` → `4.19.0-rc3`. Others are not; see [known-issues.md](known-issues.md#nvd-cpe-update-qualifiers).

### Product name aliases

NVD sometimes uses several CPE product names for one product, e.g. after an acquisition. [src/config/product-aliases.ts](../src/config/product-aliases.ts) maps a search term to all of them:

| Search term | CPE product names searched |
|---|---|
| `nginx` | `nginx`, `nginx_open_source`, `nginx_open_source_subscription` |
| `java` / `jre` / `jdk` | `jre`, `jdk` (`openjdk` is kept separate) |
| `acrobat` / `acrobat_reader` | `acrobat`, `acrobat_dc`, `acrobat_reader`, `acrobat_reader_dc` |
| `httpd` / `http_server` | `httpd`, `http_server` |
| `macos` / `mac_os_x` | `macos`, `mac_os_x` |
| `curl` | `curl`, `libcurl` |
| `postgres` | `postgresql` |
| `k8s` | `kubernetes` |

The file has the full list. Add an alias only after confirming that the target names exist in `NVDAffectedPackage`.

### Product catalog

[src/config/product-catalog.ts](../src/config/product-catalog.ts) lists the products people register by hand (network devices, middleware, tools), each with the vendor and product the data files it under. A client such as heretix-management can offer it as a picker, so a user does not have to know that BIG-IP is `f5` and some ninety `big-ip_…` names in NVD, or that `automation` is both ivanti's and nintex's product.

An entry names its pairs exactly:

| Field | Meaning |
|---|---|
| `name` | Shown, and stored as the package name. Matched case-sensitively; unique; never a `PRODUCT_ALIASES` key |
| `nvd` | NVD CPE `vendor` with exact `products`, or `productPrefixes` (with `excludePrefixes`) for a family NVD splits into many names |
| `cna` | The CVE records' `vendors` (they spell one vendor several ways) and `products` |
| `aliases`, `versionHint` | Other names to find it by; a version as the vendor writes it |

A search whose `package` is an entry's exact name asks only NVD and the CVE records, for exactly those pairs (see [Searching by a catalog name](api.md#searching-by-a-catalog-name)). Any other name is searched as before. heretix-cli reports a runtime it finds outside any package manager (Node.js or Python built from source under `/usr/local`) by its entry's name with `ecosystem=product`, which searches the same way.

The catalog covers products NVD and the CVE records cover. A product with its own vendor-advisory fetcher is picked from the Advisory list, which searches those advisories only; the two are not merged so that where a result comes from stays visible.

After changing the catalog, run `pnpm build && pnpm validate:catalog`. It checks the catalog's structure and that every listed NVD product, product prefix and CNA vendor or product has rows in the database, and warns about NVD products of a listed vendor that look like a listed one but are not covered (plugins, components and sibling products usually; add one if it is the same product).

## OSV

Fetcher: [src/worker/osv-fetcher.ts](../src/worker/osv-fetcher.ts). Source: the OSV API and its per-ecosystem bulk exports.

### Which name to import

Pick by what you scan. Names are case-sensitive (`PyPI`, not `pypi`); a wrong name is answered with the right one.

| You scan | Name |
|---|---|
| Node.js | `npm` |
| Python | `PyPI` |
| Java, Kotlin | `Maven` |
| Go | `Go` |
| .NET | `NuGet` |
| Ruby | `RubyGems` |
| Rust | `crates.io` |
| PHP | `Packagist` |
| GitHub Actions | `GitHub Actions` |
| Debian | `Debian` (all releases) |
| Ubuntu | `Ubuntu` (all releases) |
| Alpine | `Alpine` (all releases) |
| AlmaLinux, Rocky Linux | `AlmaLinux`, `Rocky Linux` |

A release suffix is accepted and ignored: `Ubuntu:22.04:LTS` imports `Ubuntu`. The dashboard lists the rows above first, under *Recommended*; the rest work on a best-effort basis.

**Four OSV ecosystems are refused**, in the dashboard, the API and the command: `Red Hat` (RHEL is imported from Red Hat's own OVAL and VEX, see [Red Hat](#red-hat); the OSV records would duplicate and contradict them), `GIT` (its records name no package, only commit ranges, so nothing could match), and `Chainguard` and `Wolfi` (licensed non-commercial and no derivatives, see [Data licenses](#data-licenses)). They are `OSV_NOT_FOR_IMPORT` in [osv-bucket.ts](../src/jobs/osv-bucket.ts). Malicious packages (`MAL-*`) arrive with `npm`, `PyPI`, `RubyGems`, `NuGet`, `crates.io`, `Go`, `Maven` and `Packagist`.

All OSV ecosystems, as of 2026-11-06 ([live list](https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt)):
`AlmaLinux`, `Alpaquita`, `Alpine`, `Android`, `Azure Linux`, `BellSoft Hardened Containers`, `Bitnami`, `CRAN`, `Chainguard`, `CleanStart`, `Debian`, `Echo`, `GHC`, `GIT`, `GSD`, `GitHub Actions`, `Go`, `Hackage`, `Hex`, `Julia`, `Linux`, `Mageia`, `Maven`, `MinimOS`, `NuGet`, `OSS-Fuzz`, `Packagist`, `Pub`, `PyPI`, `Red Hat`, `Red Hat Lightwell`, `Rocky Linux`, `Root`, `RubyGems`, `SUSE`, `SwiftURL`, `TuxCare`, `UVI`, `Ubuntu`, `VSCode`, `Wolfi`, `crates.io`, `npm`, `opam`, `openEuler`, `openSUSE`.

`pnpm validate:osv-buckets` warns when OSV lists a name that is missing here.

### Supported OS releases

OSV publishes a separate ecosystem for every distro release, back to Debian 3.0, Alpine v3.2 and Ubuntu 14.04. Keeping all of them correct (matching rules, accuracy checks, upstream format changes) costs effort for releases that almost nobody still runs, so only some are **maintained**: covered by accuracy checks and fixes. The Linux list is defined in [src/config/support-policy.ts](../src/config/support-policy.ts), which also records when it was last reviewed; the Windows Server builds are there too.

| Distro | Maintained releases | Notes |
|---|---|---|
| Debian | 11, 12, 13, 14 | 11 is past regular EOL but still under Debian LTS |
| Ubuntu | 20.04, 22.04, 24.04, 26.04 LTS, including their Pro / FIPS / Realtime variants | 20.04 is kept for its ESM period. Interim releases (e.g. 25.10) are not maintained |
| Alpine | v3.21 to v3.24 | |
| AlmaLinux / Rocky Linux | 8, 9, 10 | |
| Red Hat Enterprise Linux | 8, 9, 10 | Imported from Red Hat, not OSV: OVAL plus VEX for 8/9, VEX only for 10 (Red Hat publishes no RHEL 10 OVAL) |
| Windows Server | 2016, 2019, 2022, 2025, each with the desktop experience and as Server Core | Imported from MSRC, not OSV, and searched by the full OS build (`10.0.20348.5622`), not by release. 2012 / 2012 R2 and older, and Windows 10 / 11, are not covered. See [Microsoft (Windows Server)](#microsoft-windows-server) |

Data for other releases is **not deleted**. It stays searchable on a best-effort basis, without accuracy checks or fixes, and the dashboard folds it away under *Outside support policy*. A daily OSV job for such a release is not stopped by the code; switch it off on the dashboard if you do not need it. Oracle Linux (imported from Oracle's OVAL feed) is best-effort as well. Language ecosystems (npm, PyPI, ...) are not affected.

The list is reviewed when it is about six months old, and when a distro ships or retires a release. Upstream end-of-life dates come from [endoflife.date](https://endoflife.date).

### Commands

```bash
pnpm import:osv ecosystem npm            # Full import of one ecosystem
pnpm import:osv update npm               # New and changed records
pnpm import:osv package npm lodash       # One package
pnpm import:osv id GHSA-67hx-6x53-jw92   # One record (OSV or CVE ID)
```

- **The OSV Ecosystems table has one row per job.** The releases of a distro are served from one bucket and imported by one job (`osv-Ubuntu` for `Ubuntu:22.04:LTS`, `Ubuntu:Pro:24.04:LTS`, ...), so they are one row with one set of buttons; "N releases" beside the name lists each release with its own count. Records is the job's own count of distinct vulnerabilities, not the sum of its releases (one vulnerability often affects several). A job is under *Outside support policy* when none of its releases is maintained.
- **Adding an ecosystem**: on the dashboard, under *OSV Ecosystems*, choose it and press *Add and load*. That switches its daily job (`osv-<name>`, 08:00 UTC) on and loads it in full. The command line does the same in two steps: `ecosystem` once, then switch the job on. The daily job reads the records that are not stored, or are newer in OSV than the stored copy; what an earlier run missed or failed on is picked up that way. Check completeness with `pnpm validate:osv-coverage [name ...]`.
- **Upgrading from a version that ran one job per release** (`osv-Debian:12`, `osv-Ubuntu:22.04:LTS`, ...): on the first start of the new version, a one-time migration (`pnpm migrate:osv-legacy-job-names`) switches the shared job on (`osv-Debian`, ...) for every old per-release job that was On, then removes the old settings and the old job rows, which would otherwise be listed as an ecosystem with no records next to the real one. Nothing imported is touched. The shared job's first load is still yours to start (*Load*): the per-release files OSV stopped writing in 2024 are not read any more.
- **Releases of a distro share one job** (`osv-Debian` covers `Debian:12`, `Debian:13`, ...), as do the vendors that publish one feed for several ecosystems (`osv-Echo` covers `Echo:PyPI`, `Echo:Maven`, ...). The list is `SHARED_BUCKET_ECOSYSTEMS` in [osv-bucket.ts](../src/jobs/osv-bucket.ts), which also explains why.
- **A job fails, rather than reporting an empty success, when its OSV file is missing (404) or no longer written to** (newest record over 14 days old for a distro, 90 for anything else). Check every file ahead of time with `pnpm validate:osv-buckets` (exits 1 on a problem).
- **Backfilling after a job read a stale or wrong file**: re-import from a date before the problem started (the import is idempotent):
  ```bash
  pnpm import:osv update Debian --since=2026-08-01
  ```
  Debian takes about 45 minutes for 60,000 records; Ubuntu about 3 records a second, so months take hours. Run it in the background.
- Only the distro releases in [Supported OS releases](#supported-os-releases) are maintained. Others are searchable on a best-effort basis.
- Severity: GHSA's `MODERATE` is stored as `MEDIUM`. A CVSS score is computed from OSV's vector when the record has none. Ubuntu priority and Debian urgency are kept per package as `distroPriority`.
- Alpine data only lists fixed vulnerabilities, so unfixed vulnerabilities on Alpine are not reported.
- **AlmaLinux and Rocky Linux's own data also only lists fixed vulnerabilities** (neither publishes an unfixed/deferred/will-not-fix status itself), but both are binary rebuilds of the matching RHEL major, so a package also searches Red Hat's own OVAL/VEX rows for that major as a best-effort proxy (`rpmAdvisoryVendor()` in [search-helpers.ts](../src/utils/search-helpers.ts); run `pnpm validate:almalinux-redhat` for the measured agreement, including modular packages). A result found only this way carries `source: "red-hat"` or `"advisory-redhat-vex"`, never an AlmaLinux/Rocky source, so a consumer can tell a borrowed judgement from the distro's own. A modular package (php, nodejs, ... — RHEL 8/9 AppStream only, dropped in RHEL 10) is matched by `matchesBorrowedModuleBuild()`, which normalizes out AlmaLinux/Rocky's own module build number (not comparable to Red Hat's) and only considers a Red Hat row of the query's module stream. The stream is read from the installed version where a package's versions and its streams correspond (`inferModuleStream()`: every php of `php:8.1` is 8.1.x), and AlmaLinux/Rocky fixes of other streams are left out too. Where they do not (podman, most perl modules), only a Red Hat row of the same point release is considered, and every stream's AlmaLinux/Rocky fix is. When both name a fix, the `fixedVersion` reported is the distro's own, the build its repositories offer. When only Red Hat does, a module build is reported without Red Hat's build number (`4:4.9.4-40.module+el8.10.0`), which AlmaLinux/Rocky builds never reach. An installed module build of the same version, release and module source as the one a distro advisory names counts as fixed, even when the two carry different point releases: an advisory lists every package of its module, rebuilt or not.
- **An AlmaLinux or Rocky Linux record is one advisory for many CVEs.** Each CVE it lists is reported as a finding of its own (`OSVVulnerability.cveIds`), with the advisory's id among its `aliases`.

## CISA KEV

```bash
pnpm import:kev full    # Fetch the catalog and sync the master table
pnpm import:kev stats   # KEV statistics from the DB
```

Sets `isKev` and the `kev*` fields on master rows. The catalog is fully replaced on each run, so entries CISA removes are removed here too. Every 4 hours, at :00 UTC.

## EPSS

```bash
pnpm import:epss full                  # Today's dataset
pnpm import:epss full 2024-03-01       # A specific date
pnpm import:epss cve CVE-2021-44228    # One CVE
```

FIRST.org EPSS (~320,000 CVEs). Sets `epssScore` / `epssPercentile`. Daily at 10:00 UTC.

## CVE Records (CNA) and CISA Vulnrichment

Fetcher: [src/worker/cna-fetcher.ts](../src/worker/cna-fetcher.ts), [src/worker/cna-importer.ts](../src/worker/cna-importer.ts). Source: [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) release bundles.

```bash
pnpm import:cna              # Delta if already bootstrapped, otherwise a full bootstrap
pnpm import:cna --bootstrap  # Force the full bundle (~600 MB)
```

- **CNA-declared affected products** (`containers.cna.affected`) go into their own `CnaVulnerability` / `CnaAffectedProduct` tables. They cover vendors that have no dedicated advisory fetcher. The bootstrap only imports recent years (`BOOTSTRAP_YEARS` in `src/scripts/import-cna.ts`); deltas apply to any year. Ranges that cannot be ordered are not stored: git commit hashes, free text, and NetScaler's branch-plus-build bounds (`14.1` up to `56.73`, which read as 14.1.0 up to 56.73.0 and flagged the fixed builds). A branch written `lessThan: *` with a real start (`16.1.0` to `*`: that release and every later one, no fix yet; F5 writes its end-of-life BIG-IP branches this way) is stored from its start and ends where the next branch of the same record and product begins, so it does not run on into a branch that has its fix. A whole line (`22.2` to `22.2*`, how Juniper writes a Junos train with no fix; `0.0.0` to `11.2.*`, Drupal's unsupported lines; `8.1.*` as a `lessThanOrEqual`, MongoDB) is stored up to the start of the next one (`22.3`, `11.3`, `8.2`). Neither end is a version the CNA says fixes the range, so a search does not show it as the fixed version (`noFix` on the row; `pnpm migrate:cna-no-fix-ends` marks the rows stored before, on start). A placeholder start (`0`, `*`) with a `*` end means every version and is still not stored. Juniper's list of fixed releases (`23.4` to `23.4R1-S2, 23.4R2`: each release line has its own fix) is stored as the releases below the fix of their own line, here `23.4` up to `23.4R1-S2`, since `23.4R2` is fixed outright. Palo Alto and Microsoft also write lists with commas, and mean something else by them, so theirs are still not stored. `pnpm migrate:cna-open-ended-ranges` rebuilds the rows of the records that have one (it runs by itself on start).
- **CISA Vulnrichment SSVC** (`containers.adp`, the CISA-ADP entry): exploitation (none/poc/active), automatable (yes/no) and technical impact (partial/total). Stored on the master row and returned by `GET /vulnerabilities/:id`. No final SSVC decision is computed, since that needs the consumer's own mission impact. SSVC is backfilled from every year in the bundle.
- **Dashboard**: until CVE Records are loaded the button says **Load** and downloads the full bundle; the delta (every 4 hours, at :30 UTC) is skipped until then. The full load takes about 9 minutes and uses under 500 MB of memory, but about 1.4 GB of temporary disk (the 650 MB download and the archive inside it, in the system's temp directory, removed afterwards). No API key or rate limit. The delta starts a day before its last run and goes back up to 30 days. After a longer pause it fails and asks for a **Full reload**. It does not read a record again unless it changed, so after an upgrade that reads more of the records (as happened for Zyxel's version ranges) press **Full reload** on the CVE Record row: it reads the whole bundle again over what is stored, deleting nothing first. `pnpm import:cna --bootstrap` does the same from the command line.

## Red Hat

| Data | Fetcher | Job | Covers |
|---|---|---|---|
| OVAL patch definitions | [redhat-fetcher.ts](../src/worker/redhat-fetcher.ts) | `advisory-redhat-rhel9` / `-rhel8` (13:15 / 13:30 UTC) | Fixed CVEs on RHEL 8 and 9 |
| CSAF VEX archive | [redhat-vex-fetcher.ts](../src/worker/redhat-vex-fetcher.ts) | `advisory-redhat-vex` (15:00 UTC) | Unfixed CVEs on RHEL 8, 9 and 10, plus fixed CVEs on RHEL 10 |

```bash
pnpm import:redhat          # OVAL, RHEL 9 and 8
pnpm import:redhat rhel9    # OVAL, RHEL 9 only
pnpm import:redhat-vex      # VEX archive and the changes since it (~15 minutes)
```

Search with `ecosystem=Red Hat:<major>` (`Red Hat:9`, `Red Hat:10`); versions are compared with `rpmvercmp`, epoch included.

**OVAL** only describes CVEs that have a released fix. Each `"<package> is earlier than <version>"` criterion becomes a row with that fixed version as its upper bound. Rows are keyed per major release (`red-hat-9`), so one release's fixes are never compared against another release's packages.

**DNF module streams** (e.g. `postgresql:15` and `postgresql:16` side by side) are handled by reading the OVAL `Module <name>:<stream> is enabled` criterion and using the stream as a lower bound. A fix for one stream then cannot match another stream's packages. A stream label that cannot be a version floor (e.g. `javapackages-tools:201801`) is ignored. For advisories with no module criterion, `nodejs`, `postgresql`, `httpd` and the `mysql`/`mariadb`/`php` families fall back to a per-product floor ([advisory-helpers.ts](../src/worker/advisory-helpers.ts)). Other products are not covered; see [known-issues.md](known-issues.md#rhel--oracle-linux-module-streams).

**VEX** fills in what OVAL cannot express:
- Packages that are `known_affected` or `under_investigation` with no fix become rows with `patchAvailable: false`, which match every version. Red Hat's reason for the missing fix is returned as `fixStatus`.
- VEX says "unfixed" per major release but "fixed" per release stream. An unfixed row is therefore bounded by the newest fix the same document records for that major, and also carries the newest fix of each minor-release stream (`el9_6`, `el9_8`, ...). A build with such a tag is judged against its own stream's fix alone, and is affected when that stream has none; a build with no tag uses the bound across streams.
- **RHEL 10 has no OVAL feed at all** (Red Hat's OVAL v2 tree stops at RHEL 9). For RHEL 10 only, every fixed package also gets a `patchAvailable: true` row bounded by its newest fixed build across release streams. Debug packages are skipped.
- A source RPM name (`sed.src`) is mapped to its installable name (`sed`).
- Only RHEL 8, 9 and 10 are read from the archive, which covers every Red Hat product back to RHEL 5.
- **The archive is rebuilt only every few days** (`archive_latest.txt` named the 2026-10-11 archive on 2026-10-17), so a CVE published or revised since is missing from it, and an unfixed one has no OVAL entry to cover for it. After the archive, the run reads `changes.csv`, Red Hat's list of every VEX file with the time it last changed, fetches the files changed since a day before the archive's date (a few thousand after a week, about 100 seconds with 8 requests at a time) and lays them over the archive's result: a CVE that still qualifies is added or replaced, and one that no longer does (it has been fixed everywhere) is dropped from the run, so the usual pruning removes it. If `changes.csv` cannot be read the run uses the archive alone, a file that cannot be fetched keeps its archive version and is counted as a fetch failure, and at most the newest 20,000 changes are applied.

## Oracle Linux

Fetcher: [src/worker/oracle-linux-fetcher.ts](../src/worker/oracle-linux-fetcher.ts). Source: Oracle's ELSA OVAL feed.

```bash
pnpm import:oracle-linux       # All releases
pnpm import:oracle-linux ol9   # One release
```

Parsed like Red Hat's OVAL, with the same epoch-preserving fixed versions and module-stream handling. Search with `ecosystem=Oracle Linux:<major>`. There is no unfixed-CVE data for Oracle Linux; see [known-issues.md](known-issues.md#oracle-linux-has-no-unfixed-cve-data). Daily at 11:45 UTC.

## Debian security tracker

Fetcher: [src/worker/debian-tracker-fetcher.ts](../src/worker/debian-tracker-fetcher.ts). Source: the tracker's JSON export (~80 MB). Job `debian-tracker`, daily at 07:15 UTC.

Matching stays on OSV's Debian data. The tracker only adds `fixStatus` to unfixed Debian matches: `no-dsa`, `postponed`, `ignored`, `end-of-life` and `undetermined`, with the tag and note in `fixStatusDetail`. Only unresolved entries are stored, and they are fully replaced on each run. Debian 11 is not in the export.

A separate weekly job (`debian-source-packages`, Sunday 07:00 UTC) maps Debian binary package names to source package names for matching.

## Ubuntu CVE Tracker

Fetcher: [src/worker/ubuntu-tracker-fetcher.ts](../src/worker/ubuntu-tracker-fetcher.ts). Source: Canonical's [ubuntu-cve-tracker](https://git.launchpad.net/ubuntu-cve-tracker) git repository, the data OSV's Ubuntu records are generated from. Job `ubuntu-tracker`, daily at 07:45 UTC.

OSV's Ubuntu records say only "introduced 0, no fix" for a package Ubuntu will fix, has not looked at, has put off or has decided not to fix. Matching stays on OSV; the tracker only adds `fixStatus` to unfixed Ubuntu matches: `needs-triage`, `needed`, `pending`, `deferred` and `ignored`, with the tag and the tracker's reason in `fixStatusDetail`. Releases 20.04, 22.04, 24.04 and 26.04 are labelled; a Pro (ESM) record is not, because the tracker keeps its status apart.

The repository is cloned with the `git` binary (shallow, about 220 MB over the network, a few minutes) into a temporary directory that is deleted afterwards, and replaced into one table each run. The tracker lists every CVE against hundreds of retired kernel flavours (`linux-azure-5.19`, ...) as "ignored (superseded by ...)" or "(end of kernel support)"; those 1.5 million entries are left out. The Docker image has `git`; run it elsewhere with `git` on the PATH, or point `UBUNTU_CVE_TRACKER_URL` at a mirror.

## Fortinet

[fortinet-fetcher.ts](../src/worker/fortinet-fetcher.ts) · `pnpm import:fortinet` · daily 11:00 UTC

Pages through the full PSIRT advisory listing and reads each advisory's CSAF 2.0 document. No authentication. Covers FortiOS, FortiProxy, FortiManager, FortiAnalyzer and more, with one row per version branch (7.6.x, 7.4.x, ...).

## Palo Alto Networks

[pan-fetcher.ts](../src/worker/pan-fetcher.ts) · `pnpm import:pan` · daily 11:15 UTC

RSS plus CSAF JSON. No authentication. Covers PAN-OS, Prisma Access, Cortex XDR and more.
- Every `vers:generic/` bound is read as a fix point and expanded into one range per branch and maintenance release. PAN fixes each maintenance release with its own hotfix. For CVE-2025-0126, PAN-OS 10.2 becomes `[10.2.0, 10.2.4-h25)`, `[10.2.5, 10.2.9-h13)` and `[10.2.10, 10.2.10-h6)`.
- Versions are compared with a PAN-specific ordering ([pan-version.ts](../src/utils/pan-version.ts)), in which `10.2.9-h1` is the hotfix *after* 10.2.9.
- `known_affected` entries such as `PAN-OS None` mean "not affected" and are skipped.

## Cisco

[cisco-fetcher.ts](../src/worker/cisco-fetcher.ts) · `pnpm import:cisco` (all) / `pnpm import:cisco latest` (latest 100) · daily 11:30 UTC

openVuln API with OAuth 2.0 (`CISCO_CLIENT_ID` / `CISCO_CLIENT_SECRET`) plus CSAF JSON. Covers IOS XE, NX-OS, ASA, FTD and more.

## Sophos

[sophos-fetcher.ts](../src/worker/sophos-fetcher.ts) · `pnpm import:sophos` · daily 12:00 UTC

Advisory IDs from the sitemap, enriched from RSS, with a headless browser for pages whose title has no CVE. Only CVE IDs and severity are available, with no version ranges; see [known-issues.md](known-issues.md#sophos-advisories-have-no-version-ranges).

## SonicWall

[sonicwall-fetcher.ts](../src/worker/sonicwall-fetcher.ts) · `pnpm import:sonicwall` · daily 12:15 UTC

The public JSON API behind SonicWall's PSIRT site (~200 advisories): CVE, severity, CVSS and product families, with versions taken best-effort from the product tables. Covers SonicOS Gen5–8 and SMA.

## Broadcom / VMware

[broadcom-fetcher.ts](../src/worker/broadcom-fetcher.ts) · `pnpm import:broadcom` · daily 13:00 UTC

The advisory list comes from the support portal's JSON API, and each detail page is rendered with Playwright to read its Response Matrix (affected/fixed versions, one row per product and CVE). VMware update levels are normalized (`8.0 U3d` → `8.0.3-4`), so `version=8.0+U3d` works. Covers vCenter, ESXi, NSX, Aria, Horizon and more. Older advisories use a different table format that is not parsed.

## Oracle Critical Patch Update

[oracle-cpu-fetcher.ts](../src/worker/oracle-cpu-fetcher.ts) · `pnpm import:oracle-cpu` (all) / `latest` · daily 12:30 UTC

Three kinds of Oracle advisory, each split into one advisory per CVE: the quarterly CPUs back to January 2020 (`cpuapr2026-CVE-...`), the monthly CSPUs (Critical Security Patch Update) between them (`cspunov2026-CVE-...`, 800 to 1,000 CVEs a month in 2026), and the out-of-cycle Security Alerts (`alert-cve-2026-114820-CVE-...`). They are listed from Oracle's RSS and from its map of CVEs to advisories (`public-vuln-to-advisory-mapping.html`), which names a new one before the RSS does; the CPU and CSPU of the last three months are also asked for by name. Either list may fail on its own (counted as a failed fetch); both failing fails the run. Each is read from its CSAF 2.0 (an alert's is named without `alert-`: `cve-2026-114820csaf.json`), and a CPU from 2020 to 2022 from its CVRF 1.1. One with neither (404: a month with no advisory, an alert from before Oracle published CSAF for alerts, such as Log4Shell's) is skipped without counting as a failure. The text is Oracle's first per-product description. Entries Oracle marks only `known_not_affected` are not imported. This covers Oracle software (MySQL, Java SE, WebLogic, ...), not Oracle Linux packages.

Products are stored under their CSAF product name without "Oracle " (`Database Server`, `MySQL Server`, `Java SE`). The part in brackets after it (`Database Server(Java VM)`) goes to the advisory's component when all of a CVE's products name the same one. Versions are compared in Oracle's own order ([oracle-version.ts](../src/utils/oracle-version.ts)), which keeps five numbers (`12.2.1.4.0`, `21.0.13.0.3`) and reads Java 8 as `8u511`, `8u511b33` or `1.8.0_511` alike. What an affected version says:

| Oracle writes | Stored as |
|---|---|
| `>=19.3\|<=19.32`, `19.3-19.32`, `12.2.3 - 12.2.10` | that range, both ends affected |
| `8.0.28 and prior`, `Prior to 21.4.3` | up to that version, from the start of its line (`8.0`, `21.4`) |
| A Java SE, GraalVM or JavaFX version (`21.0.13`) | its line up to it (`21` to `21.0.13`): Oracle names only the newest affected update |
| An APEX version (`24.1.22`) | its line up to it (`24.1` to `24.1.22`) |
| Any other version (`12.2.1.4.0`) | that release only; a search marks the match approximate, since patches leave the release's version as it was |
| What cannot be ordered (`19c`, `prior to XCP3120`) | the text, matched exactly |

Oracle publishes no fixed version, so there is none; the advisory's solution names the CPU, CSPU or Security Alert whose patches fix it.

## Splunk

[splunk-fetcher.ts](../src/worker/splunk-fetcher.ts) · `pnpm import:splunk` · daily 13:45 UTC

The full advisory archive table (300+ advisories): CVE, CVSS, per-branch affected/fixed versions, solution and mitigations. Each product branch is a separate row.

## Apache HTTP Server

[apache-fetcher.ts](../src/worker/apache-fetcher.ts) · `pnpm import:apache` · daily 14:00 UTC

The official 2.4 vulnerabilities page. "Affects" notations (`before X`, `through X`, `>=X, <=Y`, version lists) become ranges. 2.4.x only.

## Apache Tomcat

[tomcat-fetcher.ts](../src/worker/tomcat-fetcher.ts) · `pnpm import:tomcat` · daily 14:30 UTC

One security page per major branch. A CVE affecting several branches becomes one advisory with one row per branch. CVE IDs are read from advisory headings only.

## nginx

[nginx-fetcher.ts](../src/worker/nginx-fetcher.ts) · `pnpm import:nginx` · daily 14:45 UTC

The official security advisories page. Multi-range notation (`0.6.18-1.25.2, 1.21.0-1.25.1`) becomes one row per range.

## Zabbix

[zabbix-fetcher.ts](../src/worker/zabbix-fetcher.ts) · `pnpm import:zabbix` · daily 14:15 UTC

The search API behind zabbix.com's advisory page. Reads the CVE, Zabbix's own ZBV ID, severity, CVSS and affected/fixed versions. Ranges (`6.0.0-6.0.44`), exact versions and wildcards (`4.4.4-4.4.*`) are handled; free-text entries are skipped.

## Check Point

[checkpoint-fetcher.ts](../src/worker/checkpoint-fetcher.ts) · `pnpm import:checkpoint` · daily 16:00 UTC

The JSON API used by Check Point's advisory page, plus each sk article for its solution and mitigation. The feed's `url` is empty for its older advisories; the article is then read from its sk id (`https://support.checkpoint.com/results/sk/<skId>`), once per article for all the CVEs it covers. An article is asked for again only when the feed's `updated` of its advisory has moved or it was read more than 14 days ago; the words and takes read are kept (`rawData.articleCache` and the advisory's columns) and used meanwhile. The articles are asked for 0.5 s apart, and after three refusals in a row (403, 429) the run stops asking and keeps the last run's; a failed or refused article never blanks a solution or a fixed take already stored. An article that is gone (404) is counted, not a failure. Each product row pairs a release line (`R81.20`) with a range of Jumbo Hotfix takes. An sk article covering several CVEs becomes one advisory per CVE (`<skId>/<cveId>`).

| `affected` | Stored as |
|---|---|
| `Prior to JHF Take N`, `Below take N` | Fixed in take N (`fixedVersion`) |
| `Take N or below`, `or lower`, `and below` | Affected up to take N; no fixed take in the feed (the article may give one, below) |
| `All`, `Details in SK` | The whole release line is affected; no fixed take in the feed (the article may give one, below) |
| `None`, "Not Check Point's product CVE" | Not affected: no row |

**The fixed take from the article.** For a row the feed gives no fixed take (`All`, `Details in SK`, `or below`), the article's solution is read for the Jumbo Hotfix takes that include the fix, in the four wordings found across the 80 articles of the feed ("Jumbo Hotfix Accumulator for R82.10 starting from Take 40", "R81.20 Jumbo Hotfix Accumulator Take 170", "Integrated in R81.20 ... Take 92", "R81.20 Jumbo Hotfix Take N"). The take is used only when the article names exactly one for the row's plain release line (not a dotted line such as `R81.10.X`, Spark's firmware), and when it does not contradict the feed (a `Take N or below` row needs a fix above N). A bare number in the feed (`166`) is read only when the article names the same take. Checked against the 250 rows whose fixed take the feed states itself: no disagreement. Anything else is left as the feed has it.

On an end-of-support line (`R80.40 (EOS)`) with no fixed take, the row carries `fixStatus: out_of_support`, since Check Point does not fix those lines. Harmony Endpoint `E8x.x` builds, SmartConsole and Quantum Spark build numbers, hardware/cloud rows and bare-number ranges the article does not confirm are skipped rather than guessed.

**What a run did and left out** is counted by reason in the job's result (`metadata.report`) and the log: `advisoryNoProducts`, `advisoryNotAffected`, `advisoryOtherNumbering`, `advisoryUnreadable` for whole advisories; `rowNotAffected`, `rowOtherNumbering`, `rowUnreadable`, `rowArticleConflict` and `rowFixFromArticle` for rows; `articleFetched`, `articleReused`, `articleKept`, `articleFailed`, `articleBlocked` and `articleNotFound` for the articles. A feed wording that is not read (`rowUnreadable`) is also logged as a warning with the wording, digits as N, so a new one shows up there first.

## Ivanti

[ivanti-fetcher.ts](../src/worker/ivanti-fetcher.ts) · `pnpm import:ivanti` · daily 16:30 UTC

Ivanti publishes its advisories as knowledge articles on the Innovators Hub (hub.ivanti.com, a Salesforce community). The pages are rendered in the browser, so a headless browser renders each one. The sitemap lists the articles, and those whose name contains `Security-Advisory` are fetched. Each has a CVE table (score, vector) and an "Affected Versions" table with the affected and resolved versions per product. An article covering several CVEs becomes one advisory per CVE (`<article>/<cveId>`).

| Affected version | Stored as |
|---|---|
| `22.7R2.5 and prior`, `and below`, `and previous` | Affected up to that version |
| `22.7R2 through 22.7R2.4` | Affected range |
| `Prior to X`, `All versions before X`, `5.1 versions prior to 5.1.2` | Affected below X |
| `2025.2, 2025.3` | The listed releases, spanned up to the fix |

A resolved version is paired with the affected versions of its own release line (major.minor), so Sentry's `R10.8.1 and prior` / `R10.7.2 and prior` with `R10.8.2` / `R10.7.3` gives one range per line. Versions use Ivanti's own ordering (`22.7R2.5`, `R10.8.1`, 4-component `12.7.0.1`, Endpoint Manager `2024 SU4 SR1`), because the generic encoding drops the 4th component, which is where EPMM's fix boundary is.

Older advisories are not in this template and are kept as data in [ivanti-legacy-advisories.ts](../src/worker/ivanti-legacy-advisories.ts), each read once from its article: the Pulse Secure bulletins from 2019 on that name a version (SA44019 to SA45520, 14 of them), the January 2024 Connect Secure articles (CVE-2023-46805, CVE-2024-21887, CVE-2024-21888, CVE-2024-21893) and the Sentry article for CVE-2023-38035. Their versions sit in prose, in lists inside a sentence, or in tables of a different shape, and they no longer change. Bulletins from 2018 and earlier are left out (end-of-support products), as are those that name no version (products "Not Vulnerable" or "Vulnerable" with no release). A January 2024 patch is a rebuild of an R-train: `9.1R18.4` fixes train 9.1R18, and the first build of a train (`22.2R3`) fixes the line before it.

Rows for Ivanti's own cloud services are skipped, since no customer runs a version of them. Versions Ivanti's order cannot place (Endpoint Manager's monthly "November security update", Neurons "Sept 2026 Security Patch") are left out, so those advisories carry a CVE and severity but no version range.

## NetScaler

[citrix-fetcher.ts](../src/worker/citrix-fetcher.ts) · `pnpm import:citrix` · daily 16:45 UTC

The security bulletins of NetScaler ADC, Gateway and Console (formerly Citrix ADC and Gateway), read from the knowledge articles on support.citrix.com. The sitemap lists them; plain HTTP is enough, no browser. A bulletin becomes one advisory per CVE (`<CTX id>/<cveId>`), with the CVSS v4 score from its CVE table.

Which articles are read is decided in two steps, and the slug of the sitemap is asked for as little as possible. The slug is the article's title cut at about 40 characters, and Citrix words the title of one family in more than one way (`netscaler-adc-and-netscaler-gateway-secu...`, `netscaler-console-agent-and-sdx-svm-secu...`, and from October 2026 `citrix-netscaler-adc-and-citrix-netscale...`, cut before the word "security"), so a list of prefixes, or asking the slug for a security word, silently dropped the bulletins of October and November 2026. Every article whose slug names NetScaler (or starts with `citrix-adc-and-` / `citrix-gateway-and-`) is fetched, about 460 pages, one at a time with a 200 ms pause (about four minutes); the page decides: it is read only when its title says "Security Bulletin", and it yields advisories only when it holds a CVE and a "`<product>` before `<build>`" line. The how-to and FAQ pages the slug lets through are counted and left out. If no page at all is titled a bulletin, the job logs a warning that the site may have changed.

The bulletins of 2022 and later share a template, one line per product and release branch:

```
NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-73.32
NetScaler ADC 13.1-FIPS before 13.1-37.277
```

Each line becomes a range from the branch (`14.1`) to the first fixed build, for each product it names. A line under "affected by CVE-x :" applies to that CVE only (the NetScaler Console bulletin); the next sentence that names no CVE ("... are affected by the vulnerabilities:") ends that limit, and the lines after it are the whole bulletin's. A `CVE-x:` heading elsewhere in the page, such as the ones under "What Customers Should Do" that tell how to check an appliance's configuration for that CVE, is not a range, and does not limit the version lines far below it (it once left all but the last heading's CVE with no product). A branch the bulletin calls end of life and vulnerable (`12.1`) is affected with no fix (`fixStatus: out_of_support`). The FIPS / NDcPP builds run on their own numbering (`13.1-37.x` against `13.1-6x.x`), so they are a separate product, `NetScaler ADC FIPS and NDcPP`.

A NetScaler version is a branch and a build (`14.1-73.32`); it is ordered with its own order ([citrix-version.ts](../src/utils/citrix-version.ts)), because the generic encoding keeps only the 73 of 73.32, and a bound written as a branch plus a bare build (`14.1` up to `56.73`, how the CVE record gives it) reads as 14.1.0 up to 56.73.0 and flags every later build. The CVE-record (CNA) ranges of NetScaler are therefore not stored.

Other Citrix bulletins (Workspace app, StoreFront, XenServer, SD-WAN, Session Recording) word their versions differently and are not read.

## Wordfence (WordPress)

[wordfence-fetcher.ts](../src/worker/wordfence-fetcher.ts) · `pnpm import:wordfence` · daily 17:00 UTC · needs `WORDFENCE_API_KEY`

The [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) vulnerability data feed (v3, production): WordPress core, plugins and themes, about 45,000 records, 42,000 of them with a CVE. It is the only source heretix-api reads for WordPress software: NVD's CPEs rarely name a plugin, and the CVE records name one by its display name ("WPvivid — Backup, Migration & Staging"), not by the slug a site has it under.

- **API key.** Free, from a wordfence.com account (Account → Integrations); set it as `WORDFENCE_API_KEY`. The terms forbid sharing a key, so heretix-api ships none, and without one the job fails and says so. A refused key (401, 403) is reported as such and not retried.
- **Names.** heretix's own ecosystem `WordPress` (no OSV ecosystem or registered PURL type exists), with the package named after the kind of software and its wordpress.org slug, which is also its directory on a site: `core:wordpress`, `plugin:<slug>`, `theme:<slug>`. heretix-cli writes them as `pkg:wordpress/plugin/<slug>@<version>`. The rows are vendor-advisory rows under the vendor `wordpress`, and a search with `ecosystem=WordPress` reads those rows and nothing else.
- **Versions.** Each affected range is a row: `[*, 0.9.138)` has no start and ends before 0.9.138, `*-3.3` includes 3.3. A record that fixed several branches (WordPress core: 4.1.34, 4.2.31, ...) gives each range the lowest fix past its own end. A range open at both ends with no fix matches every version. A range with a bound heretix cannot order (`44.0 (17-08-2023)`, `5.8 beta 1`, `1.0f`: about 120 of 53,000) is left out rather than kept open at that end; the run logs how many.
- **Snapshot.** The whole feed is read on every run (about 180 MB of JSON, held in memory at once: the job is heavy), so a record Wordfence removes is pruned after three runs without it.
- Severity and CVSS are Wordfence's; when NVD rates the same CVE, NVD's rating is the master's, as for every vendor advisory.

## Microsoft (Windows Server)

[msrc-fetcher.ts](../src/worker/msrc-fetcher.ts) · **Load** on the dashboard, or `pnpm import:msrc` (history) · daily 18:30 UTC (recent revisions)

What was checked, against MSRC's documents and on real servers, is in [ACCURACY.md](../ACCURACY.md#boundary-value-sweep-microsoft). The known gaps are in [known-issues.md](known-issues.md#windows-server-what-a-build-number-cannot-tell).

Security updates for Windows Server 2016, 2019, 2022 and 2025, each as installed with the desktop experience and as a Server Core installation, which MSRC treats as separate products, for the .NET Framework on them, for Exchange Server, and for SQL Server. They are read from the CVRF API of the MSRC Security Update Guide (`api.msrc.microsoft.com/cvrf/v3.0`), which publishes one document per month listing every CVE released or revised in it.

Windows is serviced by monthly cumulative updates that raise only the last number of the OS build, the update build revision (UBR): Windows Server 2022 stays at build 20348 for its whole life, and `10.0.20348.5761` is the October 2026 update. For each CVE and product, the document gives the update (KB) that fixes it and the OS build that update brings. Each CVE becomes one advisory (`externalId` is the CVE ID), and each product it fixes an affected product whose range ends (exclusive) at that build. A Windows Server is therefore searched by its full OS build: one at `10.0.20348.5622` is affected by a fix that came with `10.0.20348.5761`, and one at `10.0.20348.5761` or later is not. The KB of each product goes in the advisory's `solution`, Microsoft's severity rating (`Important`, `Critical`, ...) in `distroPriority`.

- **.NET Framework.** The same documents list the .NET Framework on each release ("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025"). Its updates are cumulative too, but their fix build is the file version they bring, one per runtime: `2.0.50727.9192 AND 4.8.9366.0` is CLR 2.0 for 3.5, then 4.x. Each such product is stored once per .NET release, each bounded by its own runtime's version: `Microsoft .NET Framework 4.8.1 on Windows Server 2025` ends at `4.8.9366.0` and `Microsoft .NET Framework 3.5 on Windows Server 2025` at `2.0.50727.9192`; a grouped product ("4.6.2/4.7/4.7.1/4.7.2") becomes one per release. A server's .NET is searched by the highest file version of its installed runtime, since an update changes only some of the runtime's files (checked on a Windows Server 2025 with the December 2026 update: `clr.dll` at `4.8.9366.0`, `System.Xml.dll` still at `4.8.9363.0`). MSRC files .NET only under the release, not as a Server Core installation, and .NET on Windows clients and the products built on it (Dynamics 365) are not imported. 4.8 and 4.8.1 number their files apart (below and above 4.8.9000); where MSRC gives one the other's build (CVE-2024-29059 on Windows Server 2022), the build the same CVE gives that release on another server is used instead.
- **Exchange Server.** MSRC lists Exchange per cumulative update ("Microsoft Exchange Server 2019 Cumulative Update 14", "Subscription Edition CU1"), each with the build of its latest security update (`15.02.1544.033`). All of them are stored under one product, `Microsoft Exchange Server`, one row per cumulative update: it starts at that update's first build (`15.2.1544.0`, taken from the fix build, since a security update raises only the fourth number) and ends at the fix build, so a server is judged against the fix of its own cumulative update only. A server is searched by its full build (`15.2.1544.25`, from `ExSetup.exe`). A build whose cumulative update has no row (out of support, or older than the imported documents) cannot be judged, and the batch search says so in `coverage.unknownBuild` instead of answering with an empty result. Exchange Online is a service and not imported.
- **SQL Server.** MSRC lists the database engine per release and per servicing track ("Microsoft SQL Server 2022 for x64-based Systems (CU28)", "(GDR)"; 2016 SP3, 2017, 2019, 2022 and 2025), with a different fix build for each track: a server on the security-only track (GDR) and one on cumulative updates are bounded by different builds (`16.0.1230.4` and `16.0.4335.5` for 2022). All are stored under one product, `Microsoft SQL Server`, one row per track: the GDR track starts at the release (`16.0.0.0`), the cumulative updates at the thousand their builds are in (`16.0.4000.0` for `16.0.4335.5`), which is above every GDR build, so a server is judged by its own track's fix only. A server is searched by its full build (`16.0.4335.5`, the instance's `PatchLevel`). A build of a release with no row at all (2012 and 2014, out of support) cannot be judged, and the batch search says so in `coverage.unknownBuild`. Integration Services, the JDBC driver, the Azure Arc extension and the management tools are separate MSRC products and not imported.
- **Which build is the bound.** Only regular cumulative updates are the bound. Hotpatch updates are a separate servicing track with lower build numbers (`10.0.20348.3745` next to the regular `10.0.20348.3807` in June 2025), so using one as the bound would mark a regular server that has not taken the month's update as fixed. They are kept in `rawData.hotpatchFixes`, each with MSRC's SubType, and are used only for a server on the hotpatch track (below). When two regular updates fix a CVE on one product (an out-of-band update next to the monthly one), the lower build is the bound, since a server at either has the fix.
- **Hotpatch servers.** A server on the hotpatch track (Windows Server 2022 Azure Edition, or 2025 with hotpatch) is at a hotpatch build in its hotpatch months (WS2025: regular 33,822, hotpatch 33,917, regular 33,991), below the regular update of the month. A hotpatch build is one only a hotpatch server has, so when the queried build is a known hotpatch build of the product, and no regular update has that build, the server is read as on the track: a CVE is fixed once the build reaches its hotpatch fix, whichever is lower. Any other build, a preview update's included, keeps the regular comparison. Where a month's hotpatch and the regular update share a build number, that build says nothing about the track and is read the regular way. MSRC spells the SubType three ways across its documents ("Security Hotpatch Update", "SecurityHotpatchUpdate", "AzureHotpatch"); anything containing "hotpatch" counts. A fixes row imported before `subType` was recorded has none: run `pnpm import:msrc` once after deploying.
- **Roles.** MSRC files the CVEs of optional server roles under the OS product, and tags each CVE with the component it is in (`Role: DNS Server`, `Windows Kernel`). The tag is the only link between a CVE and a component (the title and description repeat it; the affected-files list is empty), so a role is recognised by the tag alone, matched exactly as MSRC writes it. The tag is kept as the advisory's `component`, and for a tag that names a role, a search result carries the Windows optional features that install it as `requiresFeatures` ([windows-role-features.ts](../src/config/windows-role-features.ts)). A client that knows a server's installed features can set aside the findings whose role it does not run. Which components can be told apart:

  | | Components | Why |
  |---|---|---|
  | **Can be judged** (`requiresFeatures` set; any one feature installs the role) | DNS Server (`DNS-Server-Full-Role`), DHCP Server (`DHCPServer`), Routing and Remote Access (`RemoteAccessServer`, `RasRoutingProtocols`), AD FS (`IdentityServer-SecurityTokenService`), NPS (`NPAS-Role`), Message Queuing (`MSMQ-Server`), Remote Desktop Gateway (`Gateway`), WSUS (`UpdateServices-Services`), IIS (`IIS-WebServer`), AD CS (`ADCertificateServicesRole`), Windows Deployment Services (`Microsoft-Windows-Deployment-Services`), Remote Desktop Licensing (`Licensing`), Fax Server (`FaxServiceRole`), OCSP responder (`OnlineRevocationServices`) | The component is a role of its own, with one feature that installs it |
  | | Network File System: every NFS tag, the server, the client, the ONCRPC XDR driver and the portmapper (`ServerForNFS-Infrastructure`, `ClientForNFS-Infrastructure`, `ServicesForNFS-ServerAndClient`) | Most tags do not say which side a CVE is in, and the client side alone installs and starts the XDR driver (`rpcxdr.sys`), so any NFS feature counts; without one, no NFS driver is on the server |
  | **Cannot be judged** (always applies) | Hyper-V | The host and guest parts share the tag |
  | | AD DS, Failover Cluster | The tag may cover parts that member servers have too |
  | | Print Spooler and printer drivers, SMB, Remote Desktop Protocol and client | Present and running on every server, role or not |
  | | WebDAV, iSCSI | The tag does not say whether the client or the server part is affected |
  | | The older tags "Windows DNS", "Windows DHCP Client", "Windows Remote Access Connection Manager" and the like | They also cover the client side, which every server has |
  | | Kernel, NTFS, LSASS, cryptographic services and the rest of the operating system | Always installed |
  | | "Windows Fax and Scan Service", "Windows Online Certificate Status Protocol (OCSP) SnapIn" | The client fax app and the management console, not the roles |
  | **Not reviewed yet** (always applies) | Remote Desktop Services, HTTP.sys | Could be added where one feature names the role; HTTP.sys runs without IIS |

  About 11% of the stored advisories (617 of 5,785) are in a role that can be judged. The rest apply to every server, which is the safe side: a CVE is set aside only when its role is known and a client knows the role is absent.
- **What is left out.** ADV advisories (their updates, such as servicing stack updates, are not the fix of a CVE), and products affected without any build that fixes them, such as CVE-2013-3900, whose fix is an opt-in registry setting no update applies. Neither can be decided by a build number.
- **Releases.** Windows Server 2012 / 2012 R2 (extended security updates ended 2026-10-13) and older releases are not imported, nor the semi-annual and annual channel releases, all past end of support. The list is `WINDOWS_SERVER_BUILDS` in [support-policy.ts](../src/config/support-policy.ts).
- **History.** The documents carry fix builds from March 2021; earlier ones name the KB but not the build, so they are not read. The dashboard's **Load** (or `pnpm import:msrc`) reads every document from March 2021. The daily job reads the documents revised in the last seven days, and always the latest month's: MSRC revises earlier months as well as the current one. A CVE listed in more than one document is taken from the entry revised most recently.

A Windows build is ordered with its own order ([microsoft-version.ts](../src/utils/microsoft-version.ts)): the generic encoding caps a component at 999, so the build (20348) collapses and the update revision is dropped, and every Windows Server 2022 build would read as the same version.

MSRC also publishes CSAF documents. The CVRF documents were chosen because they cover every Windows Server CVE: the CSAF advisories miss one or two a month and have almost nothing before 2021, and the CSAF VEX documents cover Windows only from September 2026 and carry no severity rating.
