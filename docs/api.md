# API reference

Base URL: `http://localhost:5000`.

## Authentication

Every endpoint requires the `x-api-key` header to match the `API_KEY` environment variable, except these public routes: `/health`, and the dashboard's page and files (`/dashboard`, `/dashboard.js`, `/dashboard.css`, `/icon.png`). The [import status](#import-status) and the [job](#jobs) endpoints take the admin key instead: `x-api-key` must match `ADMIN_API_KEY` (`API_KEY` is refused there, and with `ADMIN_API_KEY` unset they answer `401`).

**Errors.** A request that fails the input check is answered `400 { "error": "Invalid request", "issues": [{ "path": "package", "message": "..." }] }`. Text parameters are limited in length (package names and versions 256 characters, `ecosystem` 128, `cpe` 512, `q` 200) and must not contain a NUL character. An unexpected error is answered `500 { "error": "Internal Server Error" }`, with the details in the server log.

Browser cross-origin access is limited to `ALLOWED_ORIGINS` (see [operations.md](operations.md#environment-variables)).

**Limits.** A client address is limited per minute (`RATE_LIMIT_MAX`, and `RATE_LIMIT_BATCH_MAX` for the batch search); past it the answer is `429` with a `Retry-After`. `/health`, the dashboard's page and files, and requests with the admin key are not limited, so the dashboard keeps working while heretix-management, which shares the address on one Docker host, uses up the limit (its Refresh Metadata does on purpose). That needs `ADMIN_API_KEY` to differ from `API_KEY`; when they are the same, nothing is let through and a warning is logged at startup. At most `BATCH_SEARCH_MAX_CONCURRENT` batch searches run at once; another one gets `429` with `Retry-After: 5`, and should be sent again after that. See [operations.md](operations.md#environment-variables).

**Compression.** A response over 1 KB is gzip-compressed (or deflate) when the request says it accepts that (`Accept-Encoding`); without the header it is sent as it is. A batch search over a host with many outdated packages is over 100 MB of JSON and a third of that compressed. `curl` needs `--compressed` to read it; heretix-cli and heretix-management decompress on their own.

## Health check

```
GET /health
```

```json
{ "status": "ok", "timestamp": "2025-01-18T12:00:00.000Z" }
```

## Search vulnerabilities

Returns vulnerabilities affecting a package and version. OSV, NVD and vendor advisories are queried in parallel, and results are deduplicated through the master table.

Results come newest published first, those with no published date last, and `limit` and `offset` page through that order: a search with more matches than `limit` keeps the newest. The batch search below keeps the most severe instead.

```
GET /api/v1/vulnerabilities/search
```

| Parameter | Required | Description |
|---|---|---|
| `package` | ✅ | Package or product name (e.g. `lodash`, `FortiOS`). With `ecosystem=PyPI`, any spelling of the name matches (`Jinja2`, `typing_extensions`); with `ecosystem=NuGet`, any casing |
| `version` | | Version string (e.g. `4.17.20`, `7.4.3`). Omit to match the package/ecosystem alone: every result then has `approximateMatch: true` |
| `ecosystem` | | Ecosystem or vendor (e.g. `npm`, `PyPI`, `Go`, `Ubuntu:22.04:LTS`, `Red Hat:9`). Case-sensitive. `composer` is accepted as an alias of `Packagist` |
| `sourcePackage` | | Debian, Ubuntu, Alpine: the source package the installed package was built from (dpkg `Source:`, apk origin), e.g. `openssl` for `libssl3`. Searched alongside `package` |
| `sourceVersion` | | Debian, Ubuntu, Alpine: the version of that source package (dpkg `Source: lvm2 (2.03.31-2)`). Compared with the advisories instead of `version`, which can differ from it (`dmsetup` is `2:1.02.205-2`) |
| `severity` | | Filter by one or more severities (`severity=CRITICAL&severity=HIGH`). Exact match against the `severity` a result carries: `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`, plus `NONE` (CVSS 0.0) and `INFORMATIONAL` (Splunk). GHSA's `MODERATE` is stored as `MEDIUM`. A result with no severity never matches |
| `limit` | | Max results (default 500, max 500) |
| `offset` | | Pagination offset (default 0) |

```bash
# OSV/NVD package
curl -H "x-api-key: $API_KEY" \
  "http://localhost:5000/api/v1/vulnerabilities/search?package=lodash&version=4.17.20&ecosystem=npm"

# Vendor advisory (no ecosystem required)
curl -H "x-api-key: $API_KEY" \
  "http://localhost:5000/api/v1/vulnerabilities/search?package=FortiOS&version=7.4.3"
```

### Search behavior by ecosystem

`ecosystem` changes *which sources are queried* and *how versions are compared*. It is not just a display filter.

**Source packages (Debian, Ubuntu, Alpine).** These distros publish advisories per source package and source version, and one source builds many binary packages (`util-linux` builds `bsdutils`, `login`, `mount`, ...) whose names, and sometimes versions, differ from it: `login` is `1:4.16.0-2+really2.41-5` and `dmsetup` is `2:1.02.205-2` (from `lvm2` `2.03.31-2`). Give `sourcePackage` and `sourceVersion` and the package is matched as its source; without them the binary name and version are used, with Debian's binary names resolved through the archive's package lists. heretix-cli sends both.

| `ecosystem` | Sources queried | Version comparison | Why |
|---|---|---|---|
| Language ecosystem (`npm`, `PyPI`, `Go`, `Packagist`, `crates.io`, `RubyGems`, `NuGet`, `Maven`, ...) | **OSV only** | semver range | NVD and advisories carry C-library/OS entries that share names with language packages (C `bzip2` vs npm `bzip2`) |
| `Red Hat:<major>` / `Oracle Linux:<major>` | **Vendor advisory only** (OVAL / VEX) | RPM (`rpmvercmp`) against the advisory's `versionEnd` | OSV has no Red Hat or Oracle Linux ecosystem |
| Other distros (`Ubuntu:*`, `Debian:*`, `Alpine:*`, `AlmaLinux:*`, `Rocky Linux:*`) | **OSV only** | Exact match against the enumerated affected versions, then a dpkg range comparison for Ubuntu/Debian/Alpine when no list matches | Distro data means "needs a patched build", not an upstream version range |
| `advisory` | **Vendor advisories only** | Each advisory's own version fields | Excludes NVD/OSV noise when searching appliances and vendor products |
| `product` | **NVD + CVE records (CNA)** | semver range | A product found outside any package manager (Node.js or Python built from source), named as its catalog entry (`Node.js`, `Python`); OSV and the vendor advisories know these names in other meanings (npm's `node`) |
| Not specified | OSV (distro ecosystems excluded) + NVD + vendor advisories (RPM module-stream rows excluded) | semver range | Best for names not tied to one ecosystem (`openssl`, `FortiOS`) |

The distro version suffix is optional: `ecosystem=Ubuntu` matches every Ubuntu release by prefix, and `ecosystem=Ubuntu:22.04:LTS` narrows it to one. Distro ecosystems compare distro-format versions (`5.2.4-1ubuntu1`, `1.0.8-8.el9`), so an upstream version such as `5.2.4` will not match.

The legacy value `oracle-linux` (no major) is still accepted for older clients, but it only matches the few rows whose release could not be determined. Use `Oracle Linux:<major>`.

```bash
# Red Hat: RPM comparison against OVAL/VEX advisories
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/search?package=rsync&version=3.2.4-1.el9&ecosystem=Red%20Hat:9"

# Distro ecosystem
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/search?package=xz-utils&version=5.2.4-1ubuntu1&ecosystem=Ubuntu:20.04:LTS"

# Vendor advisories only
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/search?package=httpd&version=2.4.60&ecosystem=advisory"

# Windows Server: the product as MSRC names it, and the full OS build including the update revision
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/search?package=Windows%20Server%202022&version=10.0.20348.5622&ecosystem=advisory"
```

A Windows Server is searched by its product and its full OS build (`10.0.20348.5622`, the last number being the update build revision that each cumulative update raises). A Server Core installation is a product of its own: `Windows Server 2022 (Server Core installation)`. The .NET Framework is searched per release and OS, by the highest file version of its runtime: `Microsoft .NET Framework 4.8.1 on Windows Server 2025` at `4.8.9366.0`, `Microsoft .NET Framework 3.5 on Windows Server 2025` at `2.0.50727.9192`. Exchange Server is searched as `Microsoft Exchange Server` by its full build (`15.2.1544.25`), SQL Server as `Microsoft SQL Server` by its instance's build (`16.0.4335.5`); when the imported data cannot judge a build, the response adds `coverage.unknownBuild` (a list of `{package, version, reason}`) because the empty result says nothing: an Exchange or SQL Server build whose update line has no fix on record, a Windows release that is not imported (Windows Server 2012 R2, Windows 11) or the .NET Framework on it, a version that is not a build number (`21H2`), a build that belongs to another Windows Server release than the one named, Exchange Server or SQL Server under another name (`SQL Server 2022`), and any of these products while the Microsoft source has not been loaded. Product names must match exactly, upper and lower case included. Windows, the .NET Framework and a different name for Exchange Server or SQL Server are checked for this only when searched with the ecosystem `advisory`. `reason` is a sentence for people to read, and its wording may change. See [Microsoft (Windows Server)](data-sources.md#microsoft-windows-server).

Go vulnerabilities are recorded per sub-module, so search with the exact module path (see [known-issues.md](known-issues.md#go-sub-modules-need-the-exact-module-path)).

Go's standard library and toolchain (`stdlib`, `toolchain`) can be searched with the release name Go itself writes: `go1.24.6` is read as `1.24.6`, `go1.24` as `1.24.0` and `go1.25rc1` as `1.25.0-rc.1`, the way OSV versions them. `1.24.6` and `v1.24.6` work as well.

### Searching by a catalog name

When `package` is the exact name of a [product catalog](data-sources.md#product-catalog) entry (`Ivanti Automation`, `F5 BIG-IP`, case-sensitive) and no `ecosystem` is given, the search asks only NVD and the CVE records (CNA), for exactly the (vendor, product) pairs the entry lists: `Ivanti Automation` finds ivanti's `automation` and not nintex's, and `F5 BIG-IP` finds every BIG-IP module and model but not BIG-IP Next. OSV and the vendor advisories, which match by name alone, are not consulted. Any other name is searched as before, so `automation` still finds both vendors'.

### Response

```json
{
  "results": [
    {
      "id": "clxxx...",
      "externalId": "CVE-2019-10744",
      "source": "nvd",
      "sources": ["nvd"],
      "severity": "CRITICAL",
      "cvssScore": 9.8,
      "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "summary": "Prototype pollution in lodash",
      "publishedAt": "2019-07-26T00:00:00.000Z",
      "approximateMatch": false,
      "isKev": true,
      "epssScore": 0.97,
      "epssPercentile": 0.998,
      "kevDateAdded": "2021-12-10T00:00:00.000Z",
      "ssvcAutomatable": "yes",
      "ssvcTechnicalImpact": "total",
      "fixedVersion": "4.17.21",
      "distroPriority": null,
      "fixStatus": null,
      "fixStatusDetail": null,
      "aliases": ["CVE-2019-10744"]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `source` | The preferred source: `nvd`, `osv` or `advisory` |
| `sources` | Every source that matched (`["nvd", "osv"]`). Use it to see where a match came from: a match from Red Hat VEX lists `red-hat-vex` here even when `source` is `nvd` |
| `severity`, `cvssScore`, `cvssVector` | CVE-wide rating: NVD first, otherwise OSV (see [architecture.md](architecture.md#source-priority)) |
| `approximateMatch` | `true` when the version could not be compared, so the match is by package name and ecosystem only |
| `isKev` | Listed in the CISA Known Exploited Vulnerabilities catalog |
| `epssScore`, `epssPercentile` | Probability of exploitation within 30 days (0–1), and its rank among all CVEs |
| `kevDateAdded` | The day CISA added the CVE to the KEV catalog; `null` when it is not listed |
| `ssvcAutomatable`, `ssvcTechnicalImpact` | CISA's own assessment of the CVE (Vulnrichment SSVC), verbatim: `yes` / `no` and `partial` / `total`. `null` when CISA has not assessed it |
| `fixedVersion` | The version that resolves this finding, when the source states one |
| `distroPriority` | The distribution's own rating (below) |
| `fixStatus`, `fixStatusDetail` | Whether a fix will come (below) |
| `aliases` | Every identifier this finding is known by, including `externalId`. A record that later received a CVE keeps its original ID here |
| `component` | Microsoft products only (Windows Server, the .NET Framework, Exchange Server, SQL Server): the part of the product Microsoft says the CVE is in, verbatim (`Role: DNS Server`, `Windows Kernel`). Absent when there is none |
| `requiresFeatures` | Windows Server only, and only when Microsoft files the CVE under an optional server role: the Windows optional features (DISM names, e.g. `DNS-Server-Full-Role`) any one of which puts the vulnerable code on the server. A server with none of them installed is not affected, although the finding is reported, since Microsoft lists it under the OS. Absent otherwise. See [Microsoft (Windows Server)](data-sources.md#microsoft-windows-server) |

#### `distroPriority`

The distribution's own rating of this CVE for the matched package, verbatim. Unlike `severity`, it can differ per distro: NVD may say `HIGH` while Ubuntu says `negligible`. Use it when triaging that distro's packages. `null` when the matching source carries no rating.

| Distro | Values | Source |
|---|---|---|
| Ubuntu | `negligible` / `low` / `medium` / `high` / `critical` | Ubuntu priority (OSV) |
| Debian | `unimportant` / `low` / `medium` / `high` / `end-of-life` / `not yet assigned`, per release | Debian security tracker urgency (OSV) |
| RHEL | `low` / `moderate` / `important` / `critical` | Red Hat's per-CVE impact (OVAL / VEX) |
| Microsoft products | `Low` / `Moderate` / `Important` / `Critical` | Microsoft's severity rating (MSRC), the highest it gives an imported product |

Alpine, AlmaLinux, Rocky Linux and Oracle Linux return `null`: their sources have no rating, or only one per advisory rather than per CVE.

#### `fixStatus`

Whether a fix will come for an unfixed package. It answers a different question from `distroPriority`: Red Hat can rate a CVE `moderate` and still not fix it. `fixStatusDetail` carries the source's own wording (e.g. `Will not fix`, or the Debian tracker's tag and note).

| `fixStatus` | Meaning | Red Hat | Debian security tracker | Ubuntu CVE Tracker |
|---|---|---|---|---|
| `affected` | Not fixed yet; a fix may still come | `Affected` | open, no tag | `needed`, `pending` |
| `deferred` | Postponed, or will not come as a security update | `Fix deferred` | `postponed`; plain `no-dsa` | `deferred` |
| `will_not_fix` | The vendor has decided not to fix it | `Will not fix` | `ignored` | `ignored` |
| `out_of_support` | Outside the vendor's support scope | `Out of support scope` | `end-of-life` | `ignored` with a reason that starts "end of" |
| `under_investigation` | Not yet confirmed whether it applies | (product status) | `undetermined` | `needs-triage` |

Sources today: Red Hat CSAF VEX (RHEL 8/9/10), the Debian security tracker (Debian 12 and later; Debian 11 is not in the tracker's export), the Ubuntu CVE Tracker (Ubuntu 20.04, 22.04, 24.04 and 26.04; not Pro), and Check Point, which marks end-of-support release lines with no fix as `out_of_support` (`fixStatusDetail` is the release line, e.g. `R80.40 (EOS)`). Other results return `null`, including every match that only has a `fixedVersion`. **The set of values may grow**: treat an unknown value like `affected`.

A RHEL result can carry both `fixedVersion` and `fixStatus`:
- Red Hat's VEX says "unfixed" per major version but "fixed" per release stream (9.3 GA, 9.2 EUS, ...). Such an entry is bounded by the newest fix for that major, returned as `fixedVersion`. A build that is fixed only in an older stream (e.g. EUS) is still reported. This false positive is preferred over guessing which stream a build belongs to.
- Red Hat's OVAL and VEX data sometimes disagree, with VEX recording no fix at all. Both are returned as Red Hat publishes them.

## Search vulnerabilities (batch)

Up to 1,000 packages in one request. Each entry takes the same fields as the single search.

```
POST /api/v1/vulnerabilities/search/batch
```

```bash
curl -X POST -H "x-api-key: $API_KEY" -H "Content-Type: application/json" \
  "http://localhost:5000/api/v1/vulnerabilities/search/batch" \
  -d '{
    "packages": [
      { "package": "lodash",   "version": "4.17.20", "ecosystem": "npm" },
      { "package": "requests", "version": "2.31.0",  "ecosystem": "PyPI" }
    ]
  }'
```

An entry can also give `sourcePackage` and `sourceVersion`, as in the single search.

`"excludeUnfixed": true` beside `packages` leaves out the findings that have no fixed version, whose vendor status is `deferred`, `will_not_fix` or `out_of_support`, that are not on CISA KEV, and that the vendor or distribution does not rate Critical, Important or High. They are left out before the cap, and `total` counts what is left. Each entry of `results` then also has `excluded` (how many were left out) and `excludedIds` (the ids they are known by), so that a client holding such a finding can tell it from one that is no longer reported.

Each entry of `results` repeats `package`, `version` and `ecosystem`, and carries:

| Field | Description |
|---|---|
| `vulnerabilities` | The matches, each as in the single search |
| `total` | How many matched |
| `truncated` | `true` when `vulnerabilities` holds fewer than `total` |

The response also has a `coverage` object, as the single search's does. `coverage.noData` lists the ecosystems of the request that OSV is meant to answer (`npm`, `PyPI`, `Go`, `Packagist`, `crates.io`, `RubyGems`, `NuGet`, `Maven`, and the `Debian`, `Ubuntu`, `Alpine`, `AlmaLinux` and `Rocky Linux` releases) but not loaded in heretix-api (the ecosystem's OSV job has never completed, or its records are gone), each with how many of the request's packages belong to it:

```json
"coverage": { "noData": [ { "ecosystem": "npm", "packages": 451 }, { "ecosystem": "Alpine:v3.24", "packages": 205 } ] }
```

For those packages an empty result only means nothing is loaded: load the ecosystem first (see [Data sources](data-sources.md)). The releases of a distro share one load (`Alpine:v3.24` is loaded with `Alpine`). The list is empty when every ecosystem has data. Ecosystems with their own feeds (Red Hat, Oracle Linux, Windows Server, the vendor advisories) are not judged. An answer is kept for up to a minute when there is no data and up to 5 minutes when there is.

A package returns up to 20,000 matches, and a batch up to 500,000 in all: when the packages together match more, the cap of the largest ones is lowered just enough to fit, never below 500. A package over its cap keeps its most severe matches (known exploited first, then by severity tier — the severity rating when there is one, otherwise the CVSS score — then by CVSS, then by EPSS), so check `truncated` before treating the list as complete. In practice only a batch of many outdated kernels or Windows Server builds comes near these limits. Very large batches may also have their `summary` text shortened to fit the response.

## CPE search

Search NVD with a CPE 2.3 string. When the version component is `*` or omitted, results have `approximateMatch: true`. Each CVE is returned once, newest published first.

```
GET /api/v1/vulnerabilities/search/cpe
```

```bash
curl -H "x-api-key: $API_KEY" \
  "http://localhost:5000/api/v1/vulnerabilities/search/cpe?cpe=cpe:2.3:a:vercel:next.js:15.1.0:*:*:*:*:*:*:*"
```

| Parameter | Default | Description |
|---|---|---|
| `cpe` | (required) | CPE 2.3 string with a vendor and a product |
| `limit` | `50` | Results per page, at most 100 |
| `offset` | `0` | Results to skip |

The response has `cpe`, `parsed` (`vendor`, `product`, `version`), `results` (each as in the single search), `total` (how many CVEs matched) and `truncated` (`true` when there are more after this page). One page is often not everything: raise `offset` by `limit` until `truncated` is `false`.

## CPE lookup by CVE and product

Returns the CPE 2.3 string NVD recorded for a product in a CVE, for building a CPE search. Returns 404 in any of these cases: the CVE is not in NVD, the product matches none of its affected packages, or the product name matches more than one vendor.

```
GET /api/v1/vulnerabilities/:id/cpe?product=<name>
```

```bash
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/CVE-2021-44228/cpe?product=log4j"
# → { "cpe": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "vendor": "apache", "product": "log4j" }
```

## Package name autocomplete

Suggests real package names for a prefix. NVD names are CPE product identifiers (`http_server`, not "Apache HTTP Server"), which are hard to guess. Searches NVD, OSV and CNA-declared products.

```
GET /api/v1/vulnerabilities/suggest
```

| Parameter | Required | Description |
|---|---|---|
| `q` | ✅ | Name prefix |
| `ecosystem` | | Restrict to an ecosystem/vendor prefix |
| `limit` | | Max suggestions (default 10, max 50) |

How `q` is matched:

- The prefix is matched on the lowercase name, so case does not matter: `HTTP_S`, `Connect Secure` and `br-6208` find `http_server`, `Connect Secure` and `BR-6208AC`.
- A space also matches `_` and `-` (`connect secure` finds `connect_secure`, `big ip` finds `big-ip_…`). A typed `%` or `_` matches itself.
- A prefix that is a CPE vendor (`ivanti`, `palo alto`) also lists that vendor's NVD products, after the names that match what was typed. Without an `ecosystem` only; the CPE vendor belongs to NVD.
- Order: the name typed exactly, then names starting with it, then a vendor's products; alphabetical within each.

`details` says where each suggestion was found; `suggestions` is the same names as plain strings.

```bash
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/suggest?q=ivanti&limit=3"
# → { "suggestions": ["connect_secure", "endpoint_manager", ...],
#     "details": [{ "name": "connect_secure", "sources": ["nvd"], "vendors": ["ivanti"], "ecosystems": [], "matchedBy": "vendor" }, ...] }
```

| `details` field | Meaning |
|---|---|
| `name` | The suggested name |
| `sources` | Where the name was found: `nvd`, `osv` or `cna` |
| `vendors` | CPE (NVD) and CNA vendors the name is found under, all of them; a vendor the prefix matched comes first |
| `ecosystems` | Ecosystem families of the OSV packages with this name (`Debian`, `npm`), without the version |
| `matchedBy` | `name` (the prefix matched the name) or `vendor` (the prefix matched the vendor) |

## Product catalog

The hand-registered products the [catalog](data-sources.md#product-catalog) lists, for a picker. It is in memory, so it is cheap enough to call on every keystroke.

```
GET /api/v1/catalog
```

| Parameter | Required | Description |
|---|---|---|
| `q` | | Text to find: matched against the name, aliases, vendor and product, ignoring case and treating space, `-`, `_`, `.` and `/` alike. The exact name or alias comes first, then names starting with it, then vendors and products starting with it, then names containing it |
| `category` | | `network`, `middleware`, `database`, `devops` or `application` |
| `limit` | | Max entries (default 50, max 200) |

Without `q`, every entry, by category and name.

```bash
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/catalog?q=ivanti"
# → { "total": 1, "entries": [{ "name": "Ivanti Automation", "vendor": "Ivanti", "product": "Automation",
#       "category": "application", "aliases": [], "versionHint": "2024.4", "sources": ["nvd"],
#       "nvd": [{ "vendor": "ivanti", "products": ["automation"] }], "cna": [] }] }
```

| Field | Meaning |
|---|---|
| `name` | Pass it as `package` to search by this entry (see [Searching by a catalog name](#searching-by-a-catalog-name)); register it as the package name |
| `sources` | Where a search by the name looks: `nvd`, `cna`. Vendor advisories and OSV are not asked |
| `nvd`, `cna` | The exact (vendor, product) pairs it stands for |
| `versionHint` | A version as the vendor writes it |

## Vulnerability detail

By CVE ID, OSV ID or vendor advisory ID.

```
GET /api/v1/vulnerabilities/:id
```

```bash
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/CVE-2021-44228"
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/GHSA-67hx-6x53-jw92"
curl -H "x-api-key: $API_KEY" "http://localhost:5000/api/v1/vulnerabilities/FG-IR-25-934"
```

The detail response also includes CISA Vulnrichment's SSVC assessment when available (`ssvcExploitation`, `ssvcAutomatable`, `ssvcTechnicalImpact`, `ssvcTimestamp`). Search results carry only `ssvcAutomatable` and `ssvcTechnicalImpact`.

## Statistics

```
GET /api/v1/vulnerabilities/stats
```

```json
{
  "total": 280283,
  "bySeverity": [{ "severity": "CRITICAL", "_count": 8234 }, { "severity": "HIGH", "_count": 71234 }],
  "kevCount": 1238,
  "withEpss": 223107,
  "bySource": { "osv": 269380, "nvd": 11311, "advisory": 47, "advisoryByVendor": { "fortinet": 47 } }
}
```

## Data source status

```
GET /api/v1/sources/status
```

Whether each data source the API is set to collect is up to date, for a client to warn about (heretix-management shows it and notifies Slack). Takes the API key. A source that is switched off is not listed; a run in progress is not looked at.

```json
{
  "checkedAt": "2026-12-05T13:00:00.000Z",
  "sources": [
    {
      "source": "nvd",
      "label": "NVD",
      "state": "failed",
      "lastSuccessAt": "2026-12-04T07:00:00.000Z",
      "lastRunAt": "2026-12-05T11:00:00.000Z",
      "consecutiveFailures": 2,
      "error": "Request failed with status code 503",
      "fetchFailed": null
    }
  ]
}
```

| `state` | Meaning |
|---|---|
| `ok` | The last finished run completed, within the stale limit |
| `failed` | The last finished run failed; `consecutiveFailures` says how many in a row, and `error` why (at most 300 characters) |
| `stale` | No completed run for three days (ten for the weekly `debian-source-packages`): the job is not being run, or keeps failing |
| `never_run` | Switched on but never completed, e.g. NVD before its first load |

`fetchFailed` is how many items the last completed run of a vendor advisory source could not fetch, when any.

## Import status

Takes the admin key (`ADMIN_API_KEY`). The JSON behind the dashboard: the latest job per source, record counts, and per-OSV-ecosystem status. `osvEcosystems[].maintained` is `false` for distro releases outside the [support policy](../README.md#supported-os-releases). `needsFirstLoad` (on every source row and OSV ecosystem) is `true` while a Run would be the source's full load; `canReload` is `true` when the source has a full load and is loaded already, so `run?full=true` is possible; an OSV ecosystem being loaded for the first time is listed already, with 0 records. Per-ecosystem record counts are cached for 5 minutes.

```
GET /api/v1/import-status
```

## Jobs

Takes the admin key (`ADMIN_API_KEY`). `:source` is the job's source key (`nvd`, `kev`, `advisory-fortinet`, `osv-npm`, ...).

```
POST  /api/v1/jobs/:source/run    # Run now (fire-and-forget), regardless of the enabled state
POST  /api/v1/jobs/:source/run?full=true  # Read everything again (a reload) for a source that has a full load
PATCH /api/v1/jobs/:source        # Enable/disable the scheduled run. Body: { "enabled": boolean }
GET   /api/v1/jobs/osv-ecosystems # OSV's ecosystem names: [{ "name": "npm", "added": false, "group": "recommended" }, ...]
POST  /api/v1/jobs/osv-ecosystems # Add one: switch its daily job on and run it. Body: { "name": "PyPI" }
```

A Run on a source that was never loaded (NVD, OSV, CVE Records, Microsoft) is its full load; the response says which in `mode` (`"full"` or `"delta"`). `?full=true` asks for the full load of a source that is loaded already, e.g. after a change to how its records are read: it reads everything again and writes over what is stored, deleting nothing first, so searches keep working meanwhile. It is `400` for a source with no full load (KEV, the vendor advisories) and for a value other than `true` or `false`. Adding an ecosystem takes the names the import command does: `Ubuntu:22.04:LTS` is `Ubuntu`, and `pypi` is answered with `400` and `Did you mean "PyPI"?`. `group` is `recommended` (the language ecosystems and the maintained distros) or `other`. `Red Hat` and `GIT` are not listed, and adding them is `400` with the reason; a Run on `osv-Red Hat` is `404` (see [OSV](data-sources.md#osv)).

| Case | Response |
|---|---|
| Run started | `202 { "status": "started", "source": "...", "mode": "full" }` |
| Already running | `409` |
| Unknown source | `404` |

```bash
curl -X POST -H "x-api-key: $ADMIN_API_KEY" "http://localhost:5000/api/v1/jobs/nvd/run"
curl -X POST -H "x-api-key: $ADMIN_API_KEY" "http://localhost:5000/api/v1/jobs/cna/run?full=true"
curl -X PATCH -H "x-api-key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"enabled": false}' "http://localhost:5000/api/v1/jobs/osv-npm"
```
