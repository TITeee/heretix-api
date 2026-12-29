# Known issues

Current limitations. Measured accuracy for individual products is in [ACCURACY.md](../ACCURACY.md).

## Matching

### Go sub-modules need the exact module path

OSV records Go vulnerabilities per sub-module (`go.opentelemetry.io/otel/baggage`), not per parent module (`go.opentelemetry.io/otel`). A search for the parent finds nothing when only a sub-module is affected. Search with the exact sub-module path, as dependency-graph tools do:

```
GET /api/v1/vulnerabilities/search?package=go.opentelemetry.io/otel/baggage&version=1.36.0&ecosystem=Go
```

### NVD and OSV name the same package differently

NVD uses the CPE product name, which can differ from the OSV package name (NVD `xz`, OSV `xz-utils`). The two are not normalized to each other. For NVD names, use the [suggest](api.md#package-name-autocomplete) endpoint or the [product aliases](data-sources.md#product-name-aliases).

### NVD CPE update qualifiers

Old-style CPEs that put the version detail in the `<update>` field are only partly recovered. Junos (`junos:21.2:r1-s1` is read as `21.2R1-S1`) and `update_N` / `rcN` are; these patterns are not, so their versions do not order correctly:

| Pattern | Affected products |
|---|---|
| `spN` | Windows Server service packs (~23k entries) |
| `pN` | FreeBSD/OpenBSD patches (~25k entries), treated like a `.N` patch release |

### Generic version encoding

Outside the RPM, dpkg and PAN comparators, versions are compared as integers (see [architecture.md](architecture.md#version-matching)):
- Components of 1,000 or more are clamped to 999, so for example `1.2.1500` and `1.2.1999` compare equal.
- A 4th dotted component takes the release slot (`15.1.10.7 < 15.1.10.8`, F5 BIG-IP). It is left out where it is a date or build stamp above 999 (`2.0.0.20230101`), where an earlier component above 999 is already clamped (Chrome's `120.0.6099.109` and `120.0.6200.50` compare equal), and from the 5th component on.
- Only the leading number of an RPM release is used: `2136.344.4.3` and `2136.331.7` compare equal. This does not affect `Red Hat:*` / `Oracle Linux:*` searches, which use `rpmvercmp`.
- A label attached to the number is read by what it means. Pre-release labels (`dev`, `a`, `b`, `M`, `rc`, ...) sort just below their release, in stage order (`1.2.3a1 < 1.2.3rc1 < 1.2.3`). Post-release labels (`p`, `R`, `z`, `STABLE`, `u`, ...) take the release slot (`7.4 < 7.4p1 < 7.5`). Only a dotted version of up to three parts with a 1-3 digit label number is read this way. Other shapes (`21h1`, `1.305b241111`, `v200r007c00spcb00`) keep the generic encoding. Pre-release numbers above 199 compare equal, and once a label is read, anything after the first hyphen is ignored (`7.4p1-rc2` equals `7.4p1`). Junos is the exception: `21.2R3-S9` and `12.3X48-D105` keep their service release and build (release or train in the patch slot, service release in the release slot), so `21.2R3 < 21.2R3-S1 < 21.2R3-S9 < 21.2R4`.
- Versions that cannot be encoded (dates, git hashes, build IDs; about 0.5% of stored versions) fall back to package-name matching with `approximateMatch: true`.

### Large result sets are paginated in memory

A search loads every matching row, deduplicates, then applies `limit`/`offset`. This is fine for most packages, but products with thousands of CPE entries (`openssl`, `linux_kernel`) are slower and use more memory.

## Linux distributions

### RHEL / Oracle Linux module streams

Module streams are separated using the OVAL module criterion (see [data-sources.md](data-sources.md#red-hat)). Some advisories have no such criterion. For those, only `nodejs`, `postgresql`, `httpd` and the `mysql`/`mariadb`/`php` families get a fallback lower bound. Other products that mix modular and non-modular rows (`golang`, `podman`, `libvirt`, `qemu-kvm`, ...) can still match a fix from a different stream.

### Red Hat VEX bounds use the newest stream's fix

A RHEL build whose release carries no minor-release tag (`el9_8`), such as a GA build (`-13.el9`) or a module build, is compared with the newest fix across release streams, so one fixed only in an older stream (EUS, say) is still reported. Every RHEL 10 fixed row is bounded the same way (10.0.Z when 10.2 also has a fix). A build that does carry the tag is judged against its own stream's fix; see [data-sources.md](data-sources.md#red-hat). Unfixed rows imported before this change have no per-stream fixes until the next Red Hat VEX import.

### RHEL 10 fixed versions can lag

RHEL 10 fixes come from Red Hat's VEX data, which is sometimes not updated after an advisory ships. Measured in October 2026, about 0.2% of RHEL 10 (CVE, package) pairs had an older fix or no fix in VEX compared with Red Hat's CSAF advisories.

### Oracle Linux: UEK and stock-kernel builds are told apart by the `uek` in the release

A UEK fix (`5.15.0-100.76.15.el8uek`) applies only to a UEK build, and a stock-kernel fix only to a stock build, because both kernels ship some packages under the same name (`bpftool` on Oracle Linux 8 and 9, `perf` and `python-perf` on 7). A version that shows no distribution release (`5.15.0`, a package entered by hand) keeps the plain comparison, so a stock `bpftool` entered as a bare version still matches UEK fixes.

### Oracle Linux has no unfixed CVE data

Oracle's OVAL feed only lists CVEs that have a fix. Oracle publishes CSAF VEX, but without a bulk archive or a documented product ID scheme, so it is not imported. Unfixed CVEs on Oracle Linux are not reported, and Oracle Linux results carry no `fixStatus`.

### Unfixed CVEs on AlmaLinux and Rocky Linux are Red Hat's judgement

AlmaLinux and Rocky Linux publish only fixed vulnerabilities. Unfixed ones are reported from Red Hat's data for the same RHEL major, as a best-effort proxy: a result found only this way carries `source: "red-hat"` or `"advisory-redhat-vex"`, never the distro's own source. Where a rebuild differs from RHEL, Red Hat's judgement may not hold for it (see [data-sources.md](data-sources.md#commands); `pnpm validate:almalinux-redhat` measures the agreement).

### Module streams on AlmaLinux and Rocky Linux

An installed RPM does not say which module stream it is from. heretix-api reads it from the version, which works for packages versioned like their stream (php, nodejs and its npm, postgresql, mariadb, nginx, ruby). For the others (podman, most perl modules) the fixes of every stream are compared, so a fix of a newer stream can be reported for a build of an older one.

### Unfixed CVEs on Alpine

Alpine's data only lists fixed vulnerabilities, so unfixed ones are not reported.

### Fix status coverage

`fixStatus` comes from Red Hat VEX (RHEL 8, 9 and 10), the Debian security tracker, the Ubuntu CVE Tracker (20.04, 22.04, 24.04 and 26.04) and Check Point (release lines out of support). Debian 11 is not in the Debian tracker's export, and an Ubuntu Pro (ESM) record carries no status, since the tracker keeps Pro's apart. Every other result returns `null`.

## Vendor advisories

### Ivanti advisories are found by article name

The Ivanti fetcher takes the articles of the hub.ivanti.com sitemap whose name contains `Security-Advisory` (about 90). An advisory published under another name is not found, except for the older ones that are kept as data (see [Ivanti](data-sources.md#ivanti)). The Pulse Secure bulletins from 2018 and earlier (`SA40xxx` to `SA43xxx`, about 46) are not imported. The January 2024 patches only cover the release trains Ivanti patched; an older, unpatched train is not reported. Ivanti has no feed or API for its advisories, so a change to the site's layout can break the fetch; the job then fails rather than importing nothing.

### NetScaler bulletins are read for the ADC and Gateway line only

The NetScaler source reads the ADC / Gateway / Console bulletins of 2022 and later, found by the name of the article. Older ones (the 2019-2021 Citrix ADC and SD-WAN WANOP bulletins) and the other Citrix products are not read, so a NetScaler CVE from before 2022, or one whose bulletin is not published yet, has no NetScaler advisory. The CVE-record ranges that would cover it are not stored for NetScaler, because they read the branch and the build as one version (see [NetScaler](data-sources.md#netscaler)).

### Windows Server: what a build number cannot tell

Windows Server findings come from comparing a server's OS build with the build of the update that fixes each CVE (see [Microsoft (Windows Server)](data-sources.md#microsoft-windows-server)). Some things that comparison cannot see:

- **CVEs fixed before March 2021.** MSRC's documents give fix builds only from March 2021, so earlier CVEs are not imported. A server that has missed them has also missed every later update, which are reported, so it is still flagged as behind; it is just the older CVEs, such as Zerologon (CVE-2020-1472), that are not listed by name.
- **Hotpatch servers.** A server on the hotpatch track (Azure Edition, or Windows Server 2025 with hotpatch) runs lower build numbers than the regular update in its hotpatch months. The bounds come from the regular updates, so a queried build is read as a hotpatch server's only when it is a known hotpatch build that no regular update has: then each CVE is fixed once the build reaches its hotpatch fix ([Microsoft (Windows Server)](data-sources.md#microsoft-windows-server)). A fully updated Windows Server 2025 at the hotpatch build `10.0.26100.33917` went from 749 findings to 10. A hotpatch build that is also a regular build number (they coincide in some months) cannot be told from a regular server's, and keeps the regular comparison, so such a server is still reported as missing the fixes of that hotpatch month.
- **Roles the server does not run.** MSRC lists the CVEs of optional server roles (DNS Server, DHCP Server, AD FS, NPS, Routing and Remote Access, ...) under the OS product itself, so a server is reported as missing their fixes whether or not it has the role. The fix is the same cumulative update either way, but such a CVE cannot be exploited on a server without the role. The finding names the features the role needs (`requiresFeatures`), so a client that knows the server's installed features can set it aside; heretix-api itself does not know them and reports it. Only roles with a tag of their own are named: a CVE in Hyper-V, AD DS, Failover Cluster, Print Spooler, SMB, Remote Desktop, WebDAV or iSCSI carries no `requiresFeatures` and applies to every server.
- **Fixes that are not updates.** CVEs fixed only by a setting (such as the opt-in CVE-2013-3900) are not reported, and neither are ADV advisories.
- **Other Microsoft software on the server.** Other Microsoft products (SharePoint, the SQL Server tools and drivers, and the like) are serviced by their own updates and are not imported; only the OS, the .NET Framework, Exchange Server and the SQL Server database engine are.
- **Exchange Server outside the cumulative updates on record.** MSRC publishes a fix only for the cumulative updates it still supports (Exchange 2016 and 2019 ended support in October 2025), so a server on an older one has no row to match. The batch search flags it in `coverage.unknownBuild`; the result list alone would read as no vulnerabilities. SQL Server 2012 and 2014 are flagged the same way.
- **Exchange Server has not been checked on a real server.** Its builds match MSRC's documents ([ACCURACY.md](../ACCURACY.md#boundary-value-sweep-microsoft)), but heretix-cli's detection of it has only been tested against an emulated installation.
- **.NET Framework is judged by its highest file version.** Its fix builds are file versions, and an update changes only some of the runtime's files, so a server is compared by the highest version among them. A file replaced by something other than a .NET update (a hand-copied DLL) could make the server look patched.
- **Releases out of support.** Windows Server 2012 / 2012 R2 and older are not imported at all, nor are Windows 10 and 11, so they return no findings. The search flags them in `coverage.unknownBuild`.

### Sophos advisories have no version ranges

Sophos detail pages expose no structured version data, so only CVE IDs and severity are imported. Version searches do not return Sophos results; look up the CVE by ID instead.

### Check Point rows without a fixed take

For `All`, `Details in SK` and `Take N or below` rows on supported release lines, the feed states no fixed take. It is read from the sk article when the article names exactly one take for the line in one of its four usual wordings ([Check Point](data-sources.md#check-point)); otherwise the row reports no `fixedVersion`. Release lines that use other numbering are not imported: Harmony Endpoint `E8x.x`, SmartConsole builds and Quantum Spark / Spark Firewall firmware (`Prior to R80.20.02`, `R81.10.16 and below`, and bare numbers on `R81.10.X`). The job's result counts what it left out, by reason.

### Broadcom legacy advisories

Older Broadcom/VMware advisories use a table without a fixed-version column and are not parsed.

### PAN advisories with an empty product tree

Some pre-2013 Palo Alto Networks CSAF documents reference products that their own `product_tree` does not define. They have no version data and are not imported.
