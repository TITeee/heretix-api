# Operations

## Setup

### Docker (recommended)

Follow the [quick start in the README](../README.md#quick-start). On every start the container applies schema migrations and pending [backfills](#one-time-backfills) before starting the server.

Run import and backfill scripts inside the `app` container:

```bash
docker compose exec app pnpm import:osv update npm
docker compose exec app pnpm migrate:all
```

### Native

Requires Node.js 22, pnpm and PostgreSQL 15 or later.

1. Get the code and install dependencies:
   ```bash
   git clone https://github.com/TITeee/heretix-api.git
   cd heretix-api
   pnpm install
   ```
2. Prepare PostgreSQL 15 or later (`createdb vulndb`). A managed instance such as RDS, Supabase or Neon works too (see [TLS to the database](#tls-to-the-database)).
3. Copy `.env.example` to `.env` and fill it in (see [below](#environment-variables)).
4. Apply migrations: `pnpm db:migrate`, then `pnpm build && pnpm migrate:all`.
5. Start the server: `pnpm dev` (auto-reload) or `pnpm build && pnpm start`.
6. Load data as in [the README's step 3](../README.md#3-load-data). The dashboard works the same when run from source; the commands (`pnpm import:nvd full`, `pnpm import:osv ecosystem <name>` and so on) do the same without it, in place of the `docker compose exec` commands.

`pnpm import:*` and `pnpm migrate:*` run the compiled `dist/` output. Rebuild after changing code, or run the TypeScript directly with `pnpm exec tsx src/scripts/<script>.ts ...`.

## Environment variables

```env
DATABASE_URL="postgresql://postgres:password@localhost:5432/vulndb?schema=public"
PORT=5000
NODE_ENV=development        # "production" in production
API_KEY=your-api-key-here   # Required. Requests without a matching x-api-key get 401
ADMIN_API_KEY=              # Required for the dashboard and the job endpoints, which take only this key (401 when unset)
TRUST_PROXY=                # Optional. Address(es) of a reverse proxy in front, comma-separated, CIDR allowed (default: none)
ALLOWED_ORIGINS=            # Optional, comma-separated browser origins allowed to read responses (default: none)
DATABASE_POOL_MAX=20        # Optional. Postgres connection pool size
RATE_LIMIT_MAX=1200         # Optional. Requests per client address per minute, over 429 (0 = off). /health, the dashboard page and requests with ADMIN_API_KEY are never limited
RATE_LIMIT_BATCH_MAX=30     # Optional. Batch searches per client address per minute (0 = only the limit above)
BATCH_SEARCH_MAX_CONCURRENT=2  # Optional. Batch searches running at once; more get 429 (0 = no cap)
BATCH_SEARCH_TIMEOUT_MS=300000  # Optional. A batch search still running after this is answered 503 and its slot freed (0 = no limit)
JOB_MAX_CONCURRENT=2        # Optional. Collection jobs running at once; the rest wait as "queued"
JOB_MAX_HEAVY=1             # Optional. Of those, memory-heavy jobs (EPSS, CNA, Red Hat OVAL and VEX, the full load of an OSV ecosystem, Wordfence) running at once
JOB_MAX_OLD_SPACE_MB=3072   # Optional. Heap limit of each job process
JOB_DATABASE_POOL_MAX=5     # Optional. Postgres connection pool of each job process
NVD_API_KEY=                # Optional. NVD rate limit 10 → 50 requests/min
CISCO_CLIENT_ID=            # Required for the Cisco import (openVuln API)
CISCO_CLIENT_SECRET=
WORDFENCE_API_KEY=          # Required for the Wordfence import (WordPress). Free; your own, not to be shared
```

Generate each key with `openssl rand -hex 32`; a key shorter than 32 characters is logged as a warning at startup, and so is an `ADMIN_API_KEY` equal to `API_KEY`. `API_KEY` sits on every client (heretix-management, heretix-cli), so it only searches: running and switching jobs and the dashboard's data take `ADMIN_API_KEY`.

`TRUST_PROXY`: behind a TLS reverse proxy every request comes from the proxy's address, and the per-address limits below would count all clients as one. Set it to the proxy's address so they read the client from `X-Forwarded-For`. Leave it unset without a proxy: a client could otherwise pick its own address with that header. Setup, with Caddy and nginx examples: [tls-proxy.md](tls-proxy.md).

`ALLOWED_ORIGINS` only affects browsers. Server-to-server callers such as heretix-cli are unaffected.

The limits are a backstop, not a way to tell callers apart: heretix-management reaches the API from one address with one shared key. A batch search keeps the server's one JS thread busy for seconds (about 12 s for 1,000 packages with many findings each), and a single search issued meanwhile waited 1.4 s instead of 2 ms, so the number of batches running at once is capped rather than queued. A batch whose caller has gone away is dropped at the next chunk of 20 packages.

## Scheduler

Jobs are defined in [src/jobs/registry.ts](../src/jobs/registry.ts) and registered on startup. Times are UTC.

| Job (`source`) | Schedule | Enabled by default | First load |
|---|---|---|---|
| `nvd` (changes since last run) | Every 2 hours | ✅ | **Load** on the dashboard (several hours; carries on after a failure) |
| `kev` | Every 4 hours (:00 UTC) | ✅ | Run is enough |
| `epss` | Daily 10:00 | ✅ | Run is enough |
| `osv-<ecosystem>` (one per added ecosystem) | Daily 08:00 | | *Add and load* on the dashboard (it also switches the job on) |
| `debian-source-packages` | Weekly, Sunday 07:00 | | Run is enough |
| `debian-tracker` | Daily 07:15 | | Run is enough |
| `ubuntu-tracker` | Daily 07:45 | | Run is enough. Needs `git` (in the Docker image) and a few minutes: it clones a 220 MB repository |
| `advisory-fortinet` / `-pan` / `-cisco` / `-oracle-linux` | Daily 11:00 / 11:15 / 11:30 / 11:45 | | Run is enough. `advisory-cisco` needs `CISCO_CLIENT_ID` and `CISCO_CLIENT_SECRET` |
| `advisory-sophos` / `-sonicwall` / `-oracle-cpu` | Daily 12:00 / 12:15 / 12:30 | | Run is enough |
| `advisory-broadcom` / `-redhat-rhel9` / `-redhat-rhel8` / `-splunk` | Daily 13:00 / 13:15 / 13:30 / 13:45 | | Run is enough |
| `advisory-apache` / `-zabbix` / `-tomcat` / `-nginx` | Daily 14:00 / 14:15 / 14:30 / 14:45 | | Run is enough |
| `advisory-redhat-vex` | Daily 15:00 | | Run is enough |
| `cna` (CVE Records and CISA SSVC) | Every 4 hours (:30 UTC) | | **Load** on the dashboard: the first run downloads a bundle of about 650MB (about 9 minutes, 1.4GB of temporary disk); after that a Run reads what changed since a day before the last run |
| `advisory-checkpoint` / `-ivanti` / `-citrix` | Daily 16:00 / 16:30 / 16:45 | | Run is enough. `advisory-ivanti` renders about 90 pages in a headless browser and takes 10 to 15 minutes; `advisory-citrix` reads about 20 pages over plain HTTP in under a minute |
| `advisory-wordfence` | Daily 17:00 | | Run is enough. Needs `WORDFENCE_API_KEY` (free, your own: see [data-sources.md](data-sources.md#wordfence-wordpress)); reads the whole feed, about 180 MB, each run |
| `advisory-microsoft` | Daily 18:30 | | **Load** on the dashboard: it reads all the MSRC documents since March 2021 (about 68) in about 3 minutes; after that a Run reads only the documents revised in the last 7 days and the latest month |

**First load.** A Run on a source that reads only changes (NVD, OSV, CVE Records, Microsoft) that was never loaded does the full import itself; the button then says **Load**. The schedule skips such a source until it is loaded, because a load can take hours (NVD) or download a large file (CVE Records, about 600 MB) and is a person's call. After that a Run is the schedule's delta. A full load of an OSV ecosystem or of CVE Records counts as a heavy job (see `JOB_MAX_HEAVY`). Switching a job on is separate from running it: a new job is Off until switched on, and Run works either way. **Full reload.** A source that is loaded already has a **Full reload** button (NVD, OSV, CVE Records, Microsoft). It runs the full import again over what is stored, behind a confirmation, and deletes nothing first, so searches keep working while it runs (NVD takes hours, CVE Records about 9 minutes). Use it after an upgrade that changes how a source's records are read: the schedule only reads what changed, so records read before are not read again by itself. For example, after an upgrade that reads more of the CVE Records, press it on `cna`. The same is `POST /api/v1/jobs/:source/run?full=true`. To start a source over after emptying its tables, use the command (`docker compose exec app pnpm import:...`, after `pnpm build` when running from source).

Switch jobs on and off with the dashboard's On/Off toggle or `PATCH /api/v1/jobs/:source` (see [api.md](api.md#jobs)). On a fresh install only NVD, KEV and EPSS are enabled. The other jobs are high-volume scrapers, so switch on just the ones you need. An OSV ecosystem job appears once you add the ecosystem on the dashboard (*Add and load*) or import it with the command.

An existing install may have more jobs enabled; check the dashboard and switch off the ones you do not need.

The setting is stored in `JobConfig` and checked when the job fires, so a change takes effect without a restart. A job can be run manually whether or not it is enabled.

Each job run is recorded in `CollectionJob`: status, counts, error message, peak memory (`metadata.peakMemoryMb`), and the start from which the next delta run is counted. NVD and CVE Records read from a day before the last completed run began, so what changed while it ran is not missed and a record that failed is tried again. OSV compares each record with the stored copy instead.

### When a job fails instead of completing

A run that brought nothing, or only part of what the source has, is recorded as **failed** with the reason, never as a completed run with a small count, which looks like a quiet day. What was there before is kept: a failed run deletes and clears nothing, and the next delta run counts from the last completed one.

| Job | Fails when |
|---|---|
| Vendor advisories (`advisory-*`) | the fetch returned no advisories, or as many items failed to fetch as were read (the ones read are still imported). Fewer failed items show as a warning count beside the status |
| `kev` | the catalog is empty, or holds fewer entries than it says it has. The KEV flags are kept |
| `epss` | the API returns no scores, or an empty page before its stated total |
| `cna` | GitHub lists no cvelistV5 releases, releases since the last run carry no delta bundle, or the last completed run is more than 30 days ago (press **Full reload**) |
| `osv-*` | the bucket is missing (404) or no longer updated |
| `debian-tracker`, `ubuntu-tracker` | the tracker yields no entries |
| `debian-source-packages` | a Sources index cannot be fetched (a component the suite does not publish is skipped), a release has no source packages, or OSV has a Debian release newer than any codename the API knows. The other releases are still refreshed |

### Job processes

Every job runs in a process of its own, started by the API process ([src/jobs/runner.ts](../src/jobs/runner.ts)). A job that blocks for seconds, fails in an unexpected way or runs out of memory therefore stops only its own process: searches keep answering, and the job's row says what happened (`Job process crashed, most likely out of memory (heap limit 3072 MB ...)`). Before, jobs ran inside the API process, and a search could wait up to 14 seconds during the EPSS import.

At most `JOB_MAX_CONCURRENT` jobs run at once (2), and of those at most `JOB_MAX_HEAVY` (1) of the jobs that hold a large dataset in memory (EPSS, CNA, the Red Hat OVAL and VEX imports, and the full load of an OSV ecosystem). A job waiting for a slot shows as **queued** on the dashboard; a Run while it is queued or running is refused. With the defaults, jobs use at most about one 3GB heap plus a light job beside it; raise the limits only with the memory to match, since two heavy jobs together approach 6GB.

The `pnpm import:*` commands run outside the job runner, with the same heap limit of 3072 MB. `JOB_MAX_OLD_SPACE_MB` does not change theirs: for another limit, run the script itself (`node --max-old-space-size=4096 dist/scripts/import-osv.js ecosystem npm`).

Each job process opens its own connections to PostgreSQL (`JOB_DATABASE_POOL_MAX`, 5), so the most in use is the API's `DATABASE_POOL_MAX` plus `JOB_MAX_CONCURRENT` times that.

On shutdown, waiting jobs are dropped and running ones stopped, each recorded on its row (`Not started: the API was shutting down`, `Interrupted: ...`). A row left `queued` or `running` by a process that was killed outright is marked as failed on the next start. An interrupted job did not record its delta cursor, so its next run picks up the same changes again.

## One-time backfills

When a fix needs to correct rows that were written before it existed, it ships as a `src/scripts/migrate-*.ts` script. Each script is idempotent.

```bash
pnpm migrate:all        # run every pending backfill the server waits for
pnpm migrate:all --background  # run the pending migrate-background-* ones
pnpm migrate:<name>     # run one, e.g. after investigating a failure
```

`migrate:all` runs every `dist/scripts/migrate-*.js` (except `migrate-background-*`) that is not yet recorded in `DataMigration`. The Docker entrypoint runs it on every start, after `prisma migrate deploy` and before the server starts. The API therefore does not answer until pending backfills finish. Most take seconds, but some scan every OSV record and take several minutes on a full database (e.g. `migrate-backfill-distro-priority` ~8.5 minutes on ~430k records). Allow for this in orchestrator start-up timeouts and health checks.

A backfill that takes longer than that is named `migrate-background-*`. The entrypoint starts the server first and runs those beside it (`migrate-all --background`), so the API is up while they run. Until one finishes, rows it has not reached still carry the old values and the matching searches give the old answers; a failure is logged and the script runs again on the next start. Add such a script by naming it `migrate-background-<name>.ts`.

## Database

```bash
pnpm db:migrate    # apply Prisma migrations
pnpm db:studio     # browse the database at http://localhost:5555
```

### TLS to the database

The connection is unencrypted unless `DATABASE_URL` asks for TLS. For a database on another host, add one of these to it:

| Option | Encrypted | Certificate checked |
|---|---|---|
| `?sslmode=verify-full` | yes | yes, against the public CAs |
| `?sslmode=verify-full&sslrootcert=/path/to/ca.pem` | yes | yes, against that CA, for a provider with a CA of its own (RDS) |
| `?sslmode=no-verify` | yes | no: whoever sits in between can read along |

- `sslmode=require` and `prefer` mean the same as `verify-full` here, unlike in `psql`. When the certificate cannot be checked or the server has no TLS, connecting fails. It never falls back to an unencrypted connection.
- With Docker, `sslrootcert` is a path inside the container, so mount the file there.
- `pnpm db:migrate`, and the migrations the container runs at startup, connect with Prisma's own rules: they encrypt when the server can, but do not check the certificate.

Characters such as `@`, `/`, `#` and `%` in the user name or password must be percent-encoded: `p@ss` is written `p%40ss`.

### Memory

PostgreSQL keeps recently read data in `shared_buffers`, 128MB unless configured. That is small next to what one search can read: a batch search for an RHEL 9 host with two kernels installed (523 packages) reads about 1.1GB, mostly the kernel's 10,000 Red Hat rows per package. What `shared_buffers` cannot hold is read again through the operating system's file cache, which is fast while the files are still cached (8 s for that batch) and slow once other programs have pushed them out: the same batch then took 171 s, most of it waiting for the disk.

The Compose file sets `shared_buffers` to 1GB. Change it with `POSTGRES_SHARED_BUFFERS` in `.env` (for example `2GB`), up to about a quarter of the server's memory, and restart the database (`docker compose up -d db`). For a PostgreSQL you run yourself, set it in `postgresql.conf` or with `ALTER SYSTEM SET shared_buffers = '1GB';`, then restart PostgreSQL; `SHOW shared_buffers;` shows the value in use.

### Indexes Prisma does not manage

The name suggestions (`/vulnerabilities/suggest`) match a prefix on `lower(name)`. Unless the database uses the `C` collation, a plain index cannot serve `LIKE 'x%'`, so migration `20261010150000_add_lowercase_prefix_indexes` adds `lower(...) text_pattern_ops` indexes on `NVDAffectedPackage` (`packageName`, `vendor`), `OSVAffectedPackage` (`packageName`) and `CnaAffectedProduct` (`product`). Prisma's schema cannot express an expression index and ignores one when it compares the database with `schema.prisma`, so they do not appear there and `prisma migrate dev` leaves them alone. They take a few seconds per million rows to build and hold a write lock on their table meanwhile, so the first start after the upgrade builds them before any import runs. A second migration, `20261010150100_analyze_prefix_search_tables`, analyzes the three tables: until a table is analyzed the planner ignores the new indexes. Without the indexes the suggestions still work, only slowly (two to five seconds on a database with millions of rows).

## Backup and rebuild

heretix-api's database holds public data only, so it is not backed up: after a lost disk or a move to a new server, it is rebuilt by loading the sources again. What has to be kept is small:

- **`.env`**: `API_KEY` (heretix-management and heretix-cli are set up with it), `ADMIN_API_KEY` and `POSTGRES_PASSWORD`. A new `API_KEY` works too, but every client then needs it.
- **Which jobs are on.** Note them, or save the list now and then:

  ```bash
  docker compose exec db psql -U postgres -d heretix -c 'SELECT source, enabled FROM "JobConfig" ORDER BY source'
  ```

### Rebuilding

1. **Pause automatic scans in heretix-management first** (Settings → Vulnerability API → Pause Automatic Scans). Until the loads have finished, a scan finds alerts gone: their grace period starts, and after about three days they are closed. heretix-management warns about an ecosystem with no data at all and leaves its alerts alone, but it cannot tell a partly loaded one.
2. Start heretix-api with an empty database (on a new server, as in the [quick start](../README.md#quick-start); on the old one, `docker compose down -v` deletes the data first) and load what you had, as in [step 3](../README.md#3-load-data): NVD (several hours), KEV and EPSS after it, each OSV ecosystem, and the other sources you had switched on.
3. Wait until every row of the dashboard shows `completed`.
4. **Resume automatic scans** in heretix-management. The next scan brings the alerts up to date.

A database copy (`pg_dump`) is a few GB and saves the hours of loading. If that matters more to you than the disk space, back it up the way heretix-management's `scripts/backup.sh` does, with `-d heretix`; a restored copy then catches up on its next scheduled runs. Pause scans while it does, as above.

## Troubleshooting

**`unable to verify the first certificate`, `self-signed certificate` or `The server does not support SSL connections`** when connecting to the database: `DATABASE_URL` asks for TLS (`sslmode`). See [TLS to the database](#tls-to-the-database).

**`P1001: Can't reach database server`**: check `DATABASE_URL`, check that PostgreSQL is running, and check firewall / security group rules.

**Searches answer 500 with `could not resize shared memory segment ... No space left on device` in the API log**: the database container's `/dev/shm` is full. Docker gives a container 64MB, and PostgreSQL uses it for the working memory of parallel queries, which several large searches at once can exhaust. The Compose file sets `shm_size: 256mb` on the database; if you run the container another way, give it at least that (`--shm-size=256m`), then restart it.

**The first search after a quiet period is slow, or a client times out on a large batch** (heretix-management: `heretix-api batch search did not answer within ...`): the database is reading from disk. Raise `shared_buffers` (see [Memory](#memory)); a second run of the same search is fast because the data is then cached.

**Migration errors on a development database**: `pnpm prisma migrate reset` drops and recreates it; then re-run `pnpm db:migrate`. Never run this against production.

**A source shows no data**: check that its job is enabled on the dashboard and has completed at least once. A source that says *not loaded* needs its first **Load** (OSV: *Add and load*; see [data-sources.md](data-sources.md#osv)).

**An import command seems to ignore a code change**: `pnpm import:*` runs `dist/`. Run `pnpm build` first.
