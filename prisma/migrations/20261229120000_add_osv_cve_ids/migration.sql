-- AlterTable
ALTER TABLE "OSVVulnerability" ADD COLUMN     "cveIds" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- Fill it for the records already stored, as listedCveIds() (osv-fetcher.ts) does at import:
-- every CVE an AlmaLinux or Rocky Linux advisory lists.
UPDATE "OSVVulnerability" v
SET "cveIds" = listed.ids
FROM (
  SELECT r.id, array_agg(DISTINCT c.cve ORDER BY c.cve) AS ids
  FROM "OSVVulnerability" r
  CROSS JOIN LATERAL (VALUES (r."rawData"->'aliases'), (r."rawData"->'upstream'), (r."rawData"->'related')) AS field(value)
  CROSS JOIN LATERAL jsonb_array_elements_text(
    CASE WHEN jsonb_typeof(field.value) = 'array' THEN field.value ELSE '[]'::jsonb END
  ) AS c(cve)
  WHERE r."osvId" ~ '^(AL|RL|RX)[SBE]A-' AND c.cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
  GROUP BY r.id
) listed
WHERE v.id = listed.id;

-- A CVE that only such an advisory names has no master row yet.
INSERT INTO "Vulnerability" (id, "cveId", "updatedAt")
SELECT gen_random_uuid()::text, listed.cve, CURRENT_TIMESTAMP
FROM (SELECT DISTINCT unnest("cveIds") AS cve FROM "OSVVulnerability") listed
ON CONFLICT ("cveId") DO NOTHING;

-- CreateIndex
CREATE INDEX "OSVVulnerability_cveIds_idx" ON "OSVVulnerability" USING GIN ("cveIds");
