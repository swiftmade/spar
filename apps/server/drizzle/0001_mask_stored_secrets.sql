-- Written by hand: only data changes. The scanner now masks secrets before it reports anything, but findings stored
-- earlier hold what it saw: the start of a public .env, for one. Open ones are replaced by the next check, fixed ones
-- never are. What was seen goes, from the evidence and from the texts it was put into; the longest first, since one
-- can start like another. It removes more than the scanner masks, because SQL cannot tell a secret from the rest.
--
-- Of the addresses that can hold a secret (of insecure content, of where https redirects to, and of a Supabase schema)
-- only the site stays. A host ends at the first / ? or #; rtrim() finds its last @, which ends the user name and password.
UPDATE `findings` SET `details` = (
  WITH RECURSIVE
    seen AS (
      SELECT row_number() OVER (ORDER BY length(atom) DESC) AS n, fullkey AS path, atom AS value,
        CASE WHEN key IN ('BodyPreview', 'Context', 'Raw') THEN '[removed: it may have held secrets]'
        ELSE (
          SELECT scheme || substr(host, length(rtrim(host, replace(host, '@', ''))) + 1) || '/…' FROM (
            SELECT scheme, substr(rest, 1, instr(replace(replace(rest, '?', '/'), '#', '/') || '/', '/') - 1) AS host FROM (
              SELECT substr(atom, 1, instr(atom, '://') + 2) AS scheme, substr(atom, instr(atom, '://') + 3) AS rest
            )
          )
        ) END AS clean
      FROM json_tree(`findings`.`details`, '$.evidence')
      WHERE type = 'text' AND atom <> '' AND (key IN ('BodyPreview', 'Context', 'Raw')
        OR (key IN ('URL', 'ProbeURL', 'HTTPSFinalURL') AND atom LIKE '%://%'
          AND `findings`.`tool` IN ('spar-scan:transport.mixed-content', 'spar-scan:transport.https', 'spar-scan:supabase.open-schema')))
    ),
    cleaned(n, details) AS (
      SELECT 0, `findings`.`details`
      UNION ALL
      SELECT s.n, json_replace(
        json_set(c.details, s.path, s.clean),
        '$.message', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.message') ELSE replace(json_extract(c.details, '$.message'), s.value, s.clean) END,
        '$.why', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.why') ELSE replace(json_extract(c.details, '$.why'), s.value, s.clean) END,
        '$.fix', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.fix') ELSE replace(json_extract(c.details, '$.fix'), s.value, s.clean) END,
        '$.aiPrompt', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.aiPrompt') ELSE replace(json_extract(c.details, '$.aiPrompt'), s.value, s.clean) END
      )
      FROM cleaned c JOIN seen s ON s.n = c.n + 1
    )
  SELECT details FROM cleaned ORDER BY n DESC LIMIT 1
)
WHERE `tool` LIKE 'spar-scan:%' AND json_valid(`details`);
--> statement-breakpoint
-- Pentests kept what templates extracted, which for some is a password. Which ones is no longer known, so only the
-- harmless kind stays: names and versions, on results that are for information. Requests go, since any part of one can
-- hold a secret; addresses lose their query, user name and password.
UPDATE `pentests` SET `results` = (
  SELECT json_group_array(json_replace(r.value,
    '$.found', json(CASE WHEN json_extract(r.value, '$.severity') IN ('critical', 'high', 'medium') THEN '[]'
      ELSE (SELECT json_group_array(f.value) FROM json_each(r.value, '$.found') f WHERE f.value NOT LIKE '%=%' AND f.value NOT LIKE '%:%') END),
    '$.request', NULL,
    '$.at', (
      SELECT scheme || substr(host, length(rtrim(host, replace(host, '@', ''))) + 1) || path FROM (
        SELECT scheme, substr(rest, 1, instr(rest || '/', '/') - 1) AS host, substr(rest, instr(rest || '/', '/')) AS path FROM (
          SELECT substr(url, 1, instr(url, '://') + 2) AS scheme, substr(url, instr(url, '://') + 3) AS rest FROM (
            SELECT substr(at, 1, instr(replace(at, '#', '?') || '?', '?') - 1) AS url FROM (SELECT json_extract(r.value, '$.at') AS at)
          )
        )
      )
    )
  )) FROM json_each(`pentests`.`results`) r
)
WHERE json_valid(`results`) AND json_type(`results`) = 'array';
--> statement-breakpoint
UPDATE `findings` SET `details` = json_replace(`details`, '$.foundAt', (
  SELECT scheme || substr(host, length(rtrim(host, replace(host, '@', ''))) + 1) || path FROM (
    SELECT scheme, substr(rest, 1, instr(rest || '/', '/') - 1) AS host, substr(rest, instr(rest || '/', '/')) AS path FROM (
      SELECT substr(url, 1, instr(url, '://') + 2) AS scheme, substr(url, instr(url, '://') + 3) AS rest FROM (
        SELECT substr(at, 1, instr(replace(at, '#', '?') || '?', '?') - 1) AS url FROM (SELECT json_extract(`findings`.`details`, '$.foundAt') AS at)
      )
    )
  )
))
WHERE `tool` = 'nuclei' AND json_valid(`details`) AND json_type(`details`, '$.foundAt') = 'text';
