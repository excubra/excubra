-- What a person saw when they acknowledged a finding: its severity, its worst
-- score and what was being exploited. An acknowledgement covers that and not
-- more; a finding that got worse since is open again (ADR-0018 §4). For the
-- acknowledgements that exist, what the finding says today counts as seen.
ALTER TABLE acks ADD COLUMN basis TEXT NOT NULL DEFAULT '';
UPDATE acks SET basis = COALESCE((
  SELECT json_object(
    'severity', f.severity,
    'score', COALESCE(json_extract(f.evidence, '$.max_score'), json_extract(f.evidence, '$.worstCVSS'), 0),
    'exploited', json(COALESCE(json_extract(f.evidence, '$.exploited'), '[]')),
    'kev', COALESCE(json_extract(f.evidence, '$.kev'), 0))
  FROM findings f WHERE f.id = acks.target_id AND json_valid(f.evidence)), '')
WHERE kind = 'finding';
