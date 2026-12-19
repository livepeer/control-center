-- Run against the existing Control Center database before upgrading.
-- An empty result means there are no app name collisions.
WITH relevant_revisions AS (
 SELECT r.app_name, r.revision_id, convert_from(r.canonical, 'UTF8')::jsonb AS definition
 FROM lpcc.app_revisions r JOIN lpcc.app_revision_state s USING(revision_id)
 WHERE s.retired_at IS NULL
  OR EXISTS (
   SELECT FROM lpcc.machine_app_requests q JOIN lpcc.machines m USING(node_id)
   WHERE q.revision_id=r.revision_id AND q.intent->>'desired'='present'
  )
  OR EXISTS (
   SELECT FROM lpcc.machine_app_heads h JOIN lpcc.enrollments e USING(node_id)
   WHERE h.revision_id=r.revision_id AND e.removal_ack_at IS NULL
   AND (h.intent->>'desired'='present' OR NOT EXISTS (
    SELECT FROM lpcc.machine_app_completions c
    WHERE c.node_id=h.node_id AND c.revision_id=h.revision_id AND c.generation=h.generation AND c.phase='removed'
   ))
  )
), names AS (
 SELECT name AS app_name, NULL::uuid AS revision_id, lower(name) AS normalized_name
 FROM lpcc.apps
 UNION ALL
 SELECT app_name, revision_id, lower((app->>'name') COLLATE "C") AS normalized_name
 FROM relevant_revisions CROSS JOIN LATERAL jsonb_array_elements(definition->'apps') AS entry(app)
)
SELECT 'app_name_collision' AS conflict, normalized_name,
 array_agg(DISTINCT app_name ORDER BY app_name) AS owners,
 COALESCE(array_agg(DISTINCT revision_id ORDER BY revision_id) FILTER (WHERE revision_id IS NOT NULL), ARRAY[]::uuid[]) AS revisions
FROM names GROUP BY normalized_name HAVING count(DISTINCT app_name) > 1
UNION ALL
SELECT 'repeated_app_name', normalized_name, ARRAY[app_name], ARRAY[revision_id]
FROM names GROUP BY normalized_name, app_name, revision_id HAVING count(*) > 1
ORDER BY normalized_name, conflict, owners, revisions;
