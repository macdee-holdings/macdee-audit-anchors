-- Export of the sealed audit rows for verify-anchors.mjs. Read-only; run as sales_reporting.
-- Timestamps are written in the canonical UTC form (six fractional digits).
SELECT coalesce(json_agg(r ORDER BY r.seq), '[]') FROM (
  SELECT a.seal_seq AS seq, a.id::text AS id,
         to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at,
         a.actor_user_id::text AS actor_user_id, a.request_id, a.action, a.table_name, a.record_id,
         a.old_values, a.new_values, a.pii, a.pii_salt, a.pii_hash, a.reason,
         a.seal_seq::text AS seal_seq, a.prev_hash, a.row_hash
  FROM app.audit_logs a WHERE a.seal_seq IS NOT NULL
) r;
