#!/usr/bin/env node
/* global process, console */
// Standalone audit verifier for the MacDee Sales anchors repository (Stage 1 task 8.4).
// No dependencies; it trusts nothing stored in the database. It recomputes every audit row
// hash (macdee-audit-v1) and every chain link from an export of the audit rows, and checks
// every anchor in ./anchors/<environment>/ against those rows and against each other.
//
// 1. Export the sealed audit rows with READ-ONLY credentials (sales_reporting), or from a backup:
//    psql "$REPORTING_DATABASE_URL" -At -f export-audit-rows.sql > rows.json
// 2. Run:  node verify-anchors.mjs rows.json staging
// Exit 0 when everything verifies; 1 otherwise. Prints no personal data.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

export function jcs(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") throw new Error("macdee-audit-v1 values hold no JSON numbers");
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  const cp = (s) => Array.from(s, (c) => c.codePointAt(0).toString(16).padStart(6, "0")).join("");
  const keys = Object.keys(v).sort((a, b) => (cp(a) < cp(b) ? -1 : cp(a) > cp(b) ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
}
export const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
export const piiHash = (salt, pii) => sha256Hex(jcs(["macdee-pii-v1", salt, pii]));
export const rowHash = (r, seq, prev) => sha256Hex(jcs([
  "macdee-audit-v1", seq, prev, r.id, r.occurred_at, r.actor_user_id, r.request_id, r.action,
  r.table_name, r.record_id, r.old_values, r.new_values, r.pii_hash, r.reason,
]));

export function verify(rows, anchors) {
  const problems = [];
  const ZERO = "0".repeat(64);
  let expect = 1n, prev = ZERO, piiOk = 0, redacted = 0;
  const byseq = new Map();
  for (const r of rows) {
    const seq = BigInt(r.seal_seq);
    if (seq !== expect) { problems.push(`row ${r.seal_seq}: gap before this row`); expect = seq; }
    if (r.prev_hash !== prev) problems.push(`row ${r.seal_seq}: chain link broken`);
    if (r.row_hash !== rowHash(r, r.seal_seq, r.prev_hash)) problems.push(`row ${r.seal_seq}: row hash mismatch`);
    if (r.pii_hash !== null) {
      if (r.pii_salt === null) redacted++;
      else if (r.pii_hash !== piiHash(r.pii_salt, r.pii)) problems.push(`row ${r.seal_seq}: pii hash mismatch`);
      else piiOk++;
    }
    byseq.set(r.seal_seq, r.row_hash);
    prev = r.row_hash; expect++;
  }
  let prevAnchor = ZERO;
  for (const a of anchors) {
    if (a.prev_anchor_hash !== prevAnchor) problems.push(`anchor ${a.date}: anchor chain broken`);
    if (BigInt(a.last_seal_seq) > 0n && byseq.get(a.last_seal_seq) !== a.last_hash) problems.push(`anchor ${a.date}: audit row ${a.last_seal_seq} does not match`);
    prevAnchor = sha256Hex(jcs(a));
  }
  return { ok: problems.length === 0, rows: rows.length, anchors: anchors.length, piiVerified: piiOk, piiRedactedNotRecomputable: redacted, problems };
}

export function loadAnchors(dir, env) {
  const d = join(dir, "anchors", env);
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort().map((f) => JSON.parse(readFileSync(join(d, f), "utf8")));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [file, env = "staging"] = process.argv.slice(2);
  if (!file) { console.error("usage: node verify-anchors.mjs rows.json [environment]"); process.exit(2); }
  const rows = JSON.parse(readFileSync(file, "utf8")) ?? [];
  const result = verify(rows, loadAnchors(dirname(fileURLToPath(import.meta.url)), env));
  console.log(JSON.stringify(result, null, 2));
  console.log(result.ok ? "VERIFIED" : "NOT VERIFIED");
  process.exit(result.ok ? 0 : 1);
}
