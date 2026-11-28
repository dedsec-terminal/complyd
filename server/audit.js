// Tamper-evident audit trail: each event commits to the previous event's hash.
// This detects modification or deletion inside the chain. It does not prevent it
// (no WORM storage), and truncation of the newest events is detected only by
// comparing against a previously retained head, e.g. one inside a signed evidence pack.

import { createHash } from "node:crypto";
import { canonicalize } from "../core/reports.js";

export const GENESIS = "0".repeat(64);

function hashEntry(entry) {
  const { hash: _h, ...body } = entry;
  return createHash("sha256").update(canonicalize(body)).digest("hex");
}

export async function recordAudit(store, { actor, action, target = null, detail = {}, at = new Date().toISOString() }) {
  return store.appendAudit((head) => {
    const entry = { seq: (head?.seq || 0) + 1, at, actor, action, target, detail, prev_hash: head?.hash || GENESIS };
    entry.hash = hashEntry(entry);
    return entry;
  });
}

export function verifyChain(entries) {
  let prev = GENESIS;
  let seq = 0;
  for (const e of entries) {
    if (e.seq !== seq + 1 || e.prev_hash !== prev || hashEntry(e) !== e.hash) {
      return { verified: false, count: entries.length, broken_at: e.seq, head: entries[entries.length - 1]?.hash || null };
    }
    prev = e.hash;
    seq = e.seq;
  }
  return { verified: true, count: entries.length, head: prev === GENESIS ? null : prev, head_seq: seq };
}
