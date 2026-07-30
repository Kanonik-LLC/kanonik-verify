// editorconfig-checker-disable-file
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kanonik LLC
//
// verify.mjs — the browser/Node verifier core for Kanonik Auditor Export
// bundles. A dependency-free, web-standard-only port of chain/verify.py: it
// runs the SAME eight offline checks, entirely in the browser (or Node 18+),
// with NO install and NO Python. It is inlined into chain/verify.html (the
// zero-install, drag-and-drop front door) and is drift-checked byte-for-byte
// against verify.py by the auditorexport parity test.
//
// Web-standard APIs only: crypto.subtle (SHA-256 + ECDSA P-384/SHA-384),
// DecompressionStream("gzip"), TextEncoder, atob/Uint8Array. All present in
// modern browsers and in Node >= 18 (globalThis.crypto). No network calls.
//
// The port mirrors chain/canonical_json.py + chain/event_hash.py exactly for
// the two hashing paths (per-event chain hash + chain-root signed payload).
// Because the per-event payload is hashed as OPAQUE base64 bytes (never
// re-canonicalised), the only canonical-JSON path is the fixed-shape
// chain-root payload (ints + strings, no floats) — so there is no float
// round-trip risk.

// ── low-level encoders (mirror event_hash.py) ───────────────────────────────

const HASH_SIZE = 32;
const NULL_LEN = 0xffffffff;
const ZERO_UUID = "00000000-0000-0000-0000-000000000000";
const te = new TextEncoder();

function concatBytes(chunks) {
  let n = 0;
  for (const c of chunks) n += c.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

// Parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" to its 16 raw bytes.
function uuidBytes(s) {
  const hex = String(s).replace(/-/g, "");
  if (hex.length !== 32 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error(`invalid uuid: ${s}`);
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function b64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

const buf = () => {
  const chunks = [];
  return {
    utf8(s) {
      const raw = te.encode(s);
      chunks.push(u32be(raw.length), raw);
    },
    optUtf8(s) {
      if (!s) {
        chunks.push(u32be(NULL_LEN));
        return;
      }
      this.utf8(s);
    },
    uuid(s) {
      chunks.push(uuidBytes(s));
    },
    optUuid(s) {
      if (!s || s === ZERO_UUID) {
        chunks.push(u32be(NULL_LEN));
        return;
      }
      chunks.push(u32be(16), uuidBytes(s));
    },
    raw(bytes) {
      chunks.push(bytes);
    },
    lenBytes(bytes) {
      chunks.push(u32be(bytes.length), bytes);
    },
    done() {
      return concatBytes(chunks);
    },
  };
};

// Mirror event_hash.py format_rfc3339_nano_utc for UTC timestamps: keep the
// second-precision head, strip trailing zeros from the fractional seconds,
// append 'Z'. Parsed by string (NOT Date) so microsecond digits survive.
function rfc3339NanoUTC(value) {
  let v = String(value).trim();
  // Normalise a +00:00 offset to Z; all chain timestamps are UTC.
  if (v.endsWith("+00:00")) v = v.slice(0, -6) + "Z";
  const m = v.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$/);
  if (!m) throw new Error(`unsupported timestamp: ${value}`);
  let out = m[1];
  if (m[2]) {
    const frac = m[2].replace(/0+$/, "");
    if (frac) out += "." + frac;
  }
  return out + "Z";
}

async function sha256(bytes) {
  const d = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(d);
}

// Recompute the SHA-256 chain hash for one event row (mirror
// event_hash.py compute_event_hash).
async function computeEventHash(ev) {
  const b = buf();
  b.uuid(ev.tenant_id);
  b.uuid(ev.event_id);
  b.utf8(ev.event_type);
  b.utf8(ev.schema_version);
  b.optUtf8(ev.entity_type || "");
  b.optUuid(ev.entity_id);
  b.uuid(ev.idempotency_key);
  b.utf8(rfc3339NanoUTC(ev.transaction_time));
  b.utf8(rfc3339NanoUTC(ev.valid_time));
  b.utf8(ev.caller_subject);
  b.optUuid(ev.caller_session);
  b.optUtf8(ev.caller_tool || "");
  const prev = ev.prev_hash ? b64ToBytes(ev.prev_hash) : new Uint8Array(HASH_SIZE);
  if (prev.length !== HASH_SIZE) throw new Error("prev_hash must be 32 bytes");
  b.raw(prev);
  b.lenBytes(ev.payload ? b64ToBytes(ev.payload) : new Uint8Array(0));
  return sha256(b.done());
}

// ── canonical JSON (mirror canonical_json.py) — used only for the fixed-shape
//    chain-root payload, so only strings + integers occur. ────────────────────

const ESCAPES = {
  0x22: '\\"',
  0x5c: "\\\\",
  0x08: "\\b",
  0x0c: "\\f",
  0x0a: "\\n",
  0x0d: "\\r",
  0x09: "\\t",
};

function encStr(s) {
  let out = '"';
  for (const ch of te.encode(s)) {
    if (ESCAPES[ch] !== undefined) out += ESCAPES[ch];
    else if (ch < 0x20) out += "\\u" + ch.toString(16).padStart(4, "0");
    else out += String.fromCharCode(ch);
  }
  return out + '"';
}

function canonicalMarshal(v) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "string") return encStr(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("canonical: non-finite number");
    if (Number.isInteger(v)) return String(v);
    // No floats occur in the chain-root payload; guard defensively.
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canonicalMarshal).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).sort();
    return "{" + keys.map((k) => encStr(k) + ":" + canonicalMarshal(v[k])).join(",") + "}";
  }
  throw new Error("canonical: unsupported type");
}

function chainRootSignedPayload(root) {
  const headHash = root.head_event_hash;
  if (typeof headHash !== "string") throw new Error("chain_root: head_event_hash missing");
  const signedAt = root.signed_at;
  if (!signedAt) throw new Error("chain_root: signed_at missing");
  const chainLength = "chain_length" in root ? root.chain_length : root.ChainLength;
  const version = root.version || "v1";
  const payload = {
    version,
    tenant_id: root.tenant_id || null,
    highest_seq: parseInt(chainLength, 10),
    highest_hash: headHash,
    signed_at: rfc3339NanoUTC(signedAt),
    signer_key_id: root.signing_key_id || null,
  };
  return te.encode(canonicalMarshal(payload));
}

// ── ECDSA P-384 signature verify (WebCrypto) ─────────────────────────────────

// WebCrypto ECDSA verify wants the raw r||s (2*48 bytes for P-384); Go signs
// ASN.1/DER (SEQUENCE{INTEGER r, INTEGER s}). Convert DER -> raw.
function derToRawEcdsa(der, size) {
  let i = 0;
  if (der[i++] !== 0x30) throw new Error("sig: expected SEQUENCE");
  if (der[i] & 0x80) i += 1 + (der[i] & 0x7f);
  else i += 1;
  const readInt = () => {
    if (der[i++] !== 0x02) throw new Error("sig: expected INTEGER");
    let len = der[i++];
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | der[i++];
    }
    let val = der.slice(i, i + len);
    i += len;
    // strip leading zero padding, then left-pad to `size`.
    while (val.length > 0 && val[0] === 0x00) val = val.slice(1);
    const out = new Uint8Array(size);
    out.set(val, size - val.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  return concatBytes([r, s]);
}

function pemToDer(pem) {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  return b64ToBytes(b64);
}

async function verifyChainRootSignature(root, publicKeyPem, events) {
  const notes = [];
  const anomalies = [];
  if (!root) return { check: "chain_root_signature", status: "FAIL", count: 0, notes: [], anomalies: [{ kind: "chain_root_missing", message: "chain_root.json not in bundle" }] };
  const sigB64 = root.signature || "";
  if (!sigB64) {
    return { check: "chain_root_signature", status: "DEGRADED", count: 0, notes: ["chain_root.json signature field is empty — chain was never signed (test bundle, or finalize did not run); chain integrity is still verified by check #1"], anomalies: [] };
  }
  let pem = publicKeyPem;
  if (!pem || !pem.trim()) {
    const inline = root.signing_public_key_pem || "";
    if (inline) pem = new TextDecoder().decode(b64ToBytes(inline));
    else return { check: "chain_root_signature", status: "FAIL", count: 0, notes: [], anomalies: [{ kind: "public_key_missing", message: "no public_key.pem in bundle and chain_root carries no inline signing_public_key_pem" }] };
  }
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      pemToDer(pem),
      { name: "ECDSA", namedCurve: "P-384" },
      false,
      ["verify"],
    );
    const raw = derToRawEcdsa(b64ToBytes(sigB64), 48);
    const ok = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      key,
      raw,
      chainRootSignedPayload(root),
    );
    if (!ok) {
      anomalies.push({ kind: "signature_verification_failed", message: "ECDSA P-384 + SHA-384 signature does NOT verify against the bundled public key (chain root tampered, signature forged, or wrong key)" });
      return { check: "chain_root_signature", status: "FAIL", count: 0, notes: [], anomalies };
    }
  } catch (e) {
    return { check: "chain_root_signature", status: "FAIL", count: 0, notes: [], anomalies: [{ kind: "signature_verification_error", message: String(e) }] };
  }
  if (events && events.length) {
    const last = events.reduce((a, b) => (seq(a) >= seq(b) ? a : b));
    if ((root.head_event_hash || "") !== (last.event_hash || "")) {
      anomalies.push({ kind: "chain_root_head_mismatch", message: "chain_root.head_event_hash does not match the highest-sequence event_hash" });
      return { check: "chain_root_signature", status: "FAIL", count: 0, notes: [], anomalies };
    }
  }
  notes.push(`ECDSA P-384 + SHA-384 signature verified; chain root attestable as of ${root.signed_at}`);
  return { check: "chain_root_signature", status: "PASS", count: 0, notes, anomalies };
}

// ── shared helpers ───────────────────────────────────────────────────────────

const seq = (e) => parseInt(e.sequence_number || 0, 10);

function decodePayload(ev) {
  const raw = ev.payload || "";
  if (!raw) return {};
  try {
    return JSON.parse(new TextDecoder().decode(b64ToBytes(raw)));
  } catch {
    return {};
  }
}

const COMMITTED = new Set([
  "mapping.committed.v1",
  "internal_control.committed.v1",
  "policy.committed.v1",
  "procedure.committed.v1",
  "audit.finding.recorded.v1",
]);

// ── the eight checks (mirror verify.py) ──────────────────────────────────────

async function checkHashChain(events) {
  const r = { check: "hash_chain_integrity", status: "PASS", count: 0, notes: [], anomalies: [] };
  if (!events.length) {
    r.status = "FAIL";
    r.anomalies.push({ kind: "empty_events", message: "events.jsonl carries no events" });
    return r;
  }
  const sorted = [...events].sort((a, b) => seq(a) - seq(b));
  r.count = sorted.length;
  let prior = null;
  for (let idx = 0; idx < sorted.length; idx++) {
    const ev = sorted[idx];
    let computed;
    try {
      computed = bytesToB64(await computeEventHash(ev));
    } catch (e) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "hash_compute_error", event_id: ev.event_id, message: String(e) });
      continue;
    }
    if (computed !== (ev.event_hash || "")) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "event_hash_mismatch", event_id: ev.event_id, message: "event_hash does not match recomputation; payload or header was modified" });
    }
    const storedPrev = ev.prev_hash || "";
    if (idx === 0) {
      const genesis = bytesToB64(new Uint8Array(32));
      if (storedPrev !== genesis) {
        r.status = "FAIL";
        r.anomalies.push({ kind: "genesis_prev_hash_mismatch", event_id: ev.event_id, message: "first event's prev_hash is not the genesis sentinel" });
      }
    } else if (storedPrev !== prior) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "chain_link_broken", event_id: ev.event_id, message: "prev_hash does not match the prior event's event_hash; inserted, removed, or reordered" });
    }
    prior = ev.event_hash || "";
  }
  if (r.status === "PASS") r.notes.push(`verified ${sorted.length} events; all hashes + chain links match`);
  return r;
}

function checkVerdictPresence(events) {
  const r = { check: "verifier_verdict_presence", status: "PASS", count: 0, notes: [], anomalies: [] };
  const verdicts = events.filter((e) => e.event_type === "verifier.verdict.v1");
  const committed = events.filter((e) => COMMITTED.has(e.event_type));
  let passed = 0;
  for (const v of verdicts) if (decodePayload(v).passed === true) passed++;
  r.count = verdicts.length;
  r.notes.push(`${verdicts.length} verifier verdicts: ${passed} passed, ${verdicts.length - passed} rejected/non-passed`);
  if (!committed.length) {
    r.notes.push("no *.committed.v1 events in this bundle; nothing to pair");
    return r;
  }
  const idx = {};
  for (const v of verdicts) {
    const rpid = decodePayload(v).related_proposal_id;
    if (rpid) (idx[String(rpid)] = idx[String(rpid)] || []).push(Boolean(decodePayload(v).passed));
  }
  for (const c of committed) {
    const p = decodePayload(c);
    const pid = p.proposal_id || p.upstream_proposal_id || c.entity_id;
    if (!pid) {
      r.anomalies.push({ kind: "committed_no_proposal_anchor", event_id: c.event_id, message: "committed event carries no proposal anchor" });
      continue;
    }
    const vs = idx[String(pid)] || [];
    if (!vs.length) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "committed_without_verdict", event_id: c.event_id, message: "no verifier.verdict.v1 references this committed event's proposal_id" });
    } else if (!vs.some(Boolean)) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "committed_with_rejected_verdict_only", event_id: c.event_id, message: "only rejected verdicts yet a committed event landed" });
    }
  }
  return r;
}

// A self-approval is a DISCLOSED, valid state (not a breach) when a matching
// sod_exception.recorded.v1 discloses the documented sole-admin exception
// (kind sole_admin_self_approval, exactly one active tenant-admin, same
// self-approving subject). The product allows this for single-admin (e.g.
// Solo-tier) tenants; the offline verifier must honour it or every Solo-tier
// bundle FAILs the "verify it yourself" tool (#902).
function validSoleAdminException(exc, proposer, approver) {
  if (!exc) return false;
  if (exc.kind !== "sole_admin_self_approval") return false;
  if (exc.active_tenant_admin_count !== 1) return false;
  if ((exc.proposer_subject || "") !== proposer) return false;
  if ((exc.approver_subject || "") !== approver) return false;
  return true;
}

function checkSoD(events) {
  const r = { check: "sod_separation_of_duties", status: "PASS", count: 0, notes: [], anomalies: [] };
  const issued = {};
  const approved = [];
  const sodExceptions = {};
  let disclosed = 0;
  let rejected = 0, expired = 0;
  for (const ev of events) {
    const p = decodePayload(ev);
    const jti = p.approval_jti;
    if (!jti) continue;
    if (ev.event_type === "approval.issued.v1") issued[jti] = p;
    else if (ev.event_type === "approval.approved.v1") approved.push(p);
    else if (ev.event_type === "sod_exception.recorded.v1") sodExceptions[jti] = p;
    else if (ev.event_type === "approval.rejected.v1") rejected++;
    else if (ev.event_type === "approval.expired.v1") expired++;
  }
  r.count = approved.length;
  r.notes.push(`${Object.keys(issued).length} approvals issued, ${approved.length} approved, ${rejected} rejected, ${expired} expired`);
  for (const a of approved) {
    let proposer = a.proposer_subject || "";
    const approver = a.approved_by_subject || "";
    if (!proposer) proposer = (issued[a.approval_jti] || {}).proposer_subject || "";
    if (!proposer || !approver) {
      r.anomalies.push({ kind: "sod_subject_missing", approval_jti: a.approval_jti, message: "cannot perform SoD check (missing subject)" });
      continue;
    }
    if (proposer === approver) {
      const exc = sodExceptions[a.approval_jti];
      if (validSoleAdminException(exc, proposer, approver)) {
        // Disclosed sole-admin self-approval (#902): valid, not a breach.
        disclosed++;
        r.notes.push(`self-approval on ${a.approval_jti} is a DISCLOSED sole-admin exception (sod_exception.recorded.v1, active_tenant_admin_count=1): valid under the documented single-admin separation-of-duties model`);
        continue;
      }
      r.status = "FAIL";
      r.anomalies.push({ kind: "self_approval", approval_jti: a.approval_jti, message: "proposer and approver are the same OIDC subject with no disclosed sole-admin exception; separation-of-duties breached" });
    }
  }
  if (disclosed) r.notes.push(`${disclosed} self-approval(s) validated by a disclosed sole-admin exception (single-admin tenant)`);
  return r;
}

const KNOWN_DEGRADED_IDENTITY = "build-time-yaml-loader@kanonik.ai";

function checkSkillProvenance(events) {
  const r = { check: "skill_provenance", status: "PASS", count: 0, notes: [], anomalies: [] };
  const acts = events.filter((e) => e.event_type === "skill.activated.v1");
  r.count = acts.length;
  if (!acts.length) {
    r.notes.push("no skill activation events in this bundle; nothing to verify");
    return r;
  }
  const degraded = new Set();
  for (const ev of acts) {
    const p = decodePayload(ev);
    const missing = ["manifest_hash", "signing_identity", "signing_key_id"].filter((f) => !p[f]);
    if (missing.length) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "skill_provenance_fields_missing", event_id: ev.event_id, missing, message: "skill activation lacks provenance fields; the chain cannot prove which signed skill produced this work" });
      continue;
    }
    if (p.signing_identity === KNOWN_DEGRADED_IDENTITY) degraded.add(`${p.skill_name}@${p.skill_version}`);
  }
  if (degraded.size) {
    if (r.status === "PASS") r.status = "DEGRADED";
    r.notes.push("skill activations carry the Phase 0' build-time-YAML-loader signing identity (cosign pipeline report-only): " + [...degraded].sort().join(", "));
  } else if (r.status === "PASS") {
    r.notes.push(`verified provenance fields on ${acts.length} skill activation events`);
  }
  return r;
}

const REQUIRED = ["canonical_inputs_hash", "prompt_version", "prompt_hash"];
const LLM_REQUIRED = ["model_provider", "model_id", "retrieved_context_hash"];

function checkReproducibilityTuple(events) {
  const r = { check: "reproducibility_tuple_completeness", status: "PASS", count: 0, notes: [], anomalies: [] };
  const verdicts = events.filter((e) => e.event_type === "verifier.verdict.v1");
  r.count = verdicts.length;
  if (!verdicts.length) {
    r.notes.push("no verifier verdicts in this bundle; nothing to verify");
    return r;
  }
  let seedMissing = 0;
  for (const v of verdicts) {
    const p = decodePayload(v);
    const missing = REQUIRED.filter((f) => !p[f]);
    if (missing.length) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "reproducibility_tuple_incomplete", event_id: v.event_id, missing, message: "Verifier verdict missing replay fields; the decision cannot be independently re-executed" });
      continue;
    }
    if (p.tier === "llm") {
      const lm = LLM_REQUIRED.filter((f) => !p[f]);
      if (lm.length) {
        r.status = "FAIL";
        r.anomalies.push({ kind: "llm_tier_tuple_incomplete", event_id: v.event_id, missing: lm, message: "LLM-tier verdict missing re-execution fields" });
        continue;
      }
      if (!p.seed) seedMissing++;
    }
  }
  if (seedMissing) r.notes.push(`${seedMissing} LLM-tier verdicts have no seed (expected when the provider does not accept one)`);
  if (r.status === "PASS") r.notes.push(`all ${verdicts.length} verdicts carry the required tier-3 reproducibility fields`);
  return r;
}

function checkPromptIntegrity(events, registry) {
  const r = { check: "prompt_integrity", status: "PASS", count: 0, notes: [], anomalies: [] };
  const prompts = registry && registry.prompts;
  if (!prompts || typeof prompts !== "object" || !Object.keys(prompts).length) {
    r.status = "DEGRADED";
    r.notes.push("chain/verifier_prompt_registry.json absent or empty — cannot confirm LLM-tier prompt_hash values against the released prompt set (older bundle). Tuple completeness (check #6) still holds.");
    return r;
  }
  const known = new Set(Object.values(prompts));
  const verdicts = events.filter((e) => e.event_type === "verifier.verdict.v1");
  let checked = 0;
  for (const v of verdicts) {
    const p = decodePayload(v);
    const pv = String(p.prompt_version || "");
    if (p.tier !== "llm" || pv.endsWith("-stub")) continue;
    checked++;
    if (!known.has(p.prompt_hash || "")) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "llm_prompt_not_recognized", event_id: v.event_id, prompt_version: pv, prompt_hash: p.prompt_hash, message: "LLM-tier verdict cites a prompt_hash that is NOT a released Kanonik Verifier prompt — fabricated or tampered" });
    }
  }
  r.count = checked;
  if (r.status === "PASS") {
    r.notes.push(checked === 0
      ? "no LLM-tier verdicts in this bundle; nothing to verify against the prompt registry"
      : `verified ${checked} LLM-tier verdict prompt_hash value(s) against the released Verifier prompt registry`);
  }
  return r;
}

async function checkFileChecksums(files, manifest) {
  const r = { check: "file_checksums", status: "PASS", count: 0, notes: [], anomalies: [] };
  if (!manifest) {
    r.status = "FAIL";
    r.anomalies.push({ kind: "manifest_missing", message: "MANIFEST.json missing from bundle" });
    return r;
  }
  const sums = manifest.file_checksums || {};
  r.count = Object.keys(sums).length;
  for (const [path, want] of Object.entries(sums)) {
    const bytes = files.get(path);
    if (bytes === undefined) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "file_missing", path, message: "MANIFEST references file not in bundle" });
      continue;
    }
    const got = [...(await sha256(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (got !== want) {
      r.status = "FAIL";
      r.anomalies.push({ kind: "checksum_mismatch", path, message: "file content does not match MANIFEST checksum" });
    }
  }
  if (r.status === "PASS") r.notes.push(`verified SHA-256 checksums on ${r.count} files`);
  return r;
}

// ── orchestration ────────────────────────────────────────────────────────────

const dec = new TextDecoder();
const readJson = (files, path) => {
  const b = files.get(path);
  if (!b) return null;
  try {
    return JSON.parse(dec.decode(b));
  } catch {
    return null;
  }
};
const readJsonl = (files, path) => {
  const b = files.get(path);
  if (!b) return [];
  return dec
    .decode(b)
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
};

// verifyBundle takes a Map<path, Uint8Array> of the bundle's files and returns
// the same summary shape verify.py prints on stdout.
export async function verifyBundle(files) {
  const manifest = readJson(files, "MANIFEST.json");
  const events = readJsonl(files, "events.jsonl");
  const chainRoot = readJson(files, "chain_root.json");
  const pemBytes = files.get("public_key.pem");
  const pem = pemBytes ? dec.decode(pemBytes) : null;
  const registry = readJson(files, "chain/verifier_prompt_registry.json");

  const results = [];
  results.push(await checkHashChain(events));
  results.push(await verifyChainRootSignature(chainRoot, pem, events));
  results.push(checkVerdictPresence(events));
  results.push(checkSoD(events));
  results.push(checkSkillProvenance(events));
  results.push(checkReproducibilityTuple(events));
  results.push(checkPromptIntegrity(events, registry));
  results.push(await checkFileChecksums(files, manifest));

  const byStatus = { PASS: 0, FAIL: 0, DEGRADED: 0 };
  for (const r of results) byStatus[r.status] = (byStatus[r.status] || 0) + 1;
  const overall = byStatus.FAIL > 0 ? "FAIL" : byStatus.DEGRADED > 0 ? "DEGRADED" : "PASS";
  return { schema_version: "v1", overall_status: overall, summary: byStatus, checks: results };
}

// ── tar.gz extraction (web-standard DecompressionStream + inline tar parse) ───

async function gunzip(bytes) {
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  const chunks = [];
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  return concatBytes(chunks.map((c) => new Uint8Array(c)));
}

function untar(bytes) {
  const files = new Map();
  const td = new TextDecoder();
  let off = 0;
  while (off + 512 <= bytes.length) {
    const header = bytes.subarray(off, off + 512);
    // Two zero blocks mark the end.
    if (header.every((b) => b === 0)) break;
    const name = td.decode(header.subarray(0, 100)).replace(/\0.*$/, "");
    const sizeStr = td.decode(header.subarray(124, 136)).replace(/\0.*$/, "").trim();
    const size = parseInt(sizeStr, 8) || 0;
    off += 512;
    if (name) files.set(name, bytes.subarray(off, off + size));
    off += Math.ceil(size / 512) * 512;
  }
  return files;
}

// loadBundle accepts either a .tar.gz (Uint8Array) or an already-extracted
// Map<path, Uint8Array>. Returns Map<path, Uint8Array>.
export async function loadBundle(input) {
  if (input instanceof Map) return input;
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  // gzip magic 0x1f 0x8b.
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    return untar(await gunzip(bytes));
  }
  return untar(bytes);
}

export async function verifyTarGz(input) {
  return verifyBundle(await loadBundle(input));
}
