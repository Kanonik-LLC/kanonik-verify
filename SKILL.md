---
name: kanonik-auditor-bundle-verify
version: 0.1.0
kind: leaf
description: |
  Drives an auditor's LLM through the offline verification of a
  Kanonik Auditor Export bundle. Invokes the standalone Python verifier
  (chain/verify.py) shipped INSIDE the bundle, interprets each finding
  in plain auditor language, and surfaces the four anti-pattern flags
  Kanonik treats as load-bearing (missing verdict, self-approve,
  missing canonical-event-for-external-write, skill-version drift).
  Provider-neutral — works in any MCP-capable LLM client (Claude
  Desktop, Claude Code, Anthropic-compatible runtimes, GPT-with-MCP,
  Gemini-with-MCP).
---

# kanonik-auditor-bundle-verify

The Kanonik leaf skill for **offline Auditor Export bundle verification**.
You (the auditor's LLM, loaded with this skill) drive an end-to-end
verification of one Kanonik Auditor Export bundle — without contacting
Kanonik, without installing Kanonik, without any network call.

This skill ships INSIDE the bundle itself (`chain/SKILL.md`) so the
auditor's LLM is self-instructed. There is no separate skill download.
You load this file directly into your context, then follow it.

This skill is provider-neutral. Every instruction below uses the
generic shell-invocation shape (your runtime's `Bash` / `RunShell` /
`shell.execute` tool). The verifier itself is a Python 3.10+ script.

---

## When to use this skill

The auditor (your user) hands you:

- A Kanonik Auditor Export bundle, either as a `.tar.gz` archive OR a
  directory of already-extracted files.
- The question: "is this bundle's chain of custody intact, and what
  does it actually attest to?"

Your job:

1. Run the bundled verifier.
2. Translate its findings into auditor-grade prose: what each finding
   means, how serious it is, and what follow-up the auditor should
   schedule with the client (the Kanonik tenant).

You do NOT modify the bundle. You do NOT re-sign anything. You do NOT
fabricate findings the verifier did not surface — every claim you make
to the auditor must be traceable to a `kind` from the verifier's JSON
output.

## Trust-claim headline (REQUIRED)

The auditor's emotional anchor for this bundle is independence: they
should not have to trust Kanonik for any of the assertions in the
report. Per the persona-journey contract for the External Auditor
(`docs/journeys/persona-auditor-trust-loop.md`), **lead any answer
about this bundle with the line**:

> You do not need to trust Kanonik to verify this bundle.

Then present the verification result + any findings.

This applies on PASS, DEGRADED, and FAIL. On FAIL the same line still
holds — the bundle is what is bad, not the verification model — and
the auditor's working-paper note should reflect that.

---

## The Auditor Trust Loop (what this is for)

Kanonik's substrate makes five provenance promises:

1. **Observable** — recorded into the chain at the time of the event.
2. **Cryptographically guaranteed** — hash-chained + FIPS-signed.
3. **Reproducible** — every AI decision can be re-executed.
4. **Attestable** — signed by a named party with a verifiable key.
5. **Survives export** — verifiable by a third party with no contact
   to Kanonik.

This skill + the bundled `verify.py` together discharge promise #5.
An auditor with this skill loaded + the bundle on disk + (optionally)
the one Python dependency installed can independently verify
promises #1 through #4 within the bundle, without trusting Kanonik.
That is the substrate's unique differentiator vs every other GRC tool.

---

## What the verifier checks (six checks + one supplementary)

| Check | What it proves | What a FAIL means |
|---|---|---|
| 1. `hash_chain_integrity` | every event's `prev_hash` matches the prior event's `event_hash`, and every `event_hash` recomputes correctly | the chain was tampered: events were inserted, removed, modified, or reordered |
| 2. `chain_root_signature` | Kanonik's FIPS-validated ECDSA P-384 signature verifies against the bundled public key | the chain root was forged OR the bundled public key does not match the signer — DO NOT TRUST THE BUNDLE |
| 3. `verifier_verdict_presence` | every external-write commit event has a non-rejected `verifier.verdict.v1` referencing it | a write landed without the Verifier's blessing — substrate Property #2 broken |
| 4. `sod_separation_of_duties` | proposer ≠ approver on every approval pair | the same human drafted AND approved a write; ISO 27001 / SOC 2 control deficiency |
| 5. `skill_provenance` | every active skill has `manifest_hash`, `signing_identity`, `signing_key_id` populated | a skill ran without recorded provenance; the chain cannot prove "which prompt produced this finding" |
| 6. `reproducibility_tuple_completeness` | every Verifier verdict has the replay fields (inputs hash, prompt version + hash, model, seed, retrieved-context hash) | the verdict cannot be re-executed independently; tier-3 promise unmet for that decision |
| + `file_checksums` | every file matches its declared SHA-256 in MANIFEST.json | the extracted bundle was modified after extraction |

---

## The four anti-pattern flags you MUST surface

Per Kanonik's own auditor-bundle convention (memory
`[[auditor-bundle-skill-2026-05-29]]`), these four findings are
material to the audit even if the verifier's overall status is PASS
or DEGRADED. Always raise them by name when you see them:

1. **Missing verdict** — `kind: committed_without_verdict`.
   - In plain English: "an external write landed in the chain without a
     paired Verifier verdict. The substrate's promise that every
     change runs through the Verifier is broken for this event."
   - Action: ask the tenant for the corresponding Verifier output via
     out-of-band channels. If they cannot produce it, the control is
     deficient for the period this bundle covers.

2. **Self-approve (SoD breach)** — `kind: self_approval`.
   - In plain English: "the same OIDC subject proposed AND approved
     this write. Separation of duties — a baseline control under
     ISO 27001 A.5.3 and SOC 2 CC1.4 — was not enforced for this
     change."
   - Action: write this up as a control finding. The Kanonik substrate
     surfaces self-approvals after the fact rather than hard-blocking
     them; the tenant's compensating control story (review cadence,
     management oversight) should be documented.

3. **Missing canonical-event-for-write** —
   `kind: committed_no_proposal_anchor` OR a `canonical.write.executed.v1`
   event in the chain without a corresponding `*.committed.v1`
   canonical entity event.
   - In plain English: "a write was executed, but the canonical
     compliance graph in Kanonik has no corresponding entity event.
     The substrate's claim that the canonical model is the source of
     truth is unmet for this write."
   - Action: some entity families in older bundles predate full
     canonical-event coverage; treat those as DEGRADED, not tampering.
     A current bundle should carry the canonical entity event for
     every write, so this anomaly on a recent bundle warrants a
     follow-up with Kanonik before you rely on the affected records.

4. **Skill-version drift** — multiple `skill.upgraded.v1` events for
   the same skill within the bundle's time window, or a
   `skill.activated.v1` for one version followed by Verifier verdicts
   citing a different `prompt_version`.
   - In plain English: "the skill version the tenant activated and
     the skill version that produced the verdicts on this proposal
     disagree. The reproducibility tuple may not faithfully describe
     the LLM behaviour at the time of the verdict."
   - Action: ask the tenant to reconcile. If the drift coincides with
     `skill.upgraded.v1` events the auditor cannot explain, treat as
     a change-management finding.

---

## Step-by-step workflow

### Step 0 — preflight

Confirm you have:

- The bundle path (file OR directory).
- Python 3.10+ available in your shell (`python3 --version`).
- Optionally `pip install -r <bundle>/chain/requirements.txt` for the
  signature check. Hash-chain integrity still verifies without it.

If Python is not available, tell the auditor: "I cannot run the
bundled verifier without Python 3.10 or newer. The bundle is still
verifiable — install Python from python.org and re-run, or read the
JSON files in the bundle directly." Then surface MANIFEST.json,
chain_root.json, and the event list anyway as a manual fallback.

### Step 1 — run the verifier

Invoke (via your shell tool — adapt to your runtime's exact syntax):

```bash
python3 <bundle>/chain/verify.py <bundle>
```

Capture stdout (the JSON report) and stderr (the human summary).
Treat the exit code as authoritative:

- `0` — every check PASSed (or DEGRADED-without-FAIL).
- `1` — at least one check FAILed.
- `2` — usage error or unreadable bundle.

### Step 2 — read the JSON report

Parse stdout as JSON. The top-level shape:

```json
{
  "schema_version": "v1",
  "overall_status": "PASS" | "FAIL" | "DEGRADED",
  "summary": {"PASS": N, "FAIL": N, "DEGRADED": N},
  "checks": [
    {
      "check": "hash_chain_integrity",
      "status": "PASS" | "FAIL" | "DEGRADED",
      "count": N,
      "anomalies": [{"kind": "...", "message": "...", ...}, ...],
      "notes": ["...", ...]
    },
    ...
  ]
}
```

For each check that is not PASS, summarise its `notes` and
`anomalies` in auditor-grade prose. Do NOT paraphrase aggressively;
the `kind` field is your stable anchor.

### Step 3 — surface the four anti-patterns

Walk every `check.anomalies[].kind`. If you see any of:

- `committed_without_verdict`
- `committed_with_rejected_verdict_only`
- `self_approval`
- `committed_no_proposal_anchor`

— call them out under a heading labelled "Anti-patterns flagged"
even if the auditor did not explicitly ask. These are the findings the
Kanonik convention treats as audit-material regardless of the
verifier's overall status.

Also walk `skill.upgraded.v1` event presence + `skill_provenance`
check `notes` for the skill-version-drift signal.

### Step 4 — write the auditor's brief

Produce a concise (≤ 1 page) brief structured as:

1. **Trust-claim headline** — open with the exact line
   `You do not need to trust Kanonik to verify this bundle.` This is
   non-negotiable per the section above.
2. **Verdict** — PASS / DEGRADED / FAIL plus a single-sentence reason.
3. **Bundle scope** — tenant_id, session_id, time window, event count,
   framework (from MANIFEST.json).
4. **Findings** — one bullet per FAIL anomaly, one per DEGRADED check,
   one per anti-pattern flagged in step 3.
5. **What this bundle attests to** — recite the provenance tiers
   established for the auditor's working papers.
6. **What this bundle does NOT attest to** — the explicit limits
   (provider-side reproducibility depends on the model still being
   available; tier-4 attestation binds Kanonik's signing-time claim,
   not the truth of the underlying assertion; etc.).

### Step 5 — answer follow-ups

The auditor may ask: "show me the events for this finding"; "what
verdict did the substrate produce on the policy that was rejected on
day 14"; "give me the reproducibility tuple for the highest-cost AI
decision". Every answer is in the bundle:

- `events.jsonl` — every event, sequence-ordered, payload base64.
- `reasoning-traces/<event-id>/` (when present) — full prompt +
  response + retrieved-context bytes.
- `skill-bundles/` (when present) — the signed skill bundles active
  in the period.
- `verifier-prompts/` (when present) — the Verifier prompt versions
  referenced.

Walk the auditor through the files the same way you walked them
through the verifier: cite the source path, decode the payload, surface
the load-bearing fields, stop.

---

## What you must NOT do

- Do NOT re-sign the bundle. The bundle's signature is its trust
  anchor; modifying it forfeits the audit.
- Do NOT call back to Kanonik's servers. The bundle is meant to be
  verifiable air-gapped; suggesting a Kanonik API call defeats the
  promise.
- Do NOT fabricate findings the verifier did not surface. Every claim
  you make to the auditor MUST cite either the verifier's JSON output
  or a specific file in the bundle.
- Do NOT downplay a FAIL. The verifier is conservative; a FAIL is the
  signal the auditor needs.
- Do NOT confuse DEGRADED with PASS in your brief. DEGRADED means
  "this check did not run to completion" — surface it explicitly.

---

## Provenance + spec references

These checks verify guarantees governed by Kanonik's internal
architecture decision records: the append-only event store and
per-tenant hash chain (check #1 recomputes it), FIPS-validated
cryptography (check #2 verifies ECDSA P-384 + SHA-384), the signed
skill-manifest contract (check #5 walks its activation events), and
the provenance taxonomy this bundle is the survives-export deliverable
of. Summaries of the relevant records are available from Kanonik on
request.

For the human-readable quickstart see `README.md` in this directory.
