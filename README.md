# Kanonik Auditor Export — offline verification

**You do not need to trust Kanonik to verify this bundle.**

Every claim Kanonik makes about this audit trail — that no event was
tampered with, that every external write passed an independent safety
check, that no human approved their own draft, that every AI decision
can be re-executed — is verifiable from the bundle alone, offline, by
running the Python script in this directory against the data Kanonik
shipped. The script is ~600 lines of MIT-licensed Python (read it).
Its only dependency, `cryptography`, is required solely for the
ECDSA P-384 signature check; every other check runs on stdlib alone.

This code ships inside every Kanonik Auditor Export bundle so you or
your LLM can verify integrity OFFLINE, without installing Kanonik and
without any network calls.

## Why this repository exists

Running the verifier that came inside the bundle you are auditing is
circular: the code and the data were both handed to you by the party
under review. This repository is the canonical public source, so you
can obtain the verifier independently of any bundle.

If you were given a bundle, verify the two agree before you rely on
either:

```bash
git clone https://github.com/Kanonik-LLC/kanonik-verify.git
diff -r kanonik-verify <bundle>/chain --exclude=.git --exclude=LICENSE
```

An empty diff means the copy you were handed is the published one. A
non-empty diff is itself a finding, and worth raising with whoever
gave you the bundle.

## Zero-install: open `verify.html` in a browser

Don't want to touch Python? Open **`verify.html`** (in the bundle root)
in any browser and drag the bundle `.tar.gz` onto the page. It runs the
**same eight checks** entirely in your browser — no install, no upload,
no internet — using the browser's built-in cryptography (WebCrypto
ECDSA P-384 for the chain-root signature, `DecompressionStream` to open
the archive). It's a single self-contained file; the verification logic
is `chain/verify.mjs` (also runnable under Node 18+), which is pinned
byte-for-byte to `verify.py` by a CI parity test. Read either — they
agree by construction.

## Quick start (human auditor, 60 seconds)

```bash
# 1. Extract the bundle if you received a .tar.gz (or skip if already extracted)
tar -xzf audit-bundle-<...>.tar.gz -C ./bundle/

# 2. (Optional) install the one dependency — cryptography — for the
#    chain-root signature check. Hash-chain integrity + every other
#    check work without it.
python3 -m pip install -r ./bundle/chain/requirements.txt

# 3. Run the verifier. Exit 0 = every check passed.
python3 ./bundle/chain/verify.py ./bundle/
```

You can also point `verify.py` directly at a `.tar.gz` and it will
extract to a tempdir for you:

```bash
python3 ./extracted/chain/verify.py ./audit-bundle-<...>.tar.gz
```

## What it checks

| # | Check | What it proves |
|---|---|---|
| 1 | `hash_chain_integrity` | No event was inserted, removed, modified, or reordered relative to the others. |
| 2 | `chain_root_signature` | Kanonik attested to the chain root at the bundled timestamp via FIPS-validated ECDSA P-384 + SHA-384. |
| 3 | `verifier_verdict_presence` | Every external write has a non-rejected Verifier verdict in the chain. |
| 4 | `sod_separation_of_duties` | The same OIDC subject did not both propose AND approve any write. |
| 5 | `skill_provenance` | Every active skill carries its manifest hash, signing identity, and signing key ID. |
| 6 | `reproducibility_tuple_completeness` | Every Verifier verdict carries the replay fields (inputs hash, prompt version + hash, model provider + id, seed, retrieved-context hash) sufficient for independent re-execution. |
| 7 | `prompt_integrity` | Every LLM-tier Verifier verdict used a genuine released Kanonik Verifier prompt — its `prompt_hash` matches `chain/verifier_prompt_registry.json` (SHA-256 hashes only, no prompt text). A fabricated or tampered prompt FAILs. |
| + | `file_checksums` | Every file in the bundle matches the SHA-256 it claims in MANIFEST.json. |

## Output

Stdout: a JSON report you can pipe into your tools.

```json
{
  "schema_version": "v1",
  "overall_status": "PASS",
  "summary": {"PASS": 7, "FAIL": 0, "DEGRADED": 0},
  "checks": [{"check": "hash_chain_integrity", "status": "PASS", ...}, ...]
}
```

Stderr: a human-readable summary, led by the trust claim.

```text
You do not need to trust Kanonik to verify this bundle.

Bundle verification: PASS
Events checked: 184
Signature verified: yes
Approval evidence complete: yes
Replay details present: 23 AI decisions

Kanonik Auditor Export — offline verification
==================================================
[ok ] hash_chain_integrity  (184 items)
[ok ] chain_root_signature  (0 items)
        ECDSA P-384 + SHA-384 signature verified; ...
[ok ] verifier_verdict_presence  (47 items)
        47 verifier verdicts: 41 passed, 6 rejected/non-passed
[ok ] sod_separation_of_duties  (18 items)
        18 approvals issued, 18 approved, 0 rejected, 0 expired
...
Overall: PASS  (pass=7 fail=0 degraded=0)
```

On FAIL, the trust claim still leads — the bundle is what is bad, not
the verification model:

```text
You do not need to trust Kanonik to verify this bundle.

Bundle verification: FAIL
Events checked: 184
Signature verified: no
Approval evidence complete: yes
Replay details present: 23 AI decisions
...
```

## Exit codes

- `0` — every check passed.
- `1` — at least one check failed (chain tampered, signature broken,
  SoD breached, etc.).
- `2` — usage error or unreadable bundle.

A `DEGRADED` status (e.g. `cryptography` lib not installed; therefore
the chain-root signature could not be cryptographically checked in
this run) does not by itself fail the overall verification — the rest
of the bundle's claims still hold. The summary tells you exactly what
was degraded so you can run a second pass with the lib installed.

## What if a check FAILs?

The JSON report's `checks[].anomalies[]` array enumerates each finding
with `kind`, `message`, and the specific event_id / sequence_number /
file path involved. Hand the JSON to your LLM (or read it yourself);
the `kind` field is a stable enum your tooling can switch on.

## How is this verifier itself trustworthy?

You can read it. The verifier is a Python script (~600 lines), MIT
licensed, with no network calls. The companion modules
(`canonical_json.py`, `event_hash.py`) are ports of the implementation
Kanonik used to build the chain, and the chain itself checks them:
a divergent port could not reproduce the recorded hashes, so a
PASS on check #1 is evidence the shipped verifier and the chain
builder agree. Every file in this bundle, including the verifier
itself, is pinned by SHA-256 in `MANIFEST.json`.

## Provenance

The guarantees these checks verify are governed by Kanonik's internal
architecture decision records (event store + per-tenant hash chain,
FIPS-validated cryptography, the provenance taxonomy, and the signed
skill-manifest contract). Summaries of the relevant records are
available from Kanonik on request for your working papers.

For the auditor-LLM workflow, see `SKILL.md` in this directory.
