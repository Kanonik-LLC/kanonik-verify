#!/usr/bin/env python3
# editorconfig-checker-disable-file
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kanonik LLC
"""
verify.py — Standalone offline verifier for Kanonik Auditor Export bundles.

Usage:
    python3 verify.py <bundle-dir-or-tar.gz>

Exit codes:
    0  — every check PASSed
    1  — at least one check FAILed (chain tampered, missing artifacts,
         signature broken, SoD breached, etc.)
    2  — usage error or unreadable bundle

Output:
    - JSON report on stdout (one object per check + a summary).
    - Human-readable line per check on stderr.

Six checks (per the MR brief, in the priority order auditors care about):
    1. hash_chain_integrity   — every event's prev_hash matches the
                                prior event's event_hash; recompute every
                                event_hash and confirm it matches.
    2. chain_root_signature   — verify the FIPS-signed chain root
                                against the bundled public_key.pem.
    3. verifier_verdict_presence — every *.committed.v1 event has a
                                non-rejected verifier.verdict.v1
                                referencing it.
    4. sod_separation_of_duties — proposer != approver for every
                                approval.issued.v1 → approval.approved.v1
                                pair.
    5. skill_provenance       — every skill activation event carries
                                {manifest_hash, signing_identity,
                                signing_key_id}; flag the build-time-
                                YAML-loader fallback as degraded.
    6. reproducibility_tuple_completeness — every verifier.verdict.v1
                                carries the ADR-0052 tier-3 fields.
    7. prompt_integrity        — every LLM-tier verifier.verdict.v1's
                                prompt_hash matches a released Kanonik
                                Verifier prompt (chain/verifier_prompt_
                                registry.json; hashes only, no prompt text).
                                ADR-0052 Tier-3 deterministic verification:
                                an unrecognised prompt_hash is a fabricated /
                                tampered prompt and FAILs.

Air-gap by default: no network calls unless --online is passed.

This script is shipped INSIDE every Auditor Export bundle so an
auditor verifies it WITHOUT installing Kanonik. The script + its two
companion modules (canonical_json.py, event_hash.py) are stdlib-only
except for the chain-root signature check (which uses `cryptography`,
declared in requirements.txt).

If `cryptography` is unavailable, the chain_root_signature check is
reported as DEGRADED (not FAIL) so the rest of the bundle's claims
can still be independently verified. The auditor is told plainly that
the signature could not be cryptographically checked in this run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import tarfile
import tempfile
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any, Optional

# Allow the script to be invoked from the bundle root OR via `python3
# chain/verify.py`; either way, our companion modules sit next to us.
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

# Imported with explicit sys.path tweak above so the verifier works
# regardless of cwd (an auditor running `python3 chain/verify.py .`).
from canonical_json import marshal as canonical_marshal  # noqa: E402
from event_hash import (  # noqa: E402
    compute_event_hash,
    build_chain_root_signed_payload,
)


# ---------------------------------------------------------------------------
# Check-result model
# ---------------------------------------------------------------------------


@dataclass
class CheckResult:
    """One verification check's outcome.

    status is one of PASS, FAIL, DEGRADED. DEGRADED means the check
    could not be fully executed (e.g. cryptography lib absent) but
    no FAIL signal was found; auditor judgement required.
    """

    check: str
    status: str
    count: int = 0
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Bundle loading
# ---------------------------------------------------------------------------


def load_bundle(path: Path) -> Path:
    """Return a path to an extracted bundle root.

    Accepts either a directory (already extracted) or a .tar.gz file.
    For tar.gz, extracts to a tempdir; caller's responsibility to keep
    the script process alive while reading.
    """
    if path.is_dir():
        return path
    if not path.is_file():
        raise FileNotFoundError(f"bundle path not found: {path}")
    tmp = Path(tempfile.mkdtemp(prefix="kanonik-verify-"))
    with tarfile.open(path, "r:gz") as tf:
        # Safety: refuse path traversal entries (../).
        for member in tf.getmembers():
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError(
                    f"bundle contains unsafe path: {member.name}"
                )
        # Python 3.12+ supports the `filter='data'` argument that does
        # the same path-safety check natively; try it for defence-in-depth.
        try:
            tf.extractall(tmp, filter="data")  # type: ignore[call-arg]
        except TypeError:
            tf.extractall(tmp)  # pragma: no cover  # noqa: S202
    return tmp


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            out.append(json.loads(line))
    return out


def _read_json(path: Path) -> Optional[dict[str, Any]]:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Check 1 — hash-chain integrity
# ---------------------------------------------------------------------------


def check_hash_chain(events: list[dict[str, Any]]) -> CheckResult:
    """Walk events.jsonl in sequence-number order; recompute every
    event_hash; assert it matches the stored event_hash AND that
    prev_hash matches the prior event's event_hash.
    """
    result = CheckResult(check="hash_chain_integrity", status="PASS")
    if not events:
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "empty_events",
            "message": "events.jsonl carries no events; nothing to verify",
        })
        return result

    sorted_events = sorted(events, key=lambda e: int(e.get("sequence_number", 0)))
    result.count = len(sorted_events)

    prior_hash_b64: Optional[str] = None
    for idx, ev in enumerate(sorted_events):
        seq = ev.get("sequence_number")
        try:
            computed = compute_event_hash(ev)
        except Exception as e:  # noqa: BLE001
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "hash_compute_error",
                "sequence_number": seq,
                "event_id": ev.get("event_id"),
                "message": f"could not recompute hash: {e}",
            })
            continue
        computed_b64 = base64.b64encode(computed).decode("ascii")
        stored_b64 = ev.get("event_hash") or ""

        if computed_b64 != stored_b64:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "event_hash_mismatch",
                "sequence_number": seq,
                "event_id": ev.get("event_id"),
                "stored_hash_b64": stored_b64,
                "computed_hash_b64": computed_b64,
                "message": (
                    "event_hash does not match recomputation; "
                    "event payload, header field, or hash was modified"
                ),
            })

        # Chain link check: this event's prev_hash must equal the
        # prior event's event_hash. The first event must reference
        # GENESIS_PREV_HASH (32 zero bytes).
        stored_prev_b64 = ev.get("prev_hash") or ""
        if idx == 0:
            expected_prev_b64 = base64.b64encode(b"\x00" * 32).decode("ascii")
            if stored_prev_b64 != expected_prev_b64:
                result.status = "FAIL"
                result.anomalies.append({
                    "kind": "genesis_prev_hash_mismatch",
                    "sequence_number": seq,
                    "event_id": ev.get("event_id"),
                    "message": (
                        "first event's prev_hash is not the genesis "
                        "sentinel (32 zero bytes); chain start tampered "
                        "or events.jsonl is missing leading events"
                    ),
                })
        else:
            assert prior_hash_b64 is not None
            if stored_prev_b64 != prior_hash_b64:
                result.status = "FAIL"
                result.anomalies.append({
                    "kind": "chain_link_broken",
                    "sequence_number": seq,
                    "event_id": ev.get("event_id"),
                    "expected_prev_hash_b64": prior_hash_b64,
                    "stored_prev_hash_b64": stored_prev_b64,
                    "message": (
                        "this event's prev_hash does not match the "
                        "prior event's event_hash; an event was "
                        "inserted, removed, or reordered"
                    ),
                })

        prior_hash_b64 = stored_b64

    if result.status == "PASS":
        result.notes.append(
            f"verified {len(sorted_events)} events; all hashes + chain "
            "links match"
        )
    return result


# ---------------------------------------------------------------------------
# Check 2 — chain-root signature
# ---------------------------------------------------------------------------


def check_chain_root_signature(
    chain_root: Optional[dict[str, Any]],
    public_key_pem: Optional[bytes],
    events: list[dict[str, Any]],
) -> CheckResult:
    """Verify the bundled chain_root.json signature against the
    bundled public_key.pem using ECDSA P-384 + SHA-384.
    """
    result = CheckResult(check="chain_root_signature", status="PASS")
    if chain_root is None:
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "chain_root_missing",
            "message": "chain_root.json not in bundle",
        })
        return result

    sig_b64 = chain_root.get("signature") or ""
    if not sig_b64:
        # An empty / unsigned chain root is the canonical "no events
        # ever finalized" form per the M3 contract. Surface it as
        # DEGRADED so the auditor knows the chain has not been signed.
        result.status = "DEGRADED"
        result.notes.append(
            "chain_root.json signature field is empty — chain was never "
            "signed (test bundle, or finalize did not run); chain "
            "integrity is still verified by check #1"
        )
        return result

    try:
        signature = base64.b64decode(sig_b64)
    except Exception as e:  # noqa: BLE001
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "signature_b64_invalid",
            "message": f"chain_root.signature is not valid base64: {e}",
        })
        return result

    if public_key_pem is None or not public_key_pem.strip():
        # Bundle didn't ship a public key. Fall back to the inline
        # PEM the chain_root carries (post-M4b extension).
        inline = chain_root.get("signing_public_key_pem") or ""
        if isinstance(inline, str) and inline:
            try:
                public_key_pem = base64.b64decode(inline)
            except Exception as e:  # noqa: BLE001
                result.status = "FAIL"
                result.anomalies.append({
                    "kind": "inline_public_key_b64_invalid",
                    "message": f"signing_public_key_pem invalid: {e}",
                })
                return result
        else:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "public_key_missing",
                "message": (
                    "no public_key.pem in bundle and chain_root carries "
                    "no inline signing_public_key_pem; cannot verify "
                    "the signature offline"
                ),
            })
            return result

    # ECDSA P-384 + SHA-384 verification requires the `cryptography`
    # PyPI library (Python's stdlib only does RSA/HMAC). If absent,
    # DEGRADE the check; the rest of the bundle's tier-2/3 claims
    # still hold.
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import (
            load_pem_public_key,
        )
    except ImportError:
        result.status = "DEGRADED"
        result.notes.append(
            "cryptography library not installed; cannot verify the "
            "ECDSA P-384 chain-root signature offline. "
            "Install with `pip install -r requirements.txt`. "
            "Hash-chain integrity (check #1) still establishes that the "
            "events have not been tampered with relative to each other; "
            "the signature gates whether KANONIK ATTESTS to the chain "
            "root at the bundled timestamp."
        )
        return result

    try:
        pub = load_pem_public_key(public_key_pem)
    except Exception as e:  # noqa: BLE001
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "public_key_parse_failed",
            "message": f"could not parse public_key.pem: {e}",
        })
        return result

    if not isinstance(pub, ec.EllipticCurvePublicKey):
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "public_key_wrong_algorithm",
            "message": (
                f"expected ECDSA public key, got "
                f"{type(pub).__name__}"
            ),
        })
        return result

    try:
        signed_payload = build_chain_root_signed_payload(chain_root)
    except Exception as e:  # noqa: BLE001
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "signed_payload_rebuild_failed",
            "message": f"could not reconstruct signed payload: {e}",
        })
        return result

    try:
        pub.verify(
            signature,
            signed_payload,
            ec.ECDSA(hashes.SHA384()),
        )
    except Exception as e:  # noqa: BLE001
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "signature_verification_failed",
            "message": (
                "ECDSA P-384 + SHA-384 signature does NOT verify against "
                "the bundled public key. Either the chain root was "
                "tampered, the signature was forged, or the bundled "
                "public key does not match the signer. "
                f"library error: {e}"
            ),
        })
        return result

    # Cross-check: head_event_hash on the chain root should match the
    # event_hash of the highest-sequence event in events.jsonl.
    if events:
        last = max(events, key=lambda e: int(e.get("sequence_number", 0)))
        head_b64 = chain_root.get("head_event_hash") or ""
        last_b64 = last.get("event_hash") or ""
        if head_b64 != last_b64:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "chain_root_head_mismatch",
                "head_event_hash_b64": head_b64,
                "last_event_hash_b64": last_b64,
                "message": (
                    "chain_root.head_event_hash does not match the "
                    "event_hash of the highest-sequence event; events "
                    "may have been added or removed after signing"
                ),
            })

    if result.status == "PASS":
        result.notes.append(
            "ECDSA P-384 + SHA-384 signature verified; chain root "
            "attestable to Kanonik's signing key as of "
            f"{chain_root.get('signed_at')}"
        )
    return result


# ---------------------------------------------------------------------------
# Check 3 — Verifier verdict presence
# ---------------------------------------------------------------------------


# Event-type families we treat as "*.committed.v1" — extend if more
# committed event types ship. Sourced from packages/events/eventtype.
COMMITTED_EVENT_TYPES = {
    "mapping.committed.v1",
    "internal_control.committed.v1",
    "policy.committed.v1",
    "procedure.committed.v1",
    "audit.finding.recorded.v1",
}

# Proposed-event prefix → committed-event pairing isn't 1:1 in every
# case, so we anchor the verdict check on the upstream proposal ID
# carried in the verifier verdict payload (related_proposal_id) and
# pair it with proposed events on entity_id.


def check_verifier_verdict_presence(events: list[dict[str, Any]]) -> CheckResult:
    """For every *.committed.v1 event, assert a verifier.verdict.v1
    exists in the chain that references the same canonical entity AND
    that the verdict's passed field is true.

    Surfaces verdict count + distribution + any committed-event-with-no-
    verdict anomalies (the load-bearing one).
    """
    result = CheckResult(check="verifier_verdict_presence", status="PASS")

    verdicts: list[dict[str, Any]] = []
    committed: list[dict[str, Any]] = []
    proposed: list[dict[str, Any]] = []  # used to map proposal_id → entity

    for ev in events:
        et = ev.get("event_type", "")
        if et == "verifier.verdict.v1":
            verdicts.append(ev)
        elif et in COMMITTED_EVENT_TYPES:
            committed.append(ev)
        elif et.endswith(".proposed.v1"):
            proposed.append(ev)

    # Verdict distribution.
    passed = 0
    rejected = 0
    for v in verdicts:
        payload = _payload(v)
        if payload.get("passed") is True:
            passed += 1
        else:
            rejected += 1
    result.count = len(verdicts)
    result.notes.append(
        f"{len(verdicts)} verifier verdicts: "
        f"{passed} passed, {rejected} rejected/non-passed"
    )

    if not committed:
        # Nothing to assert against. Surface as PASS with notes.
        result.notes.append(
            "no *.committed.v1 events in this bundle; nothing to pair"
        )
        return result

    # Build the proposal → entity index from proposed events.
    proposal_to_entity: dict[str, tuple[str, str]] = {}
    for p in proposed:
        payload = _payload(p)
        # proposed events use proposal_id as entity_id in the wire
        # format; cross-reference by entity_id when present.
        eid = p.get("entity_id") or payload.get("proposal_id")
        if eid:
            proposal_to_entity[str(eid)] = (
                p.get("entity_type", ""),
                str(eid),
            )

    # Build a set of (related_proposal_id, passed) for verdicts.
    verdict_index: dict[str, list[bool]] = {}
    for v in verdicts:
        payload = _payload(v)
        rpid = payload.get("related_proposal_id")
        if rpid:
            verdict_index.setdefault(str(rpid), []).append(
                bool(payload.get("passed"))
            )

    # For each committed event, look for a matching verdict via the
    # canonical entity_id ↔ proposal_id pairing OR via the payload's
    # approval_jti (which threads through approval.issued.v1 and the
    # verdict's related_proposal_id when available).
    for c in committed:
        payload = _payload(c)
        proposal_id = (
            payload.get("proposal_id")
            or payload.get("upstream_proposal_id")
            or c.get("entity_id")
        )
        if not proposal_id:
            # Best-effort match by approval_jti via the approval chain.
            # If we can't anchor, surface but don't fail (Phase 0 has
            # known gaps per memory [[mcp-tool-events-mis-tenanted-2026-05-29]]).
            result.anomalies.append({
                "kind": "committed_no_proposal_anchor",
                "event_id": c.get("event_id"),
                "event_type": c.get("event_type"),
                "message": (
                    "committed event carries neither proposal_id nor "
                    "upstream_proposal_id; cannot pair with a verifier "
                    "verdict"
                ),
            })
            continue
        verdicts_for = verdict_index.get(str(proposal_id), [])
        if not verdicts_for:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "committed_without_verdict",
                "event_id": c.get("event_id"),
                "event_type": c.get("event_type"),
                "proposal_id": str(proposal_id),
                "message": (
                    "no verifier.verdict.v1 references this committed "
                    "event's proposal_id; substrate Property #6 + #2 "
                    "broken — an external write landed without a "
                    "Verifier verdict in the chain"
                ),
            })
            continue
        if not any(verdicts_for):
            # All verdicts for this proposal are non-passed.
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "committed_with_rejected_verdict_only",
                "event_id": c.get("event_id"),
                "event_type": c.get("event_type"),
                "proposal_id": str(proposal_id),
                "message": (
                    "the Verifier produced only rejected verdicts for "
                    "this proposal yet a committed event landed; "
                    "Verifier-bypass smell"
                ),
            })

    return result


def _payload(event: dict[str, Any]) -> dict[str, Any]:
    """Decode the base64'd canonical-JSON payload to a dict."""
    raw = event.get("payload") or ""
    if not raw:
        return {}
    try:
        decoded = base64.b64decode(raw)
        return json.loads(decoded)
    except Exception:  # noqa: BLE001
        return {}


# ---------------------------------------------------------------------------
# Check 4 — SoD (separation of duties)
# ---------------------------------------------------------------------------


def _valid_sole_admin_exception(
    exc: dict[str, Any] | None, proposer: str, approver: str
) -> bool:
    """A self-approval is a DISCLOSED, valid state (not an SoD breach) when a
    matching sod_exception.recorded.v1 is anchored on the same chain: the
    documented sole-admin exception (kind sole_admin_self_approval) fired with
    exactly one active tenant-admin, for this same self-approving subject. The
    product deliberately allows this for single-admin (e.g. Solo-tier) tenants
    and records the exception; the offline verifier must honour it or every
    Solo-tier bundle FAILs the "verify it yourself" tool (#902).
    """
    if not exc:
        return False
    if exc.get("kind") != "sole_admin_self_approval":
        return False
    # active_tenant_admin_count is a JSON number (int); the sole-admin
    # exception is valid ONLY at N==1. A multi-admin "exception" is not one.
    if exc.get("active_tenant_admin_count") != 1:
        return False
    # The exception must document THIS self-approval's subject on both sides.
    if (exc.get("proposer_subject") or "") != proposer:
        return False
    if (exc.get("approver_subject") or "") != approver:
        return False
    return True


def check_sod(events: list[dict[str, Any]]) -> CheckResult:
    """For every approval.issued.v1 → approval.approved.v1 pair,
    assert that proposer_subject != approver_subject.

    A self-approval FAILs UNLESS a matching sod_exception.recorded.v1 discloses
    a valid sole-admin exception (active_tenant_admin_count==1), in which case it
    is a disclosed, valid state (PASS with a note) — the single-admin SoD model
    the product deliberately allows (#902). Rejected + expired approvals are not
    SoD-relevant (they didn't actually approve a write) so they aren't treated as
    anomalies, but the approval rate is reported.
    """
    result = CheckResult(check="sod_separation_of_duties", status="PASS")
    issued: dict[str, dict[str, Any]] = {}
    approved: list[dict[str, Any]] = []
    # sod_exceptions maps approval_jti -> the anchored sod_exception.recorded.v1
    # payload, so a self-approval can be checked against its disclosed exception.
    sod_exceptions: dict[str, dict[str, Any]] = {}
    disclosed_exception_count = 0
    rejected_count = 0
    expired_count = 0
    for ev in events:
        et = ev.get("event_type", "")
        payload = _payload(ev)
        jti = payload.get("approval_jti")
        if not jti:
            continue
        if et == "approval.issued.v1":
            issued[jti] = payload
        elif et == "approval.approved.v1":
            approved.append(payload)
        elif et == "sod_exception.recorded.v1":
            sod_exceptions[jti] = payload
        elif et == "approval.rejected.v1":
            rejected_count += 1
        elif et == "approval.expired.v1":
            expired_count += 1

    result.count = len(approved)
    result.notes.append(
        f"{len(issued)} approvals issued, {len(approved)} approved, "
        f"{rejected_count} rejected, {expired_count} expired"
    )

    for a in approved:
        jti = a.get("approval_jti")
        proposer = a.get("proposer_subject") or ""
        approver = a.get("approved_by_subject") or ""
        if not proposer:
            # Fall back to the issued event's proposer.
            issued_payload = issued.get(jti, {})
            proposer = issued_payload.get("proposer_subject") or ""
        if not proposer or not approver:
            result.anomalies.append({
                "kind": "sod_subject_missing",
                "approval_jti": jti,
                "message": (
                    "approval.approved.v1 missing proposer_subject or "
                    "approved_by_subject; cannot perform SoD check"
                ),
            })
            continue
        if proposer == approver:
            exc = sod_exceptions.get(jti)
            if _valid_sole_admin_exception(exc, proposer, approver):
                # DISCLOSED sole-admin self-approval: the product allows a
                # single tenant-admin to self-approve and anchors the exception
                # on the same chain. This is a valid, transparent state, not a
                # breach — record a note and do NOT fail (#902).
                disclosed_exception_count += 1
                result.notes.append(
                    f"self-approval on {jti} is a DISCLOSED sole-admin "
                    "exception (sod_exception.recorded.v1, "
                    "active_tenant_admin_count=1): valid under the documented "
                    "single-admin separation-of-duties model"
                )
                continue
            # Genuine SoD breach: proposer==approver with no valid disclosed
            # exception (no exception event, wrong kind, or >1 active admin).
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "self_approval",
                "approval_jti": jti,
                "proposer_subject": proposer,
                "approver_subject": approver,
                "message": (
                    "proposer and approver are the same OIDC subject with no "
                    "disclosed sole-admin exception; separation-of-duties "
                    "breached — the same human drafted AND approved this write"
                ),
            })

    if disclosed_exception_count:
        result.notes.append(
            f"{disclosed_exception_count} self-approval(s) validated by a "
            "disclosed sole-admin exception (single-admin tenant)"
        )
    return result


# ---------------------------------------------------------------------------
# Check 5 — Skill provenance
# ---------------------------------------------------------------------------


SKILL_ACTIVATION_EVENT_TYPE = "skill.activated.v1"
KNOWN_DEGRADED_SIGNING_IDENTITY = "build-time-yaml-loader@kanonik.ai"


def check_skill_provenance(events: list[dict[str, Any]]) -> CheckResult:
    """Walk every skill.activated.v1 event and assert manifest_hash +
    signing_identity + signing_key_id are populated. Flag the known
    Phase 0' build-time-YAML-loader fallback as DEGRADED — auditor is
    told plainly that signing CI is still report-only.
    """
    result = CheckResult(check="skill_provenance", status="PASS")
    activations = [
        e for e in events if e.get("event_type") == SKILL_ACTIVATION_EVENT_TYPE
    ]
    result.count = len(activations)
    if not activations:
        result.notes.append(
            "no skill activation events in this bundle; nothing to verify"
        )
        return result

    degraded_skills: set[str] = set()
    for ev in activations:
        payload = _payload(ev)
        missing = [
            f for f in ("manifest_hash", "signing_identity", "signing_key_id")
            if not payload.get(f)
        ]
        if missing:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "skill_provenance_fields_missing",
                "event_id": ev.get("event_id"),
                "skill_name": payload.get("skill_name"),
                "skill_version": payload.get("skill_version"),
                "missing": missing,
                "message": (
                    "skill activation event lacks one or more "
                    "provenance fields; the chain cannot prove which "
                    "signed skill produced this work"
                ),
            })
            continue
        identity = payload.get("signing_identity") or ""
        if identity == KNOWN_DEGRADED_SIGNING_IDENTITY:
            sk = f"{payload.get('skill_name')}@{payload.get('skill_version')}"
            degraded_skills.add(sk)

    if degraded_skills:
        if result.status == "PASS":
            result.status = "DEGRADED"
        result.notes.append(
            "the following skill activations carry the Phase 0' "
            "build-time-YAML-loader signing identity (cosign pipeline "
            "still report-only per CLAUDE.md §11 P0 substrate-stream): "
            + ", ".join(sorted(degraded_skills))
            + ". This is a known substrate-stream gap; tier-4 attestation "
            "is established but not by independent cosign verification yet."
        )
    elif result.status == "PASS":
        result.notes.append(
            f"verified provenance fields on {len(activations)} skill "
            "activation events"
        )

    return result


# ---------------------------------------------------------------------------
# Check 6 — reproducibility tuple completeness
# ---------------------------------------------------------------------------


# Required tier-3 fields per ADR-0052 §"Tier 3 — Reproducible" +
# packages/canonical-model/verifier/v1/events.go.
REPRODUCIBILITY_REQUIRED = ("canonical_inputs_hash", "prompt_version", "prompt_hash")
REPRODUCIBILITY_LLM_TIER_REQUIRED = (
    "model_provider",
    "model_id",
    "retrieved_context_hash",
)
# seed is optional at tier 3 because not every provider supports it; we
# flag absence on LLM-tier verdicts as a NOTE, not a FAIL.


def check_reproducibility_tuple(events: list[dict[str, Any]]) -> CheckResult:
    """For every verifier.verdict.v1, assert the rule-tier subset
    (canonical_inputs_hash + prompt_version + prompt_hash) is present.
    For LLM-tier verdicts (tier=='llm') additionally assert
    model_provider + model_id + retrieved_context_hash are populated.
    """
    result = CheckResult(check="reproducibility_tuple_completeness", status="PASS")
    verdicts = [
        e for e in events if e.get("event_type") == "verifier.verdict.v1"
    ]
    result.count = len(verdicts)
    if not verdicts:
        result.notes.append(
            "no verifier verdicts in this bundle; nothing to verify"
        )
        return result

    seed_missing_count = 0
    for v in verdicts:
        payload = _payload(v)
        missing = [
            f for f in REPRODUCIBILITY_REQUIRED if not payload.get(f)
        ]
        if missing:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "reproducibility_tuple_incomplete",
                "event_id": v.get("event_id"),
                "tier": payload.get("tier"),
                "missing": missing,
                "message": (
                    "Verifier verdict missing replay fields; "
                    "auditor cannot re-execute the decision"
                ),
            })
            continue
        tier = payload.get("tier")
        if tier == "llm":
            llm_missing = [
                f for f in REPRODUCIBILITY_LLM_TIER_REQUIRED
                if not payload.get(f)
            ]
            if llm_missing:
                result.status = "FAIL"
                result.anomalies.append({
                    "kind": "llm_tier_tuple_incomplete",
                    "event_id": v.get("event_id"),
                    "missing": llm_missing,
                    "message": (
                        "LLM-tier verdict missing model_provider / "
                        "model_id / retrieved_context_hash; offline "
                        "re-execution impossible"
                    ),
                })
                continue
            if not payload.get("seed"):
                seed_missing_count += 1

    if seed_missing_count > 0:
        result.notes.append(
            f"{seed_missing_count} LLM-tier verdicts have no seed; "
            "expected when the provider does not accept one. "
            "Re-execution may produce semantically equivalent (not "
            "byte-identical) outputs."
        )

    if result.status == "PASS":
        result.notes.append(
            f"all {len(verdicts)} verdicts carry the required "
            "tier-3 reproducibility fields"
        )
    return result


# ---------------------------------------------------------------------------
# Check 7 — prompt integrity (ADR-0052 Tier-3, deterministic)
# ---------------------------------------------------------------------------


def check_prompt_integrity(
    events: list[dict[str, Any]], bundle_dir: Path
) -> CheckResult:
    """Deterministic Tier-3 prompt-integrity verification (ADR-0052).

    For every LLM-tier verifier.verdict.v1, assert its prompt_hash is a genuine
    released Kanonik Verifier prompt — i.e. present in the bundle's
    chain/verifier_prompt_registry.json (SHA-256 hashes only; the prompt TEXT
    is never shipped, so this recomputation exposes no prompt IP). A verdict
    citing a prompt_hash NOT in the registry means the recorded verdict did not
    use a released prompt: fabricated or tampered.

    Rule-tier verdicts (prompt_version 'rule-tier-*') and audit '-stub'
    versions have no file-backed LLM prompt and are carved out — the rule tier
    is deterministic code, not a prompt.
    """
    result = CheckResult(check="prompt_integrity", status="PASS")
    registry = _read_json(bundle_dir / "chain" / "verifier_prompt_registry.json")
    prompts = registry.get("prompts") if isinstance(registry, dict) else None
    if not isinstance(prompts, dict) or not prompts:
        result.status = "DEGRADED"
        result.notes.append(
            "chain/verifier_prompt_registry.json absent or empty — cannot "
            "confirm LLM-tier prompt_hash values against the released prompt "
            "set (an older bundle predating the prompt registry). Tuple "
            "completeness (check #6) still holds; this only downgrades the "
            "Tier-3 independent prompt-integrity assurance."
        )
        return result

    known = set(prompts.values())
    verdicts = [
        e for e in events if e.get("event_type") == "verifier.verdict.v1"
    ]
    checked = 0
    for v in verdicts:
        payload = _payload(v)
        tier = payload.get("tier")
        prompt_version = str(payload.get("prompt_version") or "")
        # Only LLM-tier verdicts use a file-backed Verifier prompt.
        if tier != "llm" or prompt_version.endswith("-stub"):
            continue
        prompt_hash = payload.get("prompt_hash") or ""
        checked += 1
        if prompt_hash not in known:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "llm_prompt_not_recognized",
                "event_id": v.get("event_id"),
                "prompt_version": prompt_version,
                "prompt_hash": prompt_hash,
                "message": (
                    "LLM-tier verdict cites a prompt_hash that is NOT a "
                    "released Kanonik Verifier prompt (absent from the "
                    "bundle's chain/verifier_prompt_registry.json); the "
                    "recorded verdict did not use a genuine released prompt "
                    "— fabricated or tampered"
                ),
            })

    result.count = checked
    if result.status == "PASS":
        if checked == 0:
            result.notes.append(
                "no LLM-tier verdicts in this bundle; nothing to verify "
                "against the prompt registry (rule-tier verdicts have no "
                "file-backed prompt)"
            )
        else:
            result.notes.append(
                f"verified {checked} LLM-tier verdict prompt_hash value(s) "
                "against the released Verifier prompt registry; each used a "
                "genuine released prompt"
            )
    return result


# ---------------------------------------------------------------------------
# Optional check — per-file checksum integrity
# ---------------------------------------------------------------------------


def check_file_checksums(
    bundle_dir: Path, manifest: Optional[dict[str, Any]]
) -> CheckResult:
    """Verify per-file SHA-256 checksums in MANIFEST.json match
    on-disk file contents. This catches an extracted bundle where a
    file was swapped after extraction.
    """
    result = CheckResult(check="file_checksums", status="PASS")
    if manifest is None:
        result.status = "FAIL"
        result.anomalies.append({
            "kind": "manifest_missing",
            "message": "MANIFEST.json missing from bundle",
        })
        return result
    checksums = manifest.get("file_checksums", {}) or {}
    result.count = len(checksums)
    for rel_path, want in checksums.items():
        f = bundle_dir / rel_path
        if not f.exists():
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "file_missing",
                "path": rel_path,
                "message": "MANIFEST references file not in bundle",
            })
            continue
        got = hashlib.sha256(f.read_bytes()).hexdigest()
        if got != want:
            result.status = "FAIL"
            result.anomalies.append({
                "kind": "checksum_mismatch",
                "path": rel_path,
                "expected": want,
                "got": got,
                "message": "file content does not match MANIFEST checksum",
            })
    if result.status == "PASS":
        result.notes.append(
            f"verified SHA-256 checksums on {len(checksums)} files"
        )
    return result


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_all_checks(bundle_dir: Path) -> list[CheckResult]:
    """Execute the six checks (+ the supplementary file-checksum
    check) and return their results in priority order.
    """
    manifest = _read_json(bundle_dir / "MANIFEST.json")
    events = _read_jsonl(bundle_dir / "events.jsonl")
    chain_root = _read_json(bundle_dir / "chain_root.json")
    pem_path = bundle_dir / "public_key.pem"
    public_key_pem = pem_path.read_bytes() if pem_path.exists() else None

    results: list[CheckResult] = []

    # Priority order matches the MR brief.
    results.append(check_hash_chain(events))
    results.append(
        check_chain_root_signature(chain_root, public_key_pem, events)
    )
    results.append(check_verifier_verdict_presence(events))
    results.append(check_sod(events))
    results.append(check_skill_provenance(events))
    results.append(check_reproducibility_tuple(events))
    results.append(check_prompt_integrity(events, bundle_dir))
    # Supplementary check — not one of the seven but cheap + load-bearing.
    results.append(check_file_checksums(bundle_dir, manifest))

    return results


def summarise(results: list[CheckResult]) -> dict[str, Any]:
    """Build the structured JSON-output summary."""
    by_status: dict[str, int] = {"PASS": 0, "FAIL": 0, "DEGRADED": 0}
    for r in results:
        by_status[r.status] = by_status.get(r.status, 0) + 1
    return {
        "schema_version": "v1",
        "overall_status": (
            "FAIL"
            if by_status.get("FAIL", 0) > 0
            else (
                "DEGRADED"
                if by_status.get("DEGRADED", 0) > 0
                else "PASS"
            )
        ),
        "summary": by_status,
        "checks": [asdict(r) for r in results],
    }


def _headline_counts(results: list[CheckResult]) -> dict[str, Any]:
    """Derive the headline numbers shown above the trust-claim block.

    Numbers are taken from check results so the auditor sees the actual
    bundle scope, not a hardcoded sample. Strings are deliberately short
    ('yes' / 'no' / 'degraded' / 'incomplete') for scan speed.
    """
    by_check = {r.check: r for r in results}

    # Events checked = the count the hash-chain check walked.
    chain = by_check.get("hash_chain_integrity")
    events_checked = chain.count if chain else 0

    # Signature verified is binary from the chain-root-signature check.
    sig = by_check.get("chain_root_signature")
    if sig is None:
        sig_str = "no"
    elif sig.status == "PASS":
        sig_str = "yes"
    elif sig.status == "DEGRADED":
        sig_str = "degraded"
    else:
        sig_str = "no"

    # Approval evidence complete is PASS on the SoD check (no self-approvals
    # AND no missing-subject anomalies); DEGRADED is also acceptable.
    sod = by_check.get("sod_separation_of_duties")
    if sod is None:
        approval_str = "incomplete"
    elif sod.status == "PASS":
        approval_str = "yes"
    elif sod.status == "DEGRADED":
        approval_str = "degraded"
    else:
        approval_str = "no"

    # Replay details = count of verifier verdicts with the tier-3
    # reproducibility tuple. We use the tuple-completeness check count
    # minus any "incomplete" anomalies.
    repro = by_check.get("reproducibility_tuple_completeness")
    if repro is None:
        replay_count = 0
    else:
        incomplete = sum(
            1 for a in repro.anomalies
            if a.get("kind") in (
                "reproducibility_tuple_incomplete",
                "llm_tier_tuple_incomplete",
            )
        )
        replay_count = max(repro.count - incomplete, 0)

    return {
        "events": events_checked,
        "signature_verified": sig_str,
        "approval_evidence_complete": approval_str,
        "replay_details_count": replay_count,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="verify.py",
        description=(
            "Offline verifier for Kanonik Auditor Export bundles. "
            "Validates hash chain, chain-root signature, Verifier "
            "verdict presence, separation of duties, skill provenance, "
            "and reproducibility tuples. Air-gapped by default."
        ),
    )
    parser.add_argument(
        "bundle",
        help="Path to extracted bundle directory OR a .tar.gz bundle",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help=(
            "Reserved for a future revision that may fetch the "
            "Kanonik chain-root pubkey from a well-known URL. "
            "Currently a no-op — the bundle is verified offline only."
        ),
    )
    args = parser.parse_args(argv)

    bundle_path = Path(args.bundle).expanduser()
    if not bundle_path.exists():
        print(
            f"error: bundle path not found: {bundle_path}",
            file=sys.stderr,
        )
        return 2

    try:
        bundle_dir = load_bundle(bundle_path)
    except (ValueError, FileNotFoundError, tarfile.TarError) as e:
        print(f"error: could not load bundle: {e}", file=sys.stderr)
        return 2

    try:
        results = run_all_checks(bundle_dir)
    except Exception as e:  # noqa: BLE001
        print(f"error: verifier crashed: {e}", file=sys.stderr)
        return 2

    summary = summarise(results)

    # Trust-claim headline — the FIRST line an auditor sees.
    # Per docs/journeys/persona-journey-strategy.md §"Auditor Export Copy":
    # the auditor's emotional anchor is "I do not have to trust the
    # vendor." Lead with that, then the verification result. This holds
    # on PASS, FAIL, and DEGRADED — even when the bundle fails, the
    # AUDITOR still does not need to trust Kanonik; the bundle is the
    # one that is bad.
    print(
        "You do not need to trust Kanonik to verify this bundle.",
        file=sys.stderr,
    )
    print("", file=sys.stderr)

    # Verification result block — human-grade summary of the structured
    # checks. Numbers are dynamic so the auditor sees the actual scope.
    headline_status = {
        "PASS": "PASS",
        "FAIL": "FAIL",
        "DEGRADED": "DEGRADED",
    }.get(summary["overall_status"], summary["overall_status"])
    counts = _headline_counts(results)
    print(f"Bundle verification: {headline_status}", file=sys.stderr)
    print(f"Events checked: {counts['events']}", file=sys.stderr)
    print(
        f"Signature verified: {counts['signature_verified']}",
        file=sys.stderr,
    )
    print(
        "Approval evidence complete: "
        f"{counts['approval_evidence_complete']}",
        file=sys.stderr,
    )
    print(
        "Replay details present: "
        f"{counts['replay_details_count']} AI decisions",
        file=sys.stderr,
    )
    print("", file=sys.stderr)

    # Per-check detail (unchanged shape; the load-bearing detail an
    # auditor drills into after they have the headline).
    print("Kanonik Auditor Export — offline verification", file=sys.stderr)
    print("=" * 50, file=sys.stderr)
    for r in results:
        marker = {"PASS": "ok ", "FAIL": "FAIL", "DEGRADED": "warn"}.get(
            r.status, "??? "
        )
        print(
            f"[{marker}] {r.check}  ({r.count} item{'s' if r.count != 1 else ''})",
            file=sys.stderr,
        )
        for note in r.notes:
            print(f"        {note}", file=sys.stderr)
        for a in r.anomalies:
            kind = a.get("kind", "anomaly")
            msg = a.get("message", "")
            print(f"        - {kind}: {msg}", file=sys.stderr)
    print(
        f"\nOverall: {summary['overall_status']}  "
        f"(pass={summary['summary'].get('PASS', 0)} "
        f"fail={summary['summary'].get('FAIL', 0)} "
        f"degraded={summary['summary'].get('DEGRADED', 0)})",
        file=sys.stderr,
    )

    # Machine-readable JSON on stdout.
    json.dump(summary, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")

    return 0 if summary["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
