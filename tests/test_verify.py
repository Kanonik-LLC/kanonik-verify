# editorconfig-checker-disable-file
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kanonik LLC
"""Unit tests for chain/verify.py.

These cover the pure-function check logic against fixture event lists.
Round-trip integration with real Go-built bundles lives in the
verify_integration_test.go file (Go side); this file exercises the
Python module against synthetic event dicts to keep CI fast.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import verify  # noqa: E402
from event_hash import build_chain_root_signed_payload  # noqa: E402


def b64_zeros(n: int = 32) -> str:
    return base64.b64encode(b"\x00" * n).decode("ascii")


def b64_random(seed: int) -> str:
    # Deterministic non-zero 32-byte payload.
    return base64.b64encode(bytes([(seed + i) & 0xFF for i in range(32)])).decode("ascii")


def make_event(
    seq: int,
    event_type: str = "audit.session.created.v1",
    payload: dict | None = None,
    *,
    prev_hash_b64: str | None = None,
    event_hash_b64: str | None = None,
) -> dict:
    """Build a fixture event dict with the JSONL field shape."""
    payload = payload or {}
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return {
        "tenant_id": "00000000-0000-0000-0000-00000000aaaa",
        "event_id": f"00000000-0000-0000-0000-{seq:012d}",
        "event_type": event_type,
        "schema_version": "v1",
        "entity_type": "test_entity",
        "entity_id": f"00000000-0000-0000-0000-{seq+1000:012d}",
        "idempotency_key": f"11111111-1111-1111-1111-{seq:012d}",
        "valid_time": "2026-05-30T12:00:00Z",
        "caller_subject": "founder@example.com",
        "caller_tool": "test",
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "sequence_number": seq,
        "transaction_time": "2026-05-30T12:00:00.000001Z",
        "prev_hash": prev_hash_b64 or b64_zeros(),
        "event_hash": event_hash_b64 or b64_random(seq),
    }


class TestCheckSoD(unittest.TestCase):
    def _approval_events(self, proposer: str, approver: str) -> list[dict]:
        issued = make_event(
            1,
            event_type="approval.issued.v1",
            payload={
                "schema_version": "v1",
                "tenant_id": "t",
                "approval_jti": "jti-1",
                "proposal_id": "p-1",
                "entity_type": "policy",
                "delivery_channels": ["email"],
                "signed_by_key_id": "k-1",
                "proposer_subject": proposer,
                "issued_at": "2026-05-30T12:00:00Z",
                "expires_at": "2026-05-30T12:15:00Z",
            },
        )
        approved = make_event(
            2,
            event_type="approval.approved.v1",
            payload={
                "schema_version": "v1",
                "tenant_id": "t",
                "approval_jti": "jti-1",
                "proposal_id": "p-1",
                "entity_type": "policy",
                "proposer_subject": proposer,
                "approved_by_subject": approver,
                "approved_at": "2026-05-30T12:05:00Z",
            },
        )
        return [issued, approved]

    def test_proposer_eq_approver_flags_self_approval(self):
        events = self._approval_events(
            "founder@example.com", "founder@example.com"
        )
        result = verify.check_sod(events)
        self.assertEqual(result.status, "FAIL")
        kinds = [a["kind"] for a in result.anomalies]
        self.assertIn("self_approval", kinds)

    def test_distinct_subjects_passes(self):
        events = self._approval_events(
            "founder@example.com", "reviewer@example.com"
        )
        result = verify.check_sod(events)
        self.assertEqual(result.status, "PASS")
        self.assertEqual(len(result.anomalies), 0)

    def _sod_exception(self, proposer, approver, admin_count):
        return make_event(
            3,
            event_type="sod_exception.recorded.v1",
            payload={
                "schema_version": "v1",
                "tenant_id": "t",
                "kind": "sole_admin_self_approval",
                "proposer_subject": proposer,
                "approver_subject": approver,
                "approval_jti": "jti-1",
                "entity_type": "policy",
                "active_tenant_admin_count": admin_count,
                "recorded_at": "2026-05-30T12:05:01Z",
            },
        )

    def test_self_approval_with_disclosed_sole_admin_exception_passes(self):
        # #902: a Solo-tier (single-admin) self-approval with a matching
        # sod_exception.recorded.v1 is a DISCLOSED, valid state, not a breach.
        events = self._approval_events("solo@example.com", "solo@example.com")
        events.append(self._sod_exception("solo@example.com", "solo@example.com", 1))
        result = verify.check_sod(events)
        self.assertEqual(result.status, "PASS")
        self.assertNotIn("self_approval", [a["kind"] for a in result.anomalies])
        self.assertTrue(any("DISCLOSED sole-admin" in n for n in result.notes))

    def test_self_approval_with_multi_admin_exception_still_fails(self):
        # An "exception" with >1 active admin is NOT a valid sole-admin
        # exception: a genuine multi-admin self-approval still FAILs.
        events = self._approval_events("admin@example.com", "admin@example.com")
        events.append(self._sod_exception("admin@example.com", "admin@example.com", 2))
        result = verify.check_sod(events)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("self_approval", [a["kind"] for a in result.anomalies])


class TestCheckSkillProvenance(unittest.TestCase):
    def test_full_provenance_passes(self):
        ev = make_event(
            1,
            event_type="skill.activated.v1",
            payload={
                "skill_name": "kanonik-policy-architect",
                "skill_version": "0.1.0",
                "signing_identity": "kanonik-first-party",
                "signing_key_id": "sha256:abc",
                "manifest_hash": "sha256:def",
            },
        )
        result = verify.check_skill_provenance([ev])
        self.assertEqual(result.status, "PASS")

    def test_missing_manifest_hash_fails(self):
        ev = make_event(
            1,
            event_type="skill.activated.v1",
            payload={
                "skill_name": "kanonik-policy-architect",
                "skill_version": "0.1.0",
                "signing_identity": "kanonik-first-party",
                "signing_key_id": "sha256:abc",
                # manifest_hash absent
            },
        )
        result = verify.check_skill_provenance([ev])
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(
            result.anomalies[0]["kind"], "skill_provenance_fields_missing"
        )
        self.assertIn("manifest_hash", result.anomalies[0]["missing"])

    def test_known_degraded_signing_identity_is_degraded_not_fail(self):
        ev = make_event(
            1,
            event_type="skill.activated.v1",
            payload={
                "skill_name": "kanonik-policy-architect",
                "skill_version": "0.1.0",
                "signing_identity": verify.KNOWN_DEGRADED_SIGNING_IDENTITY,
                "signing_key_id": "sha256:abc",
                "manifest_hash": "sha256:def",
            },
        )
        result = verify.check_skill_provenance([ev])
        self.assertEqual(result.status, "DEGRADED")

    def test_no_skill_events_passes_with_note(self):
        result = verify.check_skill_provenance([])
        self.assertEqual(result.status, "PASS")
        self.assertTrue(any("nothing to verify" in n for n in result.notes))


class TestCheckReproducibilityTuple(unittest.TestCase):
    def test_rule_tier_with_required_fields_passes(self):
        ev = make_event(
            1,
            event_type="verifier.verdict.v1",
            payload={
                "tier": "rule",
                "passed": True,
                "canonical_inputs_hash": "sha256:x",
                "prompt_version": "rule-tier-v1",
                "prompt_hash": "sha256:y",
            },
        )
        result = verify.check_reproducibility_tuple([ev])
        self.assertEqual(result.status, "PASS")

    def test_missing_prompt_hash_fails(self):
        ev = make_event(
            1,
            event_type="verifier.verdict.v1",
            payload={
                "tier": "rule",
                "passed": True,
                "canonical_inputs_hash": "sha256:x",
                "prompt_version": "rule-tier-v1",
            },
        )
        result = verify.check_reproducibility_tuple([ev])
        self.assertEqual(result.status, "FAIL")
        self.assertIn(
            "reproducibility_tuple_incomplete",
            [a["kind"] for a in result.anomalies],
        )

    def test_llm_tier_missing_model_provider_fails(self):
        ev = make_event(
            1,
            event_type="verifier.verdict.v1",
            payload={
                "tier": "llm",
                "passed": True,
                "canonical_inputs_hash": "sha256:x",
                "prompt_version": "v1",
                "prompt_hash": "sha256:y",
                # model_provider absent
                "model_id": "claude-opus-4",
                "retrieved_context_hash": "sha256:z",
            },
        )
        result = verify.check_reproducibility_tuple([ev])
        self.assertEqual(result.status, "FAIL")


class TestCheckPromptIntegrity(unittest.TestCase):
    KNOWN = "sha256:" + "a" * 64

    def _bundle(self, tmp, include_registry: bool = True) -> Path:
        chain = Path(tmp) / "chain"
        chain.mkdir(parents=True, exist_ok=True)
        if include_registry:
            (chain / "verifier_prompt_registry.json").write_text(
                json.dumps({
                    "schema_version": "v1",
                    "prompts": {"mapping/v1": self.KNOWN},
                }),
                encoding="utf-8",
            )
        return Path(tmp)

    def _verdict(self, tier: str, prompt_hash: str, prompt_version: str = "v1") -> dict:
        return make_event(1, "verifier.verdict.v1", {
            "tier": tier,
            "prompt_version": prompt_version,
            "prompt_hash": prompt_hash,
        })

    def test_llm_verdict_known_hash_passes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bd = self._bundle(tmp)
            r = verify.check_prompt_integrity([self._verdict("llm", self.KNOWN)], bd)
            self.assertEqual(r.status, "PASS")
            self.assertEqual(r.count, 1)

    def test_llm_verdict_unknown_hash_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bd = self._bundle(tmp)
            fake = "sha256:" + "b" * 64
            r = verify.check_prompt_integrity([self._verdict("llm", fake)], bd)
            self.assertEqual(r.status, "FAIL")
            self.assertTrue(
                any(a["kind"] == "llm_prompt_not_recognized" for a in r.anomalies)
            )

    def test_rule_tier_verdict_is_carved_out(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bd = self._bundle(tmp)
            # A rule-tier verdict with an arbitrary prompt_hash must not FAIL —
            # the rule tier is deterministic code, not a file-backed prompt.
            r = verify.check_prompt_integrity(
                [self._verdict("rule", "sha256:whatever", "rule-tier-v1")], bd
            )
            self.assertEqual(r.status, "PASS")
            self.assertEqual(r.count, 0)

    def test_stub_prompt_version_is_carved_out(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bd = self._bundle(tmp)
            r = verify.check_prompt_integrity(
                [self._verdict("llm", "sha256:stub", "v1-stub")], bd
            )
            self.assertEqual(r.status, "PASS")
            self.assertEqual(r.count, 0)

    def test_missing_registry_degrades(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bd = self._bundle(tmp, include_registry=False)
            r = verify.check_prompt_integrity([self._verdict("llm", self.KNOWN)], bd)
            self.assertEqual(r.status, "DEGRADED")


class TestCheckHashChain(unittest.TestCase):
    def test_empty_events_fails(self):
        result = verify.check_hash_chain([])
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(result.anomalies[0]["kind"], "empty_events")


class TestCheckChainRootSignature(unittest.TestCase):
    def test_missing_chain_root_fails(self):
        result = verify.check_chain_root_signature(None, b"", [])
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(result.anomalies[0]["kind"], "chain_root_missing")

    def test_empty_signature_degrades(self):
        chain_root = {"signature": "", "signing_key_id": "k", "signed_at": "x"}
        result = verify.check_chain_root_signature(chain_root, b"", [])
        self.assertEqual(result.status, "DEGRADED")


class TestSummarise(unittest.TestCase):
    def test_overall_status_fails_if_any_fail(self):
        results = [
            verify.CheckResult("a", "PASS"),
            verify.CheckResult("b", "FAIL"),
            verify.CheckResult("c", "DEGRADED"),
        ]
        summary = verify.summarise(results)
        self.assertEqual(summary["overall_status"], "FAIL")

    def test_overall_status_degraded_no_fail(self):
        results = [
            verify.CheckResult("a", "PASS"),
            verify.CheckResult("b", "DEGRADED"),
        ]
        summary = verify.summarise(results)
        self.assertEqual(summary["overall_status"], "DEGRADED")

    def test_overall_status_pass_when_all_pass(self):
        results = [verify.CheckResult("a", "PASS")]
        summary = verify.summarise(results)
        self.assertEqual(summary["overall_status"], "PASS")


class TestCheckFileChecksums(unittest.TestCase):
    def test_missing_manifest_fails(self):
        result = verify.check_file_checksums(Path("/nowhere"), None)
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(result.anomalies[0]["kind"], "manifest_missing")

    def test_matching_checksum_passes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.json"
            content = b"{}"
            p.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            manifest = {"file_checksums": {"x.json": digest}}
            result = verify.check_file_checksums(Path(tmp), manifest)
            self.assertEqual(result.status, "PASS")


class TestTrustClaimHeadline(unittest.TestCase):
    """The trust-claim headline MUST be the first line on stderr on
    every run — PASS, FAIL, or DEGRADED. Per the persona-journey
    contract for the External Auditor: the auditor's emotional anchor
    is independence; we must not bury that under the verdict.
    """

    TRUST_LINE = "You do not need to trust Kanonik to verify this bundle."

    def _run_main(
        self, bundle_dir: Path
    ) -> tuple[int, str, str]:
        """Invoke verify.main() against bundle_dir, capturing stdout
        + stderr separately."""
        import contextlib
        import io
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rc = verify.main([str(bundle_dir)])
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

    def _write_bundle(
        self,
        tmp: Path,
        events_payload: list[dict],
        manifest: dict | None = None,
        chain_root: dict | None = None,
    ) -> Path:
        (tmp / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events_payload),
            encoding="utf-8",
        )
        if manifest is not None:
            (tmp / "MANIFEST.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
        if chain_root is not None:
            (tmp / "chain_root.json").write_text(
                json.dumps(chain_root), encoding="utf-8"
            )
        return tmp

    def test_trust_claim_first_line_on_fail(self):
        # Build a deliberately broken bundle (empty events → FAIL).
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bundle = self._write_bundle(
                Path(tmp),
                events_payload=[],
                manifest={"file_checksums": {}},
                chain_root={"signature": "", "signing_key_id": "k", "signed_at": "x"},
            )
            rc, _stdout, stderr = self._run_main(bundle)
        # FAIL → exit 1.
        self.assertEqual(rc, 1)
        # Trust-claim line must be the FIRST stderr line.
        first_line = stderr.splitlines()[0]
        self.assertEqual(first_line, self.TRUST_LINE)
        # And "Bundle verification: FAIL" must appear (after the trust line).
        self.assertIn("Bundle verification: FAIL", stderr)

    def test_trust_claim_first_line_on_pass(self):
        # Build a single-event chain that passes hash + chain integrity
        # by construction. We compute the genuine hash via the
        # canonical_json + event_hash modules (same path verify.py uses).
        import tempfile
        sys.path.insert(0, str(_HERE.parent))
        from event_hash import compute_event_hash, GENESIS_PREV_HASH
        ev = make_event(
            1,
            event_type="audit.session.created.v1",
            payload={"x": "y"},
            prev_hash_b64=base64.b64encode(GENESIS_PREV_HASH).decode("ascii"),
        )
        # Re-stamp event_hash to a real recomputation so check_hash_chain
        # passes.
        real_hash = compute_event_hash(ev)
        ev["event_hash"] = base64.b64encode(real_hash).decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = self._write_bundle(
                Path(tmp),
                events_payload=[ev],
                manifest={"file_checksums": {}},
                chain_root={
                    "signature": "",  # DEGRADED — chain not signed
                    "signing_key_id": "k",
                    "signed_at": "x",
                    "head_event_hash": ev["event_hash"],
                },
            )
            rc, _stdout, stderr = self._run_main(bundle)
        # Empty signature → DEGRADED, exit 1 per current code path (any
        # non-PASS overall fails). We still assert the trust headline
        # leads stderr.
        first_line = stderr.splitlines()[0]
        self.assertEqual(first_line, self.TRUST_LINE)
        # Verification result label must appear after the trust line.
        self.assertIn("Bundle verification:", stderr)
        # And the event count we walked is surfaced.
        self.assertIn("Events checked: 1", stderr)
        # rc is non-zero because of the unsigned chain (DEGRADED), but
        # the headline still leads — that's the load-bearing assertion.
        del rc


class TestHeadlineCounts(unittest.TestCase):
    def test_signature_verified_yes_when_check_passes(self):
        results = [
            verify.CheckResult("hash_chain_integrity", "PASS", count=42),
            verify.CheckResult("chain_root_signature", "PASS"),
            verify.CheckResult("sod_separation_of_duties", "PASS"),
            verify.CheckResult(
                "reproducibility_tuple_completeness", "PASS", count=7
            ),
        ]
        counts = verify._headline_counts(results)
        self.assertEqual(counts["events"], 42)
        self.assertEqual(counts["signature_verified"], "yes")
        self.assertEqual(counts["approval_evidence_complete"], "yes")
        self.assertEqual(counts["replay_details_count"], 7)

    def test_signature_degraded_when_check_degraded(self):
        results = [
            verify.CheckResult("hash_chain_integrity", "PASS", count=1),
            verify.CheckResult("chain_root_signature", "DEGRADED"),
            verify.CheckResult("sod_separation_of_duties", "PASS"),
            verify.CheckResult(
                "reproducibility_tuple_completeness", "PASS", count=0
            ),
        ]
        counts = verify._headline_counts(results)
        self.assertEqual(counts["signature_verified"], "degraded")

    def test_replay_count_subtracts_incomplete(self):
        results = [
            verify.CheckResult("hash_chain_integrity", "PASS", count=1),
            verify.CheckResult(
                "reproducibility_tuple_completeness",
                "FAIL",
                count=5,
                anomalies=[
                    {"kind": "reproducibility_tuple_incomplete"},
                    {"kind": "llm_tier_tuple_incomplete"},
                ],
            ),
        ]
        counts = verify._headline_counts(results)
        # 5 verdicts, 2 incomplete → 3 with full replay details.
        self.assertEqual(counts["replay_details_count"], 3)


class TestBuildChainRootSignedPayload(unittest.TestCase):
    """The signed-payload reconstruction must be byte-faithful to what
    the Go signer produced, for BOTH the legacy v1 (global head sequence
    in highest_seq) and the current v2 (tenant event count) roots. Per
    ADR-0052 Amendment 2 / board #272. The verifier never re-derives the
    count; it reconstructs over the value as-presented in chain_length.
    """

    def _payload_dict(self, signed_bytes: bytes) -> dict:
        return json.loads(signed_bytes.decode("utf-8"))

    def test_legacy_no_version_field_defaults_to_v1(self):
        # Pre-Amendment-2 wire shape: NO version field, chain_length is a
        # global-ish head sequence that is NOT an event count.
        root = {
            "tenant_id": "00000000-0000-0000-0000-00000000aaaa",
            "chain_length": 987654,  # global sequence, not a count
            "head_event_hash": b64_random(7),
            "signed_at": "2026-05-30T12:00:00.000001Z",
            "signing_key_id": "test-key-v1",
        }
        payload = self._payload_dict(build_chain_root_signed_payload(root))
        # Defaults to v1 and carries chain_length verbatim — exactly what a
        # legacy bundle was signed over, so its signature still verifies.
        self.assertEqual(payload["version"], "v1")
        self.assertEqual(payload["highest_seq"], 987654)

    def test_v2_version_and_tenant_count_roundtrip(self):
        root = {
            "version": "v2",
            "tenant_id": "00000000-0000-0000-0000-00000000aaaa",
            "chain_length": 8,  # tenant event count
            "head_event_hash": b64_random(9),
            "signed_at": "2026-05-30T12:00:00.000001Z",
            "signing_key_id": "test-key-v1",
        }
        payload = self._payload_dict(build_chain_root_signed_payload(root))
        self.assertEqual(payload["version"], "v2")
        self.assertEqual(payload["highest_seq"], 8)

    def test_explicit_v1_version_preserved(self):
        root = {
            "version": "v1",
            "tenant_id": "00000000-0000-0000-0000-00000000aaaa",
            "chain_length": 42,
            "head_event_hash": b64_random(3),
            "signed_at": "2026-05-30T12:00:00.000001Z",
            "signing_key_id": "test-key-v1",
        }
        payload = self._payload_dict(build_chain_root_signed_payload(root))
        self.assertEqual(payload["version"], "v1")
        self.assertEqual(payload["highest_seq"], 42)

    def test_reconstruction_does_not_assert_count(self):
        # The reconstruction must NOT cross-check chain_length against any
        # event count: it simply mirrors chain_length into highest_seq, so
        # the same root reconstructs identically regardless of real count.
        root = {
            "version": "v2",
            "tenant_id": "00000000-0000-0000-0000-00000000aaaa",
            "chain_length": 5,
            "head_event_hash": b64_random(1),
            "signed_at": "2026-05-30T12:00:00.000001Z",
            "signing_key_id": "k",
        }
        a = build_chain_root_signed_payload(root)
        b = build_chain_root_signed_payload(dict(root))
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
