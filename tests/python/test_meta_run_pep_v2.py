import base64
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from meta_run_pep_v2 import (
    GateHold, PinnedKey, SQLiteJTIStore, canonical_payload_hash,
    govana_decide, verify_jwt_and_pep,
)

NOW = 1_800_000_000


class PEPv21Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_pem = cls.private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.keyring = {"gate-2026-01": PinnedKey(
            kid="gate-2026-01", public_key=cls.public_pem, alg="RS256",
            not_before=NOW - 1000, expires_at=NOW + 1000,
        )}
        cls.proposal = {"nonce": "nonce-1", "payload": {"action": "classify", "n": 7}}
        cls.claims = {
            "iss": "kairoseed-gate", "aud": "kairoseed-api",
            "iat": NOW - 5, "nbf": NOW - 5, "exp": NOW + 600,
            "jti": "jti-001", "nonce": "nonce-1",
            "binding_hash": canonical_payload_hash(cls.proposal["payload"]),
            "authorized_scope": "local-only", "evidence_scope": "local-only",
        }

    def token(self, claims=None, headers=None):
        return jwt.encode(
            dict(self.claims if claims is None else claims), self.private,
            algorithm="RS256", headers={"kid": "gate-2026-01", **(headers or {})},
        )

    @staticmethod
    def b64url(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def test_valid_pinned_rs256_token(self):
        claims = verify_jwt_and_pep(self.token(), self.proposal, self.keyring, now=NOW)
        self.assertEqual(claims["jti"], "jti-001")

    def test_tampered_signature_rejected(self):
        a, b, c = self.token().split(".")
        replacement = "A" if c[0] != "A" else "B"
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(f"{a}.{b}.{replacement}{c[1:]}", self.proposal, self.keyring, now=NOW)

    def test_alg_none_rejected(self):
        header = self.b64url(json.dumps({"alg": "none", "kid": "gate-2026-01"}, separators=(",", ":")).encode())
        payload = self.b64url(json.dumps(self.claims, separators=(",", ":")).encode())
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(f"{header}.{payload}.", self.proposal, self.keyring, now=NOW)

    def test_es256_rejected_until_jwt001_amendment(self):
        header = self.b64url(json.dumps({"alg": "ES256", "kid": "gate-2026-01"}, separators=(",", ":")).encode())
        payload = self.b64url(json.dumps(self.claims, separators=(",", ":")).encode())
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(f"{header}.{payload}.dummy", self.proposal, self.keyring, now=NOW)

    def test_payload_alg_claim_must_match_header(self):
        claims = dict(self.claims)
        claims["alg"] = "ES256"
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(self.token(claims=claims), self.proposal, self.keyring, now=NOW)

    def test_hs256_with_public_key_rejected(self):
        header = self.b64url(json.dumps({"alg": "HS256", "kid": "gate-2026-01"}, separators=(",", ":")).encode())
        payload = self.b64url(json.dumps(self.claims, separators=(",", ":")).encode())
        signing_input = f"{header}.{payload}".encode("ascii")
        signature = self.b64url(hmac.new(self.public_pem, signing_input, hashlib.sha256).digest())
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(f"{header}.{payload}.{signature}", self.proposal, self.keyring, now=NOW)

    def test_unknown_or_rotated_out_kid_rejected(self):
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(self.token(headers={"kid": "old-key"}), self.proposal, self.keyring, now=NOW)

    def test_revoked_or_expired_key_rejected(self):
        revoked = {"gate-2026-01": PinnedKey(
            "gate-2026-01", self.public_pem, "RS256", NOW-100, NOW+100, True
        )}
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(self.token(), self.proposal, revoked, now=NOW)

    def test_remote_key_reference_rejected(self):
        with self.assertRaises(GateHold):
            verify_jwt_and_pep(self.token(headers={"jku": "https://attacker.invalid/jwks"}), self.proposal, self.keyring, now=NOW)

    def test_local_artifact_cannot_use_cloud_route(self):
        decision, _ = govana_decide({
            "evidence": "H", "understanding": "M",
            "authorized_scope": "local-only", "evidence_scope": "local-only",
            "artifact": {"scope": "local-only"},
            "route": {"class": "external", "model": "gemini-helium"},
            "authorization": {"egress_permitted": True},
        })
        self.assertEqual(decision, "DENY")

    def test_cloud_artifact_cannot_use_local_scope_binding(self):
        decision, reason = govana_decide({
            "evidence": "H", "understanding": "H",
            "authorized_scope": "local-only", "evidence_scope": "local-only",
            "artifact": {"scope": "cloud-authorized"},
            "route": {"class": "external", "model": "gemini-helium"},
            "authorization": {"egress_permitted": True},
        })
        self.assertEqual(decision, "HOLD")
        self.assertEqual(reason, "scope mismatch")

    def test_missing_unknown_or_empty_epistemic_level_holds(self):
        for value in (None, "", "UNKNOWN", "L"):
            decision, reason = govana_decide({
                "evidence": value, "understanding": "H",
                "artifact": {"scope": "local-only"}, "route": {}, "authorization": {},
            })
            self.assertEqual((decision, reason), ("HOLD", "epistemic UNRESOLVED"))

    def test_integer_one_is_not_boolean_egress_permission(self):
        decision, reason = govana_decide({
            "evidence": "H", "understanding": "H",
            "authorized_scope": "cloud-authorized", "evidence_scope": "cloud-authorized",
            "artifact": {"scope": "cloud-authorized"},
            "route": {"class": "external", "model": "gemini-helium",
                      "provider_identity": "p", "api_version": "v1", "endpoint": "https://api.invalid"},
            "authorization": {"egress_permitted": 1},
            "cloud_pins": {"provider_identity": "p", "api_version": "v1", "endpoint": "https://api.invalid"},
        })
        self.assertEqual(decision, "HOLD")
        self.assertIn("boolean", reason)

    def test_jti_reservation_is_one_shot(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteJTIStore(Path(tmp) / "jti.sqlite")
            self.assertTrue(store.reserve("one-shot", 60))
            self.assertFalse(store.reserve("one-shot", 60))


if __name__ == "__main__":
    unittest.main()
