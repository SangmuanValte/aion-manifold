import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from meta_run.pep_guard import GateError, MetaRunPEP, SQLiteReplayStore, payload_sha256


class PEPGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SQLiteReplayStore(Path(self.tmp.name) / "replay.sqlite3")
        self.pep = MetaRunPEP(public_key_pem="test-key", replay_store=self.store)

    def tearDown(self):
        self.tmp.cleanup()

    def test_canonical_hash_is_order_independent(self):
        self.assertEqual(
            payload_sha256({"a": 1, "b": 2}),
            payload_sha256({"b": 2, "a": 1}),
        )

    def test_remote_opa_rejected(self):
        with self.assertRaises(ValueError):
            MetaRunPEP(
                public_key_pem="x", replay_store=self.store,
                opa_url="https://opa.example",
            )

    @patch("meta_run.pep_guard.urllib.request.urlopen")
    @patch("meta_run.pep_guard.MetaRunPEP._verify_token")
    def test_scope_hash_and_nonce_bound(self, verify, urlopen):
        payload = {"task": "sample"}
        verify.return_value = {
            "iss": "kairoseed-gate", "aud": "kairoseed-api",
            "iat": 900, "exp": 1800, "jti": "once-1",
            "nonce": "nonce-1", "binding_hash": payload_sha256(payload),
            "authorized_scope": "local-only", "evidence_scope": "local-only",
            "egress_permitted": False,
        }

        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"result":"ALLOW"}'

        urlopen.return_value = Response()
        result = self.pep.evaluate(
            token="opaque", proposal={"nonce": "nonce-1", "payload": payload},
            artifact={"scope": "local-only"},
            route={"class": "local", "model": "muse-glimmer-1.5",
                   "endpoint": "127.0.0.1:8080", "model_digest": "a" * 64},
            evidence="H", understanding="H", evidence_scope="local-only",
            authorization={"egress_permitted": False}, now=1000,
        )
        self.assertEqual(result.decision, "ALLOW")
        self.assertTrue(result.opa_input["pep"]["replay_consumed"])

    @patch("meta_run.pep_guard.MetaRunPEP._verify_token")
    def test_replayed_jti_fails_closed(self, verify):
        payload = {"x": 1}
        verify.return_value = {
            "iss": "kairoseed-gate", "aud": "kairoseed-api",
            "iat": 900, "exp": 1800, "jti": "replay",
            "nonce": "n", "binding_hash": payload_sha256(payload),
            "authorized_scope": "local-only", "evidence_scope": "local-only",
        }
        args = {
            "token": "t", "proposal": {"nonce": "n", "payload": payload},
            "artifact": {"scope": "local-only"},
            "route": {"class": "local", "model": "muse-glimmer-1.5",
                      "endpoint": "127.0.0.1:8080", "model_digest": "b" * 64},
            "evidence": "H", "understanding": "H", "evidence_scope": "local-only",
            "authorization": {}, "now": 1000,
        }
        with self.assertRaises(GateError):
            self.pep.evaluate(**args)  # OPA unavailable; jti remains consumed.
        with self.assertRaises(GateError):
            self.pep.evaluate(**args)


if __name__ == "__main__":
    unittest.main()
