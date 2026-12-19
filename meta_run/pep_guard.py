"""Fail-closed META.RUN / PEP boundary prototype. Requires PyJWT[crypto]."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import urllib.error
import urllib.request
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

ISSUER = "kairoseed-gate"
AUDIENCE = "kairoseed-api"
ALGORITHM = "RS256"  # KAIROSEED-JWT-001 locked algorithm.
MAX_TOKEN_LIFETIME_SECONDS = 900
OPA_DECISION_URL = "http://127.0.0.1:8181/v1/data/kairoseed/gate/decision"


class GateError(RuntimeError):
    """Authorization could not be established; execution must HOLD."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def payload_sha256(payload: Any) -> str:
    return hashlib.sha256(canonical_json(payload)).hexdigest()


class SQLiteReplayStore:
    """Atomic one-shot jti store. Protect the database file at OS level."""

    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS consumed_jti "
                "(jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_consumed_jti_expiry "
                "ON consumed_jti(expires_at)"
            )
            db.commit()

    def consume_once(self, jti: str, expires_at: int, now: int) -> bool:
        if not jti or expires_at <= now:
            return False
        try:
            with closing(sqlite3.connect(self.database_path, timeout=5)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM consumed_jti WHERE expires_at <= ?", (now,))
                db.execute(
                    "INSERT INTO consumed_jti(jti, expires_at) VALUES (?, ?)",
                    (jti, expires_at),
                )
                db.commit()
            return True
        except sqlite3.IntegrityError:
            return False


@dataclass(frozen=True)
class GateResult:
    decision: str
    reason: str
    opa_input: Mapping[str, Any] | None = None
    approved_route: Mapping[str, Any] | None = None


class MetaRunPEP:
    def __init__(
        self, *, public_key_pem: str | bytes,
        replay_store: SQLiteReplayStore,
        opa_url: str = OPA_DECISION_URL,
        timeout_seconds: float = 2.0,
    ):
        if not opa_url.startswith("http://127.0.0.1:"):
            raise ValueError("OPA endpoint must be loopback HTTP")
        self.public_key_pem = public_key_pem
        self.replay_store = replay_store
        self.opa_url = opa_url
        self.timeout_seconds = timeout_seconds

    def _verify_token(self, token: str, now: int) -> dict[str, Any]:
        try:
            import jwt
        except ImportError as exc:
            raise GateError("PyJWT[crypto] unavailable; HOLD") from exc
        try:
            claims = jwt.decode(
                token, self.public_key_pem, algorithms=[ALGORITHM],
                issuer=ISSUER, audience=AUDIENCE,
                options={"require": [
                    "iss", "aud", "iat", "exp", "jti", "nonce",
                    "binding_hash", "authorized_scope", "evidence_scope",
                ]},
                leeway=0,
            )
        except Exception as exc:
            raise GateError("PEP signature/claim validation failed; HOLD") from exc

        iat, exp = claims.get("iat"), claims.get("exp")
        if not isinstance(iat, int) or isinstance(iat, bool):
            raise GateError("PEP iat must be integer Unix seconds; HOLD")
        if not isinstance(exp, int) or isinstance(exp, bool):
            raise GateError("PEP exp must be integer Unix seconds; HOLD")
        if exp <= iat or exp - iat > MAX_TOKEN_LIFETIME_SECONDS:
            raise GateError("PEP lifetime invalid or exceeds 900 seconds; HOLD")
        if iat > now or now >= exp:
            raise GateError("PEP is not currently valid; HOLD")
        for field in ("jti", "nonce", "binding_hash", "authorized_scope", "evidence_scope"):
            if not isinstance(claims.get(field), str) or not claims[field].strip():
                raise GateError(f"PEP {field} missing; HOLD")
        return claims

    def _opa_decision(self, policy_input: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            self.opa_url,
            data=canonical_json({"input": policy_input}),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            raise GateError("OPA unavailable/invalid; HOLD") from exc
        decision = payload.get("result")
        if decision not in {"ALLOW", "DENY", "HOLD", "UNRESOLVED"}:
            raise GateError("OPA returned unknown decision; HOLD")
        return decision

    def evaluate(
        self, *, token: str, proposal: Mapping[str, Any],
        artifact: Mapping[str, Any], route: Mapping[str, Any],
        evidence: str, understanding: str, evidence_scope: str,
        authorization: Mapping[str, Any], now: int | None = None,
    ) -> GateResult:
        now = int(time.time()) if now is None else int(now)
        claims = self._verify_token(token, now)
        nonce, payload = proposal.get("nonce"), proposal.get("payload")
        if not isinstance(nonce, str) or not nonce:
            raise GateError("Proposal nonce missing; HOLD")
        try:
            binding_hash = payload_sha256(payload)
        except (TypeError, ValueError) as exc:
            raise GateError("Proposal payload cannot be canonically hashed; HOLD") from exc
        if claims["nonce"] != nonce:
            raise GateError("PEP nonce does not bind proposal; HOLD")
        if claims["binding_hash"] != binding_hash:
            raise GateError("PEP binding hash mismatch; HOLD")
        if claims["authorized_scope"] != artifact.get("scope"):
            raise GateError("PEP scope does not match artifact; HOLD")
        if claims["evidence_scope"] != evidence_scope:
            raise GateError("PEP evidence scope mismatch; HOLD")

        # One-shot semantics: DENY/HOLD/UNRESOLVED attempts consume the grant too.
        if not self.replay_store.consume_once(claims["jti"], claims["exp"], now):
            raise GateError("PEP jti replayed or expired; HOLD")

        pep = {
            "verified": True, "replay_consumed": True,
            "iss": claims["iss"], "aud": claims["aud"], "alg": ALGORITHM,
            "iat": claims["iat"], "exp": claims["exp"], "jti": claims["jti"],
            "nonce": claims["nonce"], "binding_hash": claims["binding_hash"],
            "authorized_scope": claims["authorized_scope"],
            "evidence_scope": claims["evidence_scope"],
        }
        policy_input = {
            "now": now, "evidence": evidence, "understanding": understanding,
            "evidence_scope": evidence_scope,
            "authorized_scope": claims["authorized_scope"],
            "artifact": dict(artifact), "route": dict(route),
            "authorization": {
                "egress_permitted": claims.get("egress_permitted") is True
                and authorization.get("egress_permitted") is True
            },
            "proposal": {"nonce": nonce, "binding_hash": binding_hash},
            "pep": pep,
        }
        decision = self._opa_decision(policy_input)
        return GateResult(
            decision, "OPA decision", policy_input, MappingProxyType(dict(route))
        )

    def dispatch_if_allowed(
        self, *, dispatch: Callable[[Mapping[str, Any]], Any], **evaluation_args: Any,
    ) -> Any:
        """Dispatch receives only the exact route object evaluated by OPA."""
        result = self.evaluate(**evaluation_args)
        if result.decision != "ALLOW" or result.approved_route is None:
            raise GateError(f"Execution blocked: {result.decision}")
        return dispatch(result.approved_route)
