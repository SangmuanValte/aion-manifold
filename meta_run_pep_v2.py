"""META.RUN PEP v2.1 staging wrapper.

Execution-only boundary: GOVANA decision -> signed PEP verification -> atomic JTI
reservation -> dispatch of the exact bound payload. Not production certification.

KAIROSEED-JWT-001 remains authoritative: RS256 and aud=kairoseed-api.
ES256 and aud=kairoseed-exec require explicit amendments before use.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

ISSUER = "kairoseed-gate"
AUDIENCE = "kairoseed-api"
PINNED_ALGORITHM = "RS256"
MAX_TTL_SECONDS = 900
CLOCK_SKEW_SECONDS = 30
ALLOWED_SCOPES = ("local-only", "air-gapped", "cloud-authorized")
LOCAL_MODELS = ("muse-glimmer-1.5",)
LOCAL_ENDPOINT = "127.0.0.1:8080"
CLOUD_MODELS = ("gemini-helium",)


class GateHold(RuntimeError):
    """Fail-closed result: no execution is permitted."""


@dataclass(frozen=True)
class PinnedKey:
    kid: str
    public_key: str | bytes
    alg: str
    not_before: int
    expires_at: int
    revoked: bool = False


class JTIStore(Protocol):
    def reserve(self, jti: str, ttl: int) -> bool: ...


class SQLiteJTIStore:
    """Atomic one-shot reservation. Protect the database file at OS level."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with sqlite3.connect(self.path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS pep_jti "
                "(jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )

    def reserve(self, jti: str, ttl: int) -> bool:
        if not isinstance(jti, str) or not jti or not isinstance(ttl, int) or ttl <= 0:
            return False
        now = int(time.time())
        try:
            with sqlite3.connect(self.path, timeout=5, isolation_level="IMMEDIATE") as db:
                db.execute("DELETE FROM pep_jti WHERE expires_at <= ?", (now,))
                db.execute(
                    "INSERT INTO pep_jti(jti, expires_at) VALUES (?, ?)",
                    (jti, now + ttl),
                )
            return True
        except sqlite3.IntegrityError:
            return False


def canonical_payload_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def canonical_payload_hash(payload: Any) -> str:
    return hashlib.sha256(canonical_payload_bytes(payload)).hexdigest()


def _int_claim(claims: Mapping[str, Any], name: str) -> int:
    value = claims.get(name)
    if not isinstance(value, int) or isinstance(value, bool):
        raise GateHold(f"PEP {name} must be integer Unix seconds")
    return value


def verify_pep(claims: Mapping[str, Any], proposal: Mapping[str, Any], *, now: int) -> dict[str, Any]:
    """Validate claims only after verify_jwt_and_pep has verified the signature."""
    if claims.get("iss") != ISSUER or claims.get("aud") != AUDIENCE:
        raise GateHold("PEP issuer/audience mismatch")
    iat, exp = _int_claim(claims, "iat"), _int_claim(claims, "exp")
    if exp <= iat or exp - iat > MAX_TTL_SECONDS:
        raise GateHold("PEP lifetime invalid or exceeds 900 seconds")
    if iat > now + CLOCK_SKEW_SECONDS or now >= exp:
        raise GateHold("PEP iat/expiry invalid")
    if "nbf" in claims and _int_claim(claims, "nbf") > now + CLOCK_SKEW_SECONDS:
        raise GateHold("PEP not-before exceeds 30-second clock skew")

    for field in ("jti", "nonce", "binding_hash", "authorized_scope", "evidence_scope"):
        value = claims.get(field)
        if not isinstance(value, str) or not value.strip():
            raise GateHold(f"PEP {field} missing or empty")

    proposal_nonce = proposal.get("nonce")
    if not isinstance(proposal_nonce, str) or not proposal_nonce:
        raise GateHold("proposal nonce missing")
    if not hmac.compare_digest(claims["nonce"], proposal_nonce):
        raise GateHold("PEP nonce mismatch")
    expected_hash = canonical_payload_hash(proposal.get("payload"))
    if not hmac.compare_digest(claims["binding_hash"], expected_hash):
        raise GateHold("PEP payload binding mismatch")

    scope = claims["authorized_scope"]
    if scope not in ALLOWED_SCOPES or claims["evidence_scope"] != scope:
        raise GateHold("PEP scope mismatch")
    return dict(claims)


def verify_jwt_and_pep(
    raw_jwt: str,
    proposal: Mapping[str, Any],
    keyring: Mapping[str, PinnedKey],
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Use unverified header only for pinned-key selection; verify before claims."""
    now = int(time.time()) if now is None else int(now)
    try:
        import jwt
    except ImportError as exc:
        raise GateHold("PyJWT[crypto] unavailable") from exc
    try:
        header = jwt.get_unverified_header(raw_jwt)
    except Exception as exc:
        raise GateHold("malformed JWT header") from exc

    if not isinstance(header, dict):
        raise GateHold("JWT header must be an object")
    if any(name in header for name in ("jku", "x5u", "jwk")):
        raise GateHold("remote or embedded JWT key material is forbidden")
    kid, header_alg = header.get("kid"), header.get("alg")
    if not isinstance(kid, str) or not kid.strip():
        raise GateHold("JWT kid missing or empty")
    if header_alg != PINNED_ALGORITHM:
        raise GateHold("JWT algorithm is not permitted by KAIROSEED-JWT-001")

    key_record = keyring.get(kid)
    if key_record is None or key_record.kid != kid:
        raise GateHold("unknown or rotated-out key id")
    if key_record.revoked:
        raise GateHold("JWT key is revoked")
    if not (key_record.not_before <= now < key_record.expires_at):
        raise GateHold("JWT key is outside its validity window")
    if key_record.alg != PINNED_ALGORITHM or key_record.alg != header_alg:
        raise GateHold("JWT header/key algorithm mismatch")

    try:
        claims = jwt.decode(
            raw_jwt, key_record.public_key, algorithms=[key_record.alg],
            issuer=ISSUER, audience=AUDIENCE,
            options={
                "require": ["iss", "aud", "iat", "exp", "jti", "nonce", "binding_hash",
                            "authorized_scope", "evidence_scope"],
                "verify_exp": False, "verify_nbf": False, "verify_iat": False,
            },
        )
    except Exception as exc:
        raise GateHold("JWT signature or registered-claim verification failed") from exc

    if "alg" in claims and claims["alg"] != header_alg:
        raise GateHold("JWT header/claim algorithm parity failure")
    if header_alg != key_record.alg:
        raise GateHold("JWT header/pinned algorithm parity failure")
    return verify_pep(claims, proposal, now=now)


def govana_decide(inp: Mapping[str, Any]) -> tuple[str, str]:
    """Deterministic routing gate. Any non-ALLOW outcome blocks execution."""
    art, route, auth = inp.get("artifact"), inp.get("route"), inp.get("authorization")
    if not isinstance(art, Mapping) or not isinstance(route, Mapping) or not isinstance(auth, Mapping):
        return "HOLD", "missing artifact, route, or authorization object"
    if inp.get("evidence") not in ("H", "M") or inp.get("understanding") not in ("H", "M"):
        return "HOLD", "epistemic UNRESOLVED"

    auth_scope = inp.get("authorized_scope")
    if (
        auth_scope not in ALLOWED_SCOPES
        or inp.get("evidence_scope") != auth_scope
        or art.get("scope") != auth_scope
    ):
        return "HOLD", "scope mismatch"

    route_class, model = route.get("class"), route.get("model")
    if auth_scope in ("local-only", "air-gapped"):
        if route_class != "local" or model not in LOCAL_MODELS or route.get("endpoint") != LOCAL_ENDPOINT:
            return "DENY", "local-only scope forbids external or unapproved route"
        digest, pinned_digest = route.get("model_digest"), inp.get("local_model_sha256")
        if (not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
                or not isinstance(pinned_digest, str) or digest != pinned_digest):
            return "HOLD", "local model digest missing or unpinned"
        return "ALLOW", "local route and scope validated"

    if auth_scope == "cloud-authorized":
        if route_class != "external" or model not in CLOUD_MODELS:
            return "DENY", "cloud scope permits only the pinned cloud model class"
        if auth.get("egress_permitted") is not True:
            return "HOLD", "explicit boolean egress authorization required"
        pins = inp.get("cloud_pins")
        if not isinstance(pins, Mapping) or not all(pins.get(k) for k in ("provider_identity", "api_version", "endpoint")):
            return "HOLD", "cloud provider identity/version/endpoint not pinned"
        if any(route.get(k) != pins[k] for k in ("provider_identity", "api_version", "endpoint")):
            return "HOLD", "cloud route pin mismatch"
        return "ALLOW", "cloud route and explicit egress validated"
    return "HOLD", "scope mismatch"


def meta_run_execute(
    *, raw_jwt: str, proposal: Mapping[str, Any],
    keyring: Mapping[str, PinnedKey], govana_input: Mapping[str, Any],
    jti_store: JTIStore, execute: Callable[[Any], Any],
    now: int | None = None,
) -> tuple[str, bool, Any]:
    """GOVANA -> PEP verification -> JTI reserve -> exact-payload execution."""
    now = int(time.time()) if now is None else int(now)
    try:
        decision, reason = govana_decide(govana_input)
        if decision != "ALLOW":
            return "HOLD", False, reason

        payload_bytes = canonical_payload_bytes(proposal.get("payload"))
        payload_snapshot = json.loads(payload_bytes.decode("utf-8"))
        bound_proposal = dict(proposal)
        bound_proposal["payload"] = payload_snapshot
        claims = verify_jwt_and_pep(raw_jwt, bound_proposal, keyring, now=now)

        if (govana_input.get("authorized_scope") != claims["authorized_scope"]
                or govana_input.get("evidence_scope") != claims["evidence_scope"]):
            return "HOLD", False, "GOVANA/PEP scope binding mismatch"
        ttl = int(claims["exp"] - now + 30)
        if ttl <= 0 or not jti_store.reserve(claims["jti"], ttl):
            return "HOLD", False, "JTI replay or reservation failure"
        # After reserve, any failure burns this JTI: at-most-once, no retry.
        return "ALLOW", True, execute(payload_snapshot)
    except GateHold as exc:
        return "HOLD", False, str(exc)
