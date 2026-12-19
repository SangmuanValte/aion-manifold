# KAIROSEED META.RUN PEP v2.1 — staging prototype

## Contract preserved

This prototype follows the previously locked KAIROSEED-JWT-001 settings:

- `iss = kairoseed-gate`
- `aud = kairoseed-api`
- `alg = RS256` only
- maximum token lifetime = 900 seconds

The proposed `ES256` and `aud=kairoseed-exec` values are not enabled because they amend the locked JWT contract. They require an explicit versioned amendment before implementation.

## Pipeline

1. `govana_decide` evaluates evidence/understanding allowlists, scope binding, route, and explicit egress permission.
2. `verify_jwt_and_pep` reads only the unverified header for `kid` selection, resolves a pinned in-memory key, verifies the signature, and then validates PEP claims.
3. `SQLiteJTIStore.reserve` atomically reserves the JTI for remaining token lifetime plus 30 seconds.
4. `meta_run_execute` dispatches only the exact payload snapshot whose canonical JSON hash was verified.

Any failure returns `HOLD, executed=False`. JTI is not silently retried after reservation.

## Keyring

Construct `PinnedKey` entries from a trusted, provisioned key registry. The module does not fetch keys from `jku`, `x5u`, or embedded `jwk` values. Unknown, revoked, not-yet-valid, and expired key IDs are rejected.

## Install and test

```bash
python -m pip install 'PyJWT[crypto]>=2.8,<3' 'cryptography>=42'
python -m unittest discover -s tests/python -v
```

The tests generate ephemeral RSA keys only for local test fixtures. No real KAIROSEED signing key is generated, stored, or requested.

## Status

- Formulation: DRAFT
- Implementation: STAGING PROTOTYPE
- Authorization: NOT AUTHORIZED
- Independent verification: NOT VERIFIED
- Deployment: SANDBOX ONLY
- Production: NO

This Python layer does not prevent a separate process from bypassing it. Production isolation additionally requires OS/container/network enforcement, protected key provisioning, replay-store protection, audit controls, and independent bypass testing.
