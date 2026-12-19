# GOVANA / META.RUN / PEP routing boundary

## Status
- Formulation: DRAFT
- Implementation: PROPOSED (staging code prototype)
- Authorization: NOT AUTHORIZED
- Verification: NOT INDEPENDENTLY VERIFIED
- Deployment: SANDBOX ONLY
- Production: NO

## Decision path
1. META.RUN receives a proposal, artifact scope, and requested route.
2. PEP verifies the JWT signature with the pinned KAIROSEED Gate public key, issuer, audience, RS256, iat, exp, and maximum 900-second lifetime.
3. PEP recomputes SHA-256 over canonical JSON of proposal.payload. Caller-supplied hashes are not trusted.
4. PEP binds nonce, payload hash, authorized scope, and evidence scope.
5. PEP atomically consumes the one-shot jti. A DENY/HOLD/UNRESOLVED attempt also consumes it.
6. PEP sends verified claims to loopback-only OPA. Missing/invalid OPA results fail closed.
7. The runner dispatches only after exact ALLOW and receives the exact route object evaluated by OPA.

## Routing rules
- local-only / air-gapped: only muse-glimmer-1.5 at 127.0.0.1:8080 with the exact SHA-256 in the OPA data bundle. External routes are DENY.
- cloud-authorized: only gemini-helium with signed egress_permitted=true and exact provider identity, API version, and endpoint pinned in OPA data.
- Cloud routing is disabled in the supplied data bundle.
- Evidence or understanding level L: UNRESOLVED.
- Scope mismatch, invalid/expired token, replay, unknown model, OPA outage, or malformed result: HOLD.
- RS256 only. ES256 conflicts with the locked KAIROSEED-JWT-001 Rule 1 and is excluded.

## Required before any runner or live provider use
- Insert the measured GGUF SHA-256 into policy data only after artifact inspection.
- Pin the approved provider identity, API version, and endpoint before any cloud test.
- Verify OPA policy/data bundle integrity and process ownership.
- Enforce egress at OS/container/firewall level; OPA alone cannot stop bypass.
- Disable HTTP redirects and DNS endpoint substitution; enforce host allowlists and TLS verification.
- Restrict local inference filesystem/process/network access.
- Protect the replay DB and use a shared transactional replay service if PEP is replicated.
- Add audit records and independent STRANGER verification.

## Tests
```bash
python -m pip install -r requirements-routing.txt
python -m unittest discover -s tests/python -v
opa test governance/opa tests/opa -v
```

Python unit tests are mocked boundary checks. Rego tests require OPA. Neither proves production isolation or non-bypassability.
