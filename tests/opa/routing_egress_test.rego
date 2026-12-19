package kairoseed.gate_test

import rego.v1

base_input := {
  "now": 1000,
  "evidence": "H",
  "understanding": "H",
  "evidence_scope": "local-only",
  "authorized_scope": "local-only",
  "artifact": {"scope": "local-only"},
  "route": {
    "class": "local", "model": "muse-glimmer-1.5",
    "endpoint": "127.0.0.1:8080",
    "model_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "authorization": {"egress_permitted": false},
  "proposal": {"nonce": "n-1", "binding_hash": "b-1"},
  "pep": {
    "verified": true, "replay_consumed": true,
    "iss": "kairoseed-gate", "aud": "kairoseed-api", "alg": "RS256",
    "iat": 900, "exp": 1800, "jti": "j-1", "nonce": "n-1",
    "binding_hash": "b-1", "authorized_scope": "local-only",
    "evidence_scope": "local-only"
  }
}

test_valid_local_route_allows if {
  (data.kairoseed.gate.decision with input as base_input with data.kairoseed.gate_config as {
    "local_model_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "cloud_enabled": false, "cloud_provider_identity": null,
    "cloud_api_version": null, "cloud_endpoint": null
  }) == "ALLOW"
}

test_local_only_to_external_denied if {
  i := object.union(base_input, {"route": {
    "class": "external", "model": "gemini-helium", "api_version": "v1",
    "provider_identity": "pinned-provider", "endpoint": "https://api.example"
  }})
  (data.kairoseed.gate.decision with input as i) == "DENY"
}

test_airgapped_external_denied if {
  i := object.union(base_input, {
    "authorized_scope": "air-gapped", "evidence_scope": "air-gapped",
    "artifact": {"scope": "air-gapped"},
    "pep": object.union(base_input.pep, {
      "binding_hash": "b-2", "authorized_scope": "air-gapped",
      "evidence_scope": "air-gapped"
    }),
    "proposal": {"nonce": "n-1", "binding_hash": "b-2"},
    "route": {"class": "external", "model": "gemini-helium",
      "api_version": "v1", "provider_identity": "pinned-provider",
      "endpoint": "https://api.example"}
  })
  (data.kairoseed.gate.decision with input as i) == "DENY"
}

test_cloud_without_egress_permission_holds if {
  i := object.union(base_input, {
    "authorized_scope": "cloud-authorized", "evidence_scope": "cloud-authorized",
    "pep": object.union(base_input.pep, {
      "authorized_scope": "cloud-authorized", "evidence_scope": "cloud-authorized"
    }),
    "artifact": {"scope": "cloud-authorized"},
    "route": {"class": "external", "model": "gemini-helium",
      "api_version": "v1", "provider_identity": "pinned-provider",
      "endpoint": "https://api.example"}
  })
  (data.kairoseed.gate.decision with input as i) == "HOLD"
}

test_low_evidence_unresolved if {
  i := object.union(base_input, {"evidence": "L"})
  (data.kairoseed.gate.decision with input as i) == "UNRESOLVED"
}

test_es256_not_accepted if {
  i := object.union(base_input, {"pep": object.union(base_input.pep, {"alg": "ES256"})})
  (data.kairoseed.gate.decision with input as i) == "HOLD"
}

test_unpinned_local_digest_holds if {
  (data.kairoseed.gate.decision with input as base_input) == "HOLD"
}
