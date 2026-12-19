package kairoseed.gate

import rego.v1

default decision := "HOLD"
default allow := false

allowed_levels := {"H", "M"}
allowed_scopes := {"local-only", "air-gapped", "cloud-authorized"}
local_models := {"muse-glimmer-1.5"}
local_endpoint := "127.0.0.1:8080"
cloud_models := {"gemini-helium"}

# Local-only and air-gapped artifacts can never use external routing.
hard_deny if {
  input.artifact.scope in {"local-only", "air-gapped"}
  input.route.class == "external"
}
hard_deny if {
  input.artifact.scope in {"local-only", "air-gapped"}
  not valid_local_route
}

allow if {
  input.evidence in allowed_levels
  input.understanding in allowed_levels
  valid_scope
  valid_pep
  valid_route
}

decision := "ALLOW" if { allow }
else := "DENY" if { hard_deny }
else := "UNRESOLVED" if {
  input.evidence == "L" or input.understanding == "L"
}
else := "HOLD"

valid_scope if {
  input.evidence_scope in allowed_scopes
  input.authorized_scope in allowed_scopes
  input.artifact.scope in allowed_scopes
  input.evidence_scope == input.authorized_scope
  input.artifact.scope == input.authorized_scope
  input.pep.authorized_scope == input.authorized_scope
  input.pep.evidence_scope == input.evidence_scope
}

# PEP performs cryptographic verification and one-shot jti consumption.
# OPA only receives the already-verified claim envelope.
valid_pep if {
  input.pep.verified == true
  input.pep.replay_consumed == true
  input.pep.iss == "kairoseed-gate"
  input.pep.aud == "kairoseed-api"
  input.pep.alg == "RS256"
  is_number(input.pep.iat)
  is_number(input.pep.exp)
  input.pep.exp > input.pep.iat
  input.pep.exp - input.pep.iat <= 900
  input.pep.iat <= input.now
  input.now < input.pep.exp
  is_string(input.pep.jti)
  input.pep.jti != ""
  is_string(input.pep.nonce)
  input.pep.nonce != ""
  input.pep.nonce == input.proposal.nonce
  is_string(input.pep.binding_hash)
  input.pep.binding_hash != ""
  input.pep.binding_hash == input.proposal.binding_hash
}

valid_local_route if {
  input.route.class == "local"
  input.route.model in local_models
  input.route.endpoint == local_endpoint
  input.artifact.scope in {"local-only", "air-gapped"}
  is_string(input.route.model_digest)
  regex.match("^[a-f0-9]{64}$", input.route.model_digest)
  data.kairoseed.gate_config.local_model_sha256 != null
  input.route.model_digest == data.kairoseed.gate_config.local_model_sha256
}

# Cloud routing is disabled until all three provider pins are explicitly configured.
valid_cloud_route if {
  input.route.class == "external"
  input.route.model in cloud_models
  input.artifact.scope == "cloud-authorized"
  input.authorization.egress_permitted == true
  data.kairoseed.gate_config.cloud_enabled == true
  input.route.api_version == data.kairoseed.gate_config.cloud_api_version
  input.route.provider_identity == data.kairoseed.gate_config.cloud_provider_identity
  input.route.endpoint == data.kairoseed.gate_config.cloud_endpoint
}

valid_route if { valid_local_route }
valid_route if { valid_cloud_route }
