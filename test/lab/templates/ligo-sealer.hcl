# ligo's sealer (ADR-07): wrap and unwrap data keys, sign audit checkpoints
# and read their public keys, nothing else
path "transit/encrypt/ligo-interstage" {
  capabilities = ["update"]
}
path "transit/decrypt/ligo-interstage" {
  capabilities = ["update"]
}
path "transit/sign/ligo-audit" {
  capabilities = ["update"]
}
path "transit/keys/ligo-audit" {
  capabilities = ["read"]
}
