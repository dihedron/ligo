ui            = false
disable_mlock = true
api_addr      = "https://{{.name}}.ligo.lab:8200"
cluster_addr  = "https://{{.name}}.ligo.lab:8201"

storage "raft" {
  path    = "{{.home}}/data"
  node_id = "{{.name}}"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "{{.home}}/tls/tls.crt"
  tls_key_file    = "{{.home}}/tls/tls.key"
  tls_min_version = "tls12"
}
