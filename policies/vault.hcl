storage "inmem" {}
disable_mlock = true
api_addr = "https://vault.vault-lab.svc:8200"
cluster_addr = "https://vault.vault-lab.svc:8201"
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/tls/tls.crt"
  tls_key_file = "/tls/tls.key"
  tls_min_version = "tls12"
}
